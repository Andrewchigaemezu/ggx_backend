"""
Catalogue Mode A and Mode B field option override management service for GGX Backend (Phase 3A).

Implements dual-mode customization for options on common (`scope='game'`),
option-capable (`select` / `multi_select`) listing fields:
  - Mode A (`option_id IS NOT NULL`): inherited common-option exclusions and
    label/display-order overrides (`create_inherited_option_override`,
    `update_inherited_option_override`, `delete_inherited_option_override`).
  - Mode B (`option_id IS NULL`): platform-added options with reverse cross-mode
    uniqueness against common options (`create_platform_added_option`,
    `update_platform_added_option`, `set_platform_added_option_active`,
    `delete_platform_added_option`).
  - Shared read/list APIs (`get_game_platform_field_option_override`,
    `list_game_platform_field_option_overrides`).

Follows explicit caller-owned vs standalone transaction ownership, deterministic
locking (`Game -> GamePlatform -> GameListingField -> GameListingFieldOption -> Override`),
`populate_existing=True` identity-map refreshes, atomic `GamePlatform.draft_revision`
updates, audit logging, and two-phase deletion/exception attribution.
"""
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import logging
from typing import NoReturn
import uuid
from sqlalchemy import func, inspect, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    validate_bounded_string,
    validate_non_negative_int,
    validate_snake_case_identifier,
)
from app.models.audit_log import AuditLog
from app.models.game import Game
from app.models.game_listing_field import (
    FieldScope,
    FieldType,
    GameListingField,
)
from app.models.game_listing_field_option import GameListingFieldOption
from app.models.game_platform import (
    GamePlatform,
    is_game_platform_published,
)
from app.models.game_platform_field_option_override import (
    GamePlatformFieldOptionOverride,
)
from app.services.audit_logging import (
    AuditLoggingPersistenceError,
    AuditLoggingServiceError,
    record_audit_event,
)
from app.services.authentication.db_errors import (
    extract_constraint_name,
    matches_unique_constraint,
)
from app.services.catalogue.common import (
    MAX_PER_PAGE,
    UNSET,
    coerce_domain_uuid,
    coerce_optional_actor_uuid,
    collect_deleted_ids,
    compute_total_pages,
    ensure_utc,
    normalize_search_query,
    obj_references_target,
    run_read,
    run_write,
    session_tx_is_active,
    validate_optional_bool,
    validate_positive_int,
    validate_required_bool,
    validate_session_arg,
)
from app.services.catalogue.field_option_service import (
    GameListingFieldOptionNotFoundError,
)
from app.services.catalogue.field_service import GameListingFieldNotFoundError
from app.services.catalogue.game_platform_service import GamePlatformNotFoundError
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

OVERRIDE_MODE_INHERITED = 'inherited_override'
OVERRIDE_MODE_PLATFORM_ADDED = 'platform_added'
_VALID_OVERRIDE_MODES = frozenset({
    OVERRIDE_MODE_INHERITED,
    OVERRIDE_MODE_PLATFORM_ADDED,
})

_MAX_OPTION_VALUE_LENGTH = 64
_MAX_OPTION_LABEL_LENGTH = 120
_OVERRIDE_RESOURCE_TYPE = 'game_platform_field_option_override'

_TARGET_OVERRIDE_DEPENDENCY_FK_CONSTRAINTS: frozenset[str] = frozenset()

_OVERRIDE_DELETION_GUARD_HOOKS: dict[str, frozenset[str]] = {
    '/app/models/game_platform_field_option_override.py': frozenset({
        '_assert_option_override_deletable',
        '_prevent_published_option_override_delete',
    }),
}
_BEFORE_FLUSH_OVERRIDE_DELETION_GUARDS: dict[str, frozenset[str]] = {
    '/app/models/game_platform_field_option_override.py': frozenset({
        '_guard_option_override_on_before_flush',
    }),
}
_OVERRIDE_INVARIANT_HOOKS: dict[str, frozenset[str]] = {
    '/app/models/_catalogue_utils.py': frozenset({
        'enforce_publication_marker_and_immutability',
        'assert_published_immutable_attrs_unchanged',
    }),
    '/app/models/game_platform_field_option_override.py': frozenset({
        '_guard_option_override_on_before_flush',
        '_enforce_option_override_immutability_and_markers',
        '_validate_option_override_before_insert',
        '_enforce_published_option_override_immutability',
        '_validate_relationship_consistency_and_mode',
    }),
}
_CATALOGUE_MODEL_SUBJECT_KEYS = (
    'target',
    'instance',
    'override',
    'obj',
    'record',
    'self',
)


class GamePlatformFieldOptionOverrideServiceError(RuntimeError):
    """Base exception for GamePlatformFieldOptionOverride catalogue service failures."""


class GamePlatformFieldOptionOverrideValidationError(
    GamePlatformFieldOptionOverrideServiceError,
    ValueError,
):
    """Raised when field option override service arguments fail validation."""


class GamePlatformFieldOptionOverrideNotFoundError(
    GamePlatformFieldOptionOverrideServiceError,
):
    """Raised when the requested GamePlatformFieldOptionOverride does not exist."""


class GamePlatformFieldOptionOverrideConflictError(
    GamePlatformFieldOptionOverrideServiceError,
):
    """
    Raised when an option override operation violates uniqueness, scope/type,
    mode compatibility, cross-game ownership, or post-publication immutability rules.
    """


class GamePlatformFieldOptionOverrideDependencyError(
    GamePlatformFieldOptionOverrideServiceError,
):
    """Raised when an option override cannot be deleted due to published state or dependencies."""


class GamePlatformFieldOptionOverridePersistenceError(
    GamePlatformFieldOptionOverrideServiceError,
):
    """Raised when a field option override database or audit persistence failure occurs."""


@dataclass(frozen=True, slots=True)
class GamePlatformFieldOptionOverrideSnapshot:
    """
    Immutable primitive snapshot of a persisted `GamePlatformFieldOptionOverride`.

    Publication semantics:
    - For Mode B (`mode='platform_added'`), `first_published_at` is the row's
      publication timestamp and `is_published` is `first_published_at is not None`.
    - For Mode A (`mode='inherited_override'`), rows carry no individual
      publication marker (`first_published_at` is always `None`), so `is_published`
      is `None` rather than inferring individual publication from owning
      `GamePlatform` history.
    """

    id: uuid.UUID
    game_id: uuid.UUID
    game_platform_id: uuid.UUID
    field_id: uuid.UUID
    parent_scope: str
    mode: str
    option_id: uuid.UUID | None
    is_excluded: bool
    label_override: str | None
    display_order_override: int | None
    added_option_value: str | None
    added_option_label: str | None
    added_display_order: int | None
    added_is_active: bool
    first_published_at: datetime | None
    is_published: bool | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GamePlatformFieldOptionOverrideListResult:
    """Paginated immutable query result containing option-override snapshots."""

    items: tuple[GamePlatformFieldOptionOverrideSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_override_uuid(
    value: object,
    *,
    label: str = 'override_id',
) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )


def _coerce_optional_override_actor_uuid(
    actor_user_id: uuid.UUID | str | None,
) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(
        actor_user_id,
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )


def _validate_mode_filter(mode: object) -> str:
    if not isinstance(mode, str):
        raise GamePlatformFieldOptionOverrideValidationError(
            "mode must be a string ('inherited_override' or 'platform_added')."
        )
    normalized = mode.strip().lower()
    if normalized not in _VALID_OVERRIDE_MODES:
        raise GamePlatformFieldOptionOverrideValidationError(
            "mode must be either 'inherited_override' or 'platform_added'."
        )
    return normalized


def _validate_label_override(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'label_override',
            _MAX_OPTION_LABEL_LENGTH,
            required=False,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOptionOverrideValidationError(str(exc)) from exc


def _validate_display_order_override(value: object) -> int | None:
    try:
        return validate_non_negative_int(
            value,
            'display_order_override',
            required=False,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOptionOverrideValidationError(str(exc)) from exc


def _validate_added_option_value(value: object) -> str:
    try:
        return validate_snake_case_identifier(
            value,
            'added_option_value',
            max_length=_MAX_OPTION_VALUE_LENGTH,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOptionOverrideValidationError(str(exc)) from exc


def _validate_added_option_label(value: object) -> str:
    try:
        validated = validate_bounded_string(
            value,
            'added_option_label',
            _MAX_OPTION_LABEL_LENGTH,
            required=True,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOptionOverrideValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _validate_added_display_order(value: object) -> int:
    try:
        validated = validate_non_negative_int(
            value,
            'added_display_order',
            required=True,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOptionOverrideValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _override_mode_for_record(override: GamePlatformFieldOptionOverride) -> str:
    if override.option_id is None:
        return OVERRIDE_MODE_PLATFORM_ADDED
    return OVERRIDE_MODE_INHERITED


def _is_mode_a_instance(override: GamePlatformFieldOptionOverride) -> bool:
    return not override.is_platform_addition


def _build_override_snapshot(
    override: GamePlatformFieldOptionOverride,
) -> GamePlatformFieldOptionOverrideSnapshot:
    is_mode_b = override.option_id is None
    mode = OVERRIDE_MODE_PLATFORM_ADDED if is_mode_b else OVERRIDE_MODE_INHERITED
    first_published_at = (
        ensure_utc(override.first_published_at)
        if override.first_published_at is not None
        else None
    )
    is_published = (first_published_at is not None) if is_mode_b else None
    return GamePlatformFieldOptionOverrideSnapshot(
        id=override.id,
        game_id=override.game_id,
        game_platform_id=override.game_platform_id,
        field_id=override.field_id,
        parent_scope=override.parent_scope,
        mode=mode,
        option_id=override.option_id,
        is_excluded=bool(override.is_excluded),
        label_override=override.label_override,
        display_order_override=(
            int(override.display_order_override)
            if override.display_order_override is not None
            else None
        ),
        added_option_value=override.added_option_value,
        added_option_label=override.added_option_label,
        added_display_order=(
            int(override.added_display_order)
            if override.added_display_order is not None
            else None
        ),
        added_is_active=bool(override.added_is_active),
        first_published_at=first_published_at,
        is_published=is_published,
        created_at=ensure_utc(override.created_at),
        updated_at=ensure_utc(override.updated_at),
    )


def _override_audit_state(override: GamePlatformFieldOptionOverride) -> dict[str, object]:
    if override.option_id is not None:
        return {
            'mode': OVERRIDE_MODE_INHERITED,
            'game_id': str(override.game_id),
            'game_platform_id': str(override.game_platform_id),
            'field_id': str(override.field_id),
            'option_id': str(override.option_id),
            'is_excluded': bool(override.is_excluded),
            'label_override': override.label_override,
            'display_order_override': (
                int(override.display_order_override)
                if override.display_order_override is not None
                else None
            ),
        }
    return {
        'mode': OVERRIDE_MODE_PLATFORM_ADDED,
        'game_id': str(override.game_id),
        'game_platform_id': str(override.game_platform_id),
        'field_id': str(override.field_id),
        'option_id': None,
        'added_option_value': override.added_option_value,
        'added_option_label': override.added_option_label,
        'added_display_order': (
            int(override.added_display_order)
            if override.added_display_order is not None
            else None
        ),
        'added_is_active': bool(override.added_is_active),
    }


def _override_audit_metadata(
    override: GamePlatformFieldOptionOverride,
    *,
    field: GameListingField | None = None,
) -> dict[str, object]:
    meta: dict[str, object] = {
        'mode': _override_mode_for_record(override),
        'game_id': str(override.game_id),
        'game_platform_id': str(override.game_platform_id),
        'field_id': str(override.field_id),
        'option_id': str(override.option_id) if override.option_id is not None else None,
    }
    if field is not None:
        meta['field_key'] = field.field_key
    if override.option_id is None and override.added_option_value is not None:
        meta['added_option_value'] = override.added_option_value
    return meta


def _expunge_unsaved_audit_logs(
    active_session: Session,
    preexisting_new: set[object],
) -> None:
    if not session_tx_is_active(active_session):
        return
    for pending in list(active_session.new):
        if isinstance(pending, AuditLog) and pending not in preexisting_new:
            active_session.expunge(pending)


def _restore_game_platform_revision(
    active_session: Session,
    gp: GamePlatform,
    prev_revision: int,
) -> None:
    if not session_tx_is_active(active_session):
        return
    if gp not in active_session.deleted and not inspect(gp).expired:
        gp.draft_revision = prev_revision


def _iter_traceback_frames(exc: BaseException):
    tb = exc.__traceback__
    while tb is not None:
        yield tb.tb_frame
        tb = tb.tb_next


def _matches_hook_frame(frame, hook_map: dict[str, frozenset[str]]) -> bool:
    normalized_path = frame.f_code.co_filename.replace('\\', '/')
    func_name = frame.f_code.co_name
    for suffix, allowed_names in hook_map.items():
        if normalized_path.endswith(suffix) and func_name in allowed_names:
            return True
    return False


def _extract_subject_from_frame(frame) -> object | None:
    for key in _CATALOGUE_MODEL_SUBJECT_KEYS:
        candidate = frame.f_locals.get(key)
        if candidate is None:
            continue
        if key == 'self' and not isinstance(candidate, GamePlatformFieldOptionOverride):
            continue
        return candidate
    return None


def _matches_hook_table(
    exc: BaseException,
    hook_map: dict[str, frozenset[str]],
) -> bool:
    return any(_matches_hook_frame(frame, hook_map) for frame in _iter_traceback_frames(exc))


def _extract_catalogue_hook_subject(
    exc: BaseException,
    *,
    hook_map: dict[str, frozenset[str]],
) -> object | None:
    matched_subject: object | None = None
    for frame in _iter_traceback_frames(exc):
        if _matches_hook_frame(frame, hook_map):
            candidate = _extract_subject_from_frame(frame)
            if candidate is not None:
                matched_subject = candidate
    return matched_subject


def _is_override_deletion_hook_for_target(
    exc: BaseException,
    target_override: GamePlatformFieldOptionOverride,
) -> bool:
    if not isinstance(exc, CatalogueImmutabilityError):
        return False
    in_deletion_hook = (
        _matches_hook_table(exc, _OVERRIDE_DELETION_GUARD_HOOKS)
        or (
            _matches_hook_table(exc, _BEFORE_FLUSH_OVERRIDE_DELETION_GUARDS)
            and any(
                frame.f_code.co_name == '_guard_option_override_on_before_flush'
                and frame.f_locals.get('obj') is target_override
                for frame in _iter_traceback_frames(exc)
            )
        )
    )
    if not in_deletion_hook:
        return False
    subject = _extract_catalogue_hook_subject(
        exc,
        hook_map={
            **_OVERRIDE_DELETION_GUARD_HOOKS,
            **_BEFORE_FLUSH_OVERRIDE_DELETION_GUARDS,
        },
    )
    return subject is target_override


def _is_override_invariant_hook_for_target(
    exc: BaseException,
    target_override: GamePlatformFieldOptionOverride,
) -> bool:
    if not isinstance(exc, (CatalogueImmutabilityError, ValueError, TypeError)):
        return False
    if not _matches_hook_table(exc, _OVERRIDE_INVARIANT_HOOKS):
        return False
    subject = _extract_catalogue_hook_subject(exc, hook_map=_OVERRIDE_INVARIANT_HOOKS)
    return subject is target_override


def _translate_override_unique_integrity_error(
    exc: IntegrityError,
) -> GamePlatformFieldOptionOverrideConflictError | None:
    if matches_unique_constraint(exc, 'uq_gpfoo_gp_option_id'):
        return GamePlatformFieldOptionOverrideConflictError(
            "An inherited option override already exists for this game-platform and option."
        )
    if matches_unique_constraint(exc, 'uq_gpfoo_gp_field_added_value_lower'):
        return GamePlatformFieldOptionOverrideConflictError(
            "A platform-added option with this added_option_value already exists for this field on this game-platform."
        )
    return None


def _params_reference_override_id(params: object, override_id: uuid.UUID) -> bool:
    if params is None:
        return False
    target_hex = override_id.hex.lower()
    values: list[object] = []
    if isinstance(params, Mapping):
        values.extend(params.values())
    elif isinstance(params, Sequence) and not isinstance(params, (str, bytes, bytearray)):
        for item in params:
            if isinstance(item, Mapping):
                values.extend(item.values())
            elif isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)):
                values.extend(item)
            else:
                values.append(item)
    else:
        return False

    for val in values:
        if val == override_id:
            return True
        if isinstance(val, (str, uuid.UUID)):
            if str(val).strip().lower().replace('-', '') == target_hex:
                return True
    return False


def _is_override_dependency_integrity_error(
    exc: IntegrityError,
    *,
    override_id: uuid.UUID,
) -> bool:
    """
    Determine conservatively whether `exc` represents a foreign-key dependency
    violation blocking deletion of `override_id`. Unrelated constraints return False.
    """
    constraint_name = extract_constraint_name(exc)
    if constraint_name is not None:
        return constraint_name in _TARGET_OVERRIDE_DEPENDENCY_FK_CONSTRAINTS

    orig = getattr(exc, 'orig', exc)
    orig_msg = str(orig).strip().lower()
    if 'foreign key constraint failed' not in orig_msg:
        return False

    statement = (getattr(exc, 'statement', None) or '').lstrip().lower()
    if not statement.startswith('delete from game_platform_field_option_overrides'):
        return False

    return _params_reference_override_id(getattr(exc, 'params', None), override_id)


def _translate_and_raise_write_error(
    exc: Exception,
    *,
    target_override: GamePlatformFieldOptionOverride,
    operation_label: str,
    action_phrase: str,
    context_summary: str,
    translate_unique: bool = True,
) -> NoReturn:
    """
    Translate flush-time persistence, unique-constraint, and target-attributed
    invariant exceptions while preserving audit validation errors and unrelated
    pending-object hook failures.
    """
    if isinstance(
        exc,
        (
            GamePlatformFieldOptionOverrideServiceError,
            GamePlatformNotFoundError,
            GameListingFieldNotFoundError,
            GameListingFieldOptionNotFoundError,
        ),
    ):
        raise exc
    if isinstance(exc, AuditLoggingPersistenceError):
        if translate_unique and isinstance(exc.__cause__, IntegrityError):
            conflict_error = _translate_override_unique_integrity_error(exc.__cause__)
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "%s failed during audit persistence (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database error."
        ) from exc
    if isinstance(exc, AuditLoggingServiceError):
        raise exc
    if _is_override_invariant_hook_for_target(exc, target_override):
        raise GamePlatformFieldOptionOverrideConflictError(str(exc)) from exc
    if isinstance(exc, IntegrityError):
        if translate_unique:
            conflict_error = _translate_override_unique_integrity_error(exc)
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "%s failed due to a database constraint (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database constraint."
        ) from exc
    if isinstance(exc, SQLAlchemyError):
        logger.error(
            "%s failed due to a database error (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database error."
        ) from exc
    raise exc


def _translate_and_raise_commit_error(
    exc: Exception,
    *,
    operation_label: str,
    action_phrase: str,
    context_summary: str,
    translate_unique: bool = True,
) -> NoReturn:
    """Translate standalone commit-time database exceptions consistently."""
    if isinstance(
        exc,
        (
            GamePlatformFieldOptionOverrideServiceError,
            GamePlatformNotFoundError,
            GameListingFieldNotFoundError,
            GameListingFieldOptionNotFoundError,
            AuditLoggingServiceError,
        ),
    ):
        raise exc
    if isinstance(exc, IntegrityError):
        if translate_unique:
            conflict_error = _translate_override_unique_integrity_error(exc)
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "%s failed during commit due to a database constraint (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database constraint."
        ) from exc
    if isinstance(exc, SQLAlchemyError):
        logger.error(
            "%s failed during commit due to a database error (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database error."
        ) from exc
    raise exc


def _translate_and_raise_delete_commit_error(
    exc: Exception,
    *,
    coerced_override_id: uuid.UUID,
    operation_label: str,
    action_phrase: str,
    dependency_message: str,
) -> NoReturn:
    if isinstance(exc, (GamePlatformFieldOptionOverrideServiceError, AuditLoggingServiceError)):
        raise exc
    if isinstance(exc, IntegrityError):
        if _is_override_dependency_integrity_error(exc, override_id=coerced_override_id):
            logger.error(
                "%s blocked during commit by database constraint (override_id=%s, error=%s).",
                operation_label,
                coerced_override_id,
                type(exc).__name__,
            )
            raise GamePlatformFieldOptionOverrideDependencyError(dependency_message) from exc
        logger.error(
            "%s failed during commit due to an unrelated constraint (override_id=%s, error=%s).",
            operation_label,
            coerced_override_id,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database constraint."
        ) from exc
    if isinstance(exc, SQLAlchemyError):
        logger.error(
            "%s failed during commit due to a database error (override_id=%s, error=%s).",
            operation_label,
            coerced_override_id,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            f"Could not {action_phrase} due to a database error."
        ) from exc
    raise exc


def _assert_common_option_capable_field(field: GameListingField) -> None:
    if field.scope != FieldScope.GAME:
        raise GamePlatformFieldOptionOverrideConflictError(
            "Field option overrides and platform-added options can only target common ('game') fields."
        )
    if field.field_type not in FieldType.OPTION_TYPES:
        raise GamePlatformFieldOptionOverrideConflictError(
            f"Option overrides/additions cannot target field_type '{field.field_type}'; "
            "must be 'select' or 'multi_select'."
        )


def _lock_game_gp_field_option_for_mode_a_create(
    active_session: Session,
    *,
    game_platform_id: uuid.UUID,
    option_id: uuid.UUID,
) -> tuple[Game, GamePlatform, GameListingField, GameListingFieldOption]:
    """
    Acquire locks in global order:
        `Game` -> `GamePlatform` -> `GameListingField` -> `GameListingFieldOption`
    inside `no_autoflush` with `populate_existing=True`.
    """
    with active_session.no_autoflush:
        gp_row = active_session.execute(
            select(GamePlatform.id, GamePlatform.game_id)
            .where(GamePlatform.id == game_platform_id)
        ).one_or_none()
        if gp_row is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")
        _, gp_game_id = gp_row

        opt_row = active_session.execute(
            select(
                GameListingFieldOption.id,
                GameListingFieldOption.field_id,
                GameListingField.game_id,
            )
            .join(
                GameListingField,
                GameListingFieldOption.field_id == GameListingField.id,
            )
            .where(GameListingFieldOption.id == option_id)
        ).one_or_none()
        if opt_row is None:
            raise GameListingFieldOptionNotFoundError("Listing field option not found.")
        _, opt_field_id, field_game_id = opt_row

        if gp_game_id != field_game_id:
            raise GamePlatformFieldOptionOverrideConflictError(
                "GamePlatform and listing field option belong to different games."
            )

        game = active_session.execute(
            select(Game)
            .where(Game.id == gp_game_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if game is None or game in active_session.deleted:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == game_platform_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if gp is None or gp in active_session.deleted:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        field = active_session.execute(
            select(GameListingField)
            .where(GameListingField.id == opt_field_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if field is None or field in active_session.deleted:
            raise GameListingFieldOptionNotFoundError("Listing field option not found.")

        option = active_session.execute(
            select(GameListingFieldOption)
            .where(GameListingFieldOption.id == option_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if option is None or option in active_session.deleted:
            raise GameListingFieldOptionNotFoundError("Listing field option not found.")

        if gp.game_id != game.id or field.game_id != game.id or option.field_id != field.id:
            raise GamePlatformFieldOptionOverrideConflictError(
                "GamePlatform, listing field, and option ownership conflict."
            )

        return game, gp, field, option


def _lock_game_gp_field_for_mode_b_create(
    active_session: Session,
    *,
    game_platform_id: uuid.UUID,
    field_id: uuid.UUID,
) -> tuple[Game, GamePlatform, GameListingField]:
    """
    Acquire locks in global order:
        `Game` -> `GamePlatform` -> `GameListingField`
    inside `no_autoflush` with `populate_existing=True`.
    """
    with active_session.no_autoflush:
        gp_row = active_session.execute(
            select(GamePlatform.id, GamePlatform.game_id)
            .where(GamePlatform.id == game_platform_id)
        ).one_or_none()
        if gp_row is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")
        _, gp_game_id = gp_row

        field_row = active_session.execute(
            select(GameListingField.id, GameListingField.game_id)
            .where(GameListingField.id == field_id)
        ).one_or_none()
        if field_row is None:
            raise GameListingFieldNotFoundError("Listing field not found.")
        _, field_game_id = field_row

        if gp_game_id != field_game_id:
            raise GamePlatformFieldOptionOverrideConflictError(
                "GamePlatform and listing field belong to different games."
            )

        game = active_session.execute(
            select(Game)
            .where(Game.id == gp_game_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if game is None or game in active_session.deleted:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == game_platform_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if gp is None or gp in active_session.deleted:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        field = active_session.execute(
            select(GameListingField)
            .where(GameListingField.id == field_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if field is None or field in active_session.deleted:
            raise GameListingFieldNotFoundError("Listing field not found.")

        if gp.game_id != game.id or field.game_id != game.id:
            raise GamePlatformFieldOptionOverrideConflictError(
                "GamePlatform and listing field belong to different games."
            )

        return game, gp, field


def _lock_override_hierarchy(
    active_session: Session,
    *,
    override_id: uuid.UUID,
    lock_field_and_option: bool,
) -> tuple[
    GamePlatformFieldOptionOverride,
    Game,
    GamePlatform,
    GameListingField | None,
    GameListingFieldOption | None,
]:
    """
    Acquire locks in deterministic global order:
        `Game` -> `GamePlatform` (-> `GameListingField` -> `GameListingFieldOption`)
        -> `GamePlatformFieldOptionOverride`
    inside `no_autoflush` with `populate_existing=True`.
    """
    with active_session.no_autoflush:
        meta = active_session.execute(
            select(
                GamePlatformFieldOptionOverride.game_id,
                GamePlatformFieldOptionOverride.game_platform_id,
                GamePlatformFieldOptionOverride.field_id,
                GamePlatformFieldOptionOverride.option_id,
            ).where(GamePlatformFieldOptionOverride.id == override_id)
        ).one_or_none()
        if meta is None:
            raise GamePlatformFieldOptionOverrideNotFoundError(
                "Field option override was not found."
            )

        meta_game_id, meta_gp_id, meta_field_id, meta_option_id = meta

        game = active_session.execute(
            select(Game)
            .where(Game.id == meta_game_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if game is None or game in active_session.deleted:
            raise GamePlatformFieldOptionOverrideNotFoundError(
                "Field option override was not found."
            )

        gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == meta_gp_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if gp is None or gp in active_session.deleted:
            raise GamePlatformFieldOptionOverrideNotFoundError(
                "Field option override was not found."
            )

        field: GameListingField | None = None
        option: GameListingFieldOption | None = None
        if lock_field_and_option:
            field = active_session.execute(
                select(GameListingField)
                .where(GameListingField.id == meta_field_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one_or_none()
            if field is None or field in active_session.deleted:
                raise GamePlatformFieldOptionOverrideNotFoundError(
                    "Field option override was not found."
                )
            if meta_option_id is not None:
                option = active_session.execute(
                    select(GameListingFieldOption)
                    .where(GameListingFieldOption.id == meta_option_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).scalar_one_or_none()
                if option is None or option in active_session.deleted:
                    raise GamePlatformFieldOptionOverrideNotFoundError(
                        "Field option override was not found."
                    )

        override = active_session.execute(
            select(GamePlatformFieldOptionOverride)
            .where(GamePlatformFieldOptionOverride.id == override_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if override is None or override in active_session.deleted:
            raise GamePlatformFieldOptionOverrideNotFoundError(
                "Field option override was not found."
            )

        if (
            override.game_id != game.id
            or override.game_platform_id != gp.id
            or (field is not None and override.field_id != field.id)
            or (option is not None and override.option_id != option.id)
        ):
            raise GamePlatformFieldOptionOverridePersistenceError(
                "Field option override ownership state changed unexpectedly during lock acquisition."
            )

        return override, game, gp, field, option


def _check_mode_a_uniqueness(
    active_session: Session,
    *,
    gp: GamePlatform,
    option: GameListingFieldOption,
) -> None:
    deleted_ids = collect_deleted_ids(
        active_session,
        GamePlatformFieldOptionOverride,
    )
    excluded_db_ids = set(deleted_ids)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GamePlatformFieldOptionOverride):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if obj in active_session.dirty and obj_id is not None:
            excluded_db_ids.add(obj_id)

        if not _is_mode_a_instance(obj):
            continue
        matches_gp = obj_references_target(
            obj,
            target=gp,
            target_cls=GamePlatform,
            fk_attr_name='game_platform_id',
            rel_attr_name='game_platform',
        )
        matches_opt = obj_references_target(
            obj,
            target=option,
            target_cls=GameListingFieldOption,
            fk_attr_name='option_id',
            rel_attr_name='option',
        )
        if matches_gp and matches_opt:
            raise GamePlatformFieldOptionOverrideConflictError(
                "An inherited option override already exists for this game-platform and option."
            )

    stmt = select(GamePlatformFieldOptionOverride.id).where(
        GamePlatformFieldOptionOverride.game_platform_id == gp.id,
        GamePlatformFieldOptionOverride.option_id == option.id,
    )
    if excluded_db_ids:
        stmt = stmt.where(
            GamePlatformFieldOptionOverride.id.notin_(excluded_db_ids)
        )
    if active_session.execute(stmt.limit(1)).scalar_one_or_none() is not None:
        raise GamePlatformFieldOptionOverrideConflictError(
            "An inherited option override already exists for this game-platform and option."
        )


def _check_mode_b_uniqueness_and_cross_mode_collision(
    active_session: Session,
    *,
    gp: GamePlatform,
    field: GameListingField,
    added_option_value: str,
    exclude_override_id: uuid.UUID | None = None,
) -> None:
    """
    Enforce both:
    1. Same-platform Mode B uniqueness (`game_platform_id`, `field_id`, lower value).
    2. Reverse cross-mode uniqueness against common `GameListingFieldOption` rows
       on `field` (`field_id`, lower value), inspecting pending, dirty, and DB state.
    """
    normalized_value = added_option_value.strip().lower()

    # 1. Mode B uniqueness on (game_platform_id, field_id)
    deleted_override_ids = collect_deleted_ids(
        active_session,
        GamePlatformFieldOptionOverride,
    )
    excluded_db_override_ids = set(deleted_override_ids)
    if exclude_override_id is not None:
        excluded_db_override_ids.add(exclude_override_id)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GamePlatformFieldOptionOverride):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if exclude_override_id is not None and obj_id == exclude_override_id:
            continue
        if obj in active_session.dirty and obj_id is not None:
            excluded_db_override_ids.add(obj_id)

        if _is_mode_a_instance(obj):
            continue
        matches_gp = obj_references_target(
            obj,
            target=gp,
            target_cls=GamePlatform,
            fk_attr_name='game_platform_id',
            rel_attr_name='game_platform',
        )
        matches_field = obj_references_target(
            obj,
            target=field,
            target_cls=GameListingField,
            fk_attr_name='field_id',
            rel_attr_name='field',
        )
        if not (matches_gp and matches_field):
            continue
        candidate_val = getattr(obj, 'added_option_value', None)
        if (
            isinstance(candidate_val, str)
            and candidate_val.strip().lower() == normalized_value
        ):
            raise GamePlatformFieldOptionOverrideConflictError(
                "A platform-added option with this added_option_value already exists for this field on this game-platform."
            )

    mode_b_stmt = select(GamePlatformFieldOptionOverride.id).where(
        GamePlatformFieldOptionOverride.game_platform_id == gp.id,
        GamePlatformFieldOptionOverride.field_id == field.id,
        GamePlatformFieldOptionOverride.option_id.is_(None),
        func.lower(GamePlatformFieldOptionOverride.added_option_value) == normalized_value,
    )
    if excluded_db_override_ids:
        mode_b_stmt = mode_b_stmt.where(
            GamePlatformFieldOptionOverride.id.notin_(excluded_db_override_ids)
        )
    if active_session.execute(mode_b_stmt.limit(1)).scalar_one_or_none() is not None:
        raise GamePlatformFieldOptionOverrideConflictError(
            "A platform-added option with this added_option_value already exists for this field on this game-platform."
        )

    # 2. Reverse cross-mode uniqueness against common GameListingFieldOption rows on `field`
    deleted_option_ids = collect_deleted_ids(
        active_session,
        GameListingFieldOption,
    )
    excluded_db_option_ids = set(deleted_option_ids)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GameListingFieldOption):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if obj in active_session.dirty and obj_id is not None:
            excluded_db_option_ids.add(obj_id)

        if not obj_references_target(
            obj,
            target=field,
            target_cls=GameListingField,
            fk_attr_name='field_id',
            rel_attr_name='field',
        ):
            continue
        common_val = getattr(obj, 'option_value', None)
        if (
            isinstance(common_val, str)
            and common_val.strip().lower() == normalized_value
        ):
            raise GamePlatformFieldOptionOverrideConflictError(
                "This added_option_value conflicts with an existing common listing field option value on this field."
            )

    common_stmt = select(GameListingFieldOption.id).where(
        GameListingFieldOption.field_id == field.id,
        func.lower(GameListingFieldOption.option_value) == normalized_value,
    )
    if excluded_db_option_ids:
        common_stmt = common_stmt.where(
            GameListingFieldOption.id.notin_(excluded_db_option_ids)
        )
    if active_session.execute(common_stmt.limit(1)).scalar_one_or_none() is not None:
        raise GamePlatformFieldOptionOverrideConflictError(
            "This added_option_value conflicts with an existing common listing field option value on this field."
        )


def _execute_two_phase_override_delete(
    active_session: Session,
    *,
    override: GamePlatformFieldOptionOverride,
    gp: GamePlatform,
    coerced_override_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    operation_label: str,
    action_phrase: str,
    description: str,
    dependency_message: str,
) -> None:
    """
    Execute safe two-phase override deletion:
    Phase 1: Record `catalogue.option_override_deleted` before marking `override`
             deleted or mutating `draft_revision` so unrelated pending-object ORM
             hook exceptions are never misattributed as target deletion failures.
    Phase 2: Increment `gp.draft_revision`, delete `override`, flush, and restore
             in-memory state cleanly on flush errors.
    """
    prev_revision = int(gp.draft_revision)
    preexisting_new = set(active_session.new)
    old_values = _override_audit_state(override)
    audit_metadata = _override_audit_metadata(override)

    # Phase 1: audit recording before deletion mark or revision increment.
    try:
        record_audit_event(
            'catalogue.option_override_deleted',
            actor_user_id=actor_user_id,
            resource_type=_OVERRIDE_RESOURCE_TYPE,
            resource_id=override.id,
            description=description,
            old_values=old_values,
            metadata=audit_metadata,
            session=active_session,
        )
    except Exception as exc:
        _expunge_unsaved_audit_logs(active_session, preexisting_new)
        if isinstance(exc, GamePlatformFieldOptionOverrideServiceError):
            raise
        if isinstance(exc, AuditLoggingPersistenceError):
            logger.error(
                "%s failed during audit persistence (override_id=%s, error=%s).",
                operation_label,
                coerced_override_id,
                type(exc).__name__,
            )
            raise GamePlatformFieldOptionOverridePersistenceError(
                f"Could not {action_phrase} due to a database error."
            ) from exc
        if isinstance(exc, AuditLoggingServiceError):
            raise
        if isinstance(exc, (IntegrityError, SQLAlchemyError)):
            logger.error(
                "%s audit flush failed due to a database error (override_id=%s, error=%s).",
                operation_label,
                coerced_override_id,
                type(exc).__name__,
            )
            raise GamePlatformFieldOptionOverridePersistenceError(
                f"Could not {action_phrase} due to a database error."
            ) from exc
        raise

    # Phase 2: apply draft_revision increment and flush target deletion.
    def _restore_phase2_in_memory() -> None:
        if session_tx_is_active(active_session):
            _restore_game_platform_revision(active_session, gp, prev_revision)
            _expunge_unsaved_audit_logs(active_session, preexisting_new)

    gp.draft_revision = prev_revision + 1
    active_session.delete(override)

    try:
        active_session.flush()
    except Exception as exc:
        _restore_phase2_in_memory()
        if isinstance(exc, GamePlatformFieldOptionOverrideServiceError):
            raise
        if _is_override_deletion_hook_for_target(exc, override):
            raise GamePlatformFieldOptionOverrideDependencyError(dependency_message) from exc
        if _is_override_invariant_hook_for_target(exc, override):
            raise GamePlatformFieldOptionOverrideConflictError(str(exc)) from exc
        if isinstance(exc, IntegrityError):
            if _is_override_dependency_integrity_error(
                exc,
                override_id=coerced_override_id,
            ):
                logger.error(
                    "%s blocked by database dependency constraint (override_id=%s, error=%s).",
                    operation_label,
                    coerced_override_id,
                    type(exc).__name__,
                )
                raise GamePlatformFieldOptionOverrideDependencyError(
                    dependency_message
                ) from exc
            logger.error(
                "%s failed due to an unrelated database constraint (override_id=%s, error=%s).",
                operation_label,
                coerced_override_id,
                type(exc).__name__,
            )
            raise GamePlatformFieldOptionOverridePersistenceError(
                f"Could not {action_phrase} due to a database constraint."
            ) from exc
        if isinstance(exc, SQLAlchemyError):
            logger.error(
                "%s failed due to a database error (override_id=%s, error=%s).",
                operation_label,
                coerced_override_id,
                type(exc).__name__,
            )
            raise GamePlatformFieldOptionOverridePersistenceError(
                f"Could not {action_phrase} due to a database error."
            ) from exc
        raise


def get_game_platform_field_option_override(
    override_id: uuid.UUID | str,
    *,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideSnapshot:
    """Retrieve a single `GamePlatformFieldOptionOverride` snapshot by UUID."""
    validate_session_arg(session)
    coerced_override_id = _coerce_override_uuid(override_id, label='override_id')

    def _get(active_session: Session) -> GamePlatformFieldOptionOverrideSnapshot:
        override = active_session.execute(
            select(GamePlatformFieldOptionOverride).where(
                GamePlatformFieldOptionOverride.id == coerced_override_id
            )
        ).scalar_one_or_none()
        if override is None or override in active_session.deleted:
            raise GamePlatformFieldOptionOverrideNotFoundError(
                "Field option override was not found."
            )
        return _build_override_snapshot(override)

    try:
        return run_read(session, _get)
    except GamePlatformFieldOptionOverrideServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Field option override lookup failed due to a database error "
            "(override_id=%s, error=%s).",
            coerced_override_id,
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            "Could not load field option override due to a database error."
        ) from exc


def list_game_platform_field_option_overrides(
    *,
    page: int = 1,
    per_page: int = 20,
    game_id: uuid.UUID | str | None = None,
    game_platform_id: uuid.UUID | str | None = None,
    field_id: uuid.UUID | str | None = None,
    option_id: uuid.UUID | str | None = None,
    mode: str | None = None,
    is_excluded: bool | None = None,
    added_is_active: bool | None = None,
    is_published: bool | None = None,
    search: str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideListResult:
    """
    List Mode A and Mode B `GamePlatformFieldOptionOverride` records with strict
    pagination, mode-consistent filters, wildcard-escaped case-insensitive search,
    and deterministic ordering with explicit `NULLS LAST` and UUID tie-breaker.

    Filter semantics:
    - `is_published` is supported only when `mode='platform_added'` (Mode A rows
      carry no per-row publication marker).
    - `is_excluded` and `option_id` are Mode A filters; supplying them alongside
      `mode='platform_added'` or `added_is_active` raises a validation error, and
      when `mode` is omitted they automatically scope results to Mode A rows so
      Mode B database sentinels (`is_excluded=False`) do not leak.
    - `added_is_active` is a Mode B filter; supplying it alongside
      `mode='inherited_override'` raises a validation error, and when `mode` is
      omitted it automatically scopes results to Mode B rows so Mode A database
      sentinels (`added_is_active=True`) do not leak.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )
    coerced_game_id = (
        _coerce_override_uuid(game_id, label='game_id')
        if game_id is not None
        else None
    )
    coerced_gp_id = (
        _coerce_override_uuid(game_platform_id, label='game_platform_id')
        if game_platform_id is not None
        else None
    )
    coerced_field_id = (
        _coerce_override_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )
    coerced_option_id = (
        _coerce_override_uuid(option_id, label='option_id')
        if option_id is not None
        else None
    )
    normalized_mode = _validate_mode_filter(mode) if mode is not None else None
    validate_optional_bool(
        is_excluded,
        field_name='is_excluded',
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )
    validate_optional_bool(
        added_is_active,
        field_name='added_is_active',
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )
    validate_optional_bool(
        is_published,
        field_name='is_published',
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )

    if is_published is not None and (
        normalized_mode != OVERRIDE_MODE_PLATFORM_ADDED or coerced_option_id is not None
    ):
        raise GamePlatformFieldOptionOverrideValidationError(
            "is_published filter is only supported when mode='platform_added' "
            "because Mode A overrides carry no individual publication marker."
        )
    if (is_excluded is not None or coerced_option_id is not None) and (
        normalized_mode == OVERRIDE_MODE_PLATFORM_ADDED or added_is_active is not None
    ):
        raise GamePlatformFieldOptionOverrideValidationError(
            "Mode A filters (option_id, is_excluded) cannot be combined with Mode B filters."
        )
    if added_is_active is not None and normalized_mode == OVERRIDE_MODE_INHERITED:
        raise GamePlatformFieldOptionOverrideValidationError(
            "added_is_active filter cannot be combined with mode='inherited_override'."
        )

    normalized_search = normalize_search_query(
        search,
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )

    def _list(
        active_session: Session,
    ) -> GamePlatformFieldOptionOverrideListResult:
        filters = []
        if coerced_game_id is not None:
            filters.append(GamePlatformFieldOptionOverride.game_id == coerced_game_id)
        if coerced_gp_id is not None:
            filters.append(
                GamePlatformFieldOptionOverride.game_platform_id == coerced_gp_id
            )
        if coerced_field_id is not None:
            filters.append(GamePlatformFieldOptionOverride.field_id == coerced_field_id)

        if coerced_option_id is not None:
            filters.append(
                GamePlatformFieldOptionOverride.option_id == coerced_option_id
            )
        elif normalized_mode == OVERRIDE_MODE_INHERITED or is_excluded is not None:
            filters.append(GamePlatformFieldOptionOverride.option_id.is_not(None))
        elif (
            normalized_mode == OVERRIDE_MODE_PLATFORM_ADDED
            or added_is_active is not None
        ):
            filters.append(GamePlatformFieldOptionOverride.option_id.is_(None))

        if is_excluded is not None:
            filters.append(
                GamePlatformFieldOptionOverride.is_excluded.is_(is_excluded)
            )
        if added_is_active is not None:
            filters.append(
                GamePlatformFieldOptionOverride.added_is_active.is_(added_is_active)
            )
        if is_published is True:
            filters.append(
                GamePlatformFieldOptionOverride.first_published_at.is_not(None)
            )
        elif is_published is False:
            filters.append(
                GamePlatformFieldOptionOverride.first_published_at.is_(None)
            )

        if normalized_search is not None:
            escaped_search = escape_like_pattern(normalized_search)
            search_pattern = f'%{escaped_search}%'
            filters.append(
                or_(
                    GamePlatformFieldOptionOverride.label_override.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GamePlatformFieldOptionOverride.added_option_value.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GamePlatformFieldOptionOverride.added_option_label.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GameListingFieldOption.option_value.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GameListingFieldOption.option_label.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                )
            )

        count_stmt = (
            select(func.count(GamePlatformFieldOptionOverride.id))
            .select_from(GamePlatformFieldOptionOverride)
            .outerjoin(
                GameListingFieldOption,
                GamePlatformFieldOptionOverride.option_id == GameListingFieldOption.id,
            )
        )
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(active_session.execute(count_stmt).scalar_one())

        order_key_expr = func.coalesce(
            GamePlatformFieldOptionOverride.added_display_order,
            GamePlatformFieldOptionOverride.display_order_override,
        )
        value_key_expr = func.coalesce(
            GamePlatformFieldOptionOverride.added_option_value,
            GameListingFieldOption.option_value,
        )

        rows_stmt = (
            select(GamePlatformFieldOptionOverride)
            .outerjoin(
                GameListingFieldOption,
                GamePlatformFieldOptionOverride.option_id == GameListingFieldOption.id,
            )
            .order_by(
                order_key_expr.asc().nulls_last(),
                value_key_expr.asc().nulls_last(),
                GamePlatformFieldOptionOverride.id.asc(),
            )
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        )
        if filters:
            rows_stmt = rows_stmt.where(*filters)

        rows = active_session.execute(rows_stmt).scalars().all()
        items = tuple(_build_override_snapshot(override) for override in rows)
        return GamePlatformFieldOptionOverrideListResult(
            items=items,
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except GamePlatformFieldOptionOverrideServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Field option override listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise GamePlatformFieldOptionOverridePersistenceError(
            "Could not list field option overrides due to a database error."
        ) from exc


def create_inherited_option_override(
    game_platform_id: uuid.UUID | str,
    option_id: uuid.UUID | str,
    *,
    is_excluded: bool = False,
    label_override: str | None = None,
    display_order_override: int | None = None,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideSnapshot:
    """
    Create a Mode A inherited common-option override for a `GamePlatform` and a
    common (`scope='game'`) `GameListingFieldOption`, increment `GamePlatform.draft_revision`,
    and record `catalogue.option_override_created`.

    Caller-owned sessions are never committed, rolled back, or closed by this service;
    if an operation fails after flushing or mutating the session, the caller must roll
    back its outer transaction before reusing that Session.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_override_uuid(
        game_platform_id,
        label='game_platform_id',
    )
    coerced_option_id = _coerce_override_uuid(option_id, label='option_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)
    validated_is_excluded = validate_required_bool(
        is_excluded,
        field_name='is_excluded',
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )
    validated_label_override = _validate_label_override(label_override)
    validated_display_order_override = _validate_display_order_override(
        display_order_override
    )

    def _create(active_session: Session) -> GamePlatformFieldOptionOverrideSnapshot:
        game, gp, field, option = _lock_game_gp_field_option_for_mode_a_create(
            active_session,
            game_platform_id=coerced_gp_id,
            option_id=coerced_option_id,
        )
        _assert_common_option_capable_field(field)

        with active_session.no_autoflush:
            _check_mode_a_uniqueness(
                active_session,
                gp=gp,
                option=option,
            )

        override = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=field.id,
            parent_scope=FieldScope.GAME,
            option_id=option.id,
            is_excluded=validated_is_excluded,
            label_override=validated_label_override,
            display_order_override=validated_display_order_override,
            added_option_value=None,
            added_option_label=None,
            added_display_order=None,
            added_is_active=True,
            first_published_at=None,
        )
        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        new_values = _override_audit_state(override)
        audit_metadata = _override_audit_metadata(override, field=field)

        active_session.add(override)
        gp.draft_revision = prev_revision + 1

        try:
            record_audit_event(
                'catalogue.option_override_created',
                actor_user_id=coerced_actor_id,
                resource_type=_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"Created inherited option override for option '{option.option_value}' "
                    f"on field '{field.field_key}'."
                ),
                new_values=new_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            if session_tx_is_active(active_session):
                if override in active_session.new:
                    active_session.expunge(override)
                _restore_game_platform_revision(active_session, gp, prev_revision)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)
            _translate_and_raise_write_error(
                exc,
                target_override=override,
                operation_label='Inherited option override creation',
                action_phrase='create inherited option override',
                context_summary=f"gp_id={coerced_gp_id}, option_id={coerced_option_id}",
            )

        active_session.refresh(override)
        return _build_override_snapshot(override)

    try:
        return run_write(session, _create)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Inherited option override creation',
            action_phrase='create inherited option override',
            context_summary=f"gp_id={coerced_gp_id}, option_id={coerced_option_id}",
        )


def update_inherited_option_override(
    override_id: uuid.UUID | str,
    *,
    is_excluded: object = UNSET,
    label_override: object = UNSET,
    display_order_override: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideSnapshot:
    """
    Partially update a Mode A inherited option override (`is_excluded`,
    `label_override`, `display_order_override`). Supports resetting all fields
    to default (`is_excluded=False, label_override=None, display_order_override=None`)
    while retaining the row. Suppresses audit and revision updates on no-op calls.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_override_uuid(override_id, label='override_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)

    validated_is_excluded = (
        validate_required_bool(
            is_excluded,
            field_name='is_excluded',
            error_cls=GamePlatformFieldOptionOverrideValidationError,
        )
        if is_excluded is not UNSET
        else UNSET
    )
    validated_label_override = (
        _validate_label_override(label_override)
        if label_override is not UNSET
        else UNSET
    )
    validated_display_order_override = (
        _validate_display_order_override(display_order_override)
        if display_order_override is not UNSET
        else UNSET
    )

    def _update(active_session: Session) -> GamePlatformFieldOptionOverrideSnapshot:
        override, _, gp, field, _ = _lock_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field_and_option=True,
        )
        if override.option_id is None:
            raise GamePlatformFieldOptionOverrideConflictError(
                "Cannot update a platform-added option using update_inherited_option_override."
            )
        assert field is not None
        _assert_common_option_capable_field(field)

        old_values: dict[str, object] = {}
        new_values: dict[str, object] = {}
        original_attrs: dict[str, object] = {}

        if (
            validated_is_excluded is not UNSET
            and validated_is_excluded is not bool(override.is_excluded)
        ):
            old_values['is_excluded'] = bool(override.is_excluded)
            new_values['is_excluded'] = validated_is_excluded
            original_attrs['is_excluded'] = bool(override.is_excluded)

        if (
            validated_label_override is not UNSET
            and validated_label_override != override.label_override
        ):
            old_values['label_override'] = override.label_override
            new_values['label_override'] = validated_label_override
            original_attrs['label_override'] = override.label_override

        current_display_order = (
            int(override.display_order_override)
            if override.display_order_override is not None
            else None
        )
        if (
            validated_display_order_override is not UNSET
            and validated_display_order_override != current_display_order
        ):
            old_values['display_order_override'] = current_display_order
            new_values['display_order_override'] = validated_display_order_override
            original_attrs['display_order_override'] = override.display_order_override

        if not new_values:
            return _build_override_snapshot(override)

        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        audit_metadata = _override_audit_metadata(override, field=field)

        for attr, new_val in new_values.items():
            setattr(override, attr, new_val)
        gp.draft_revision = prev_revision + 1

        try:
            record_audit_event(
                'catalogue.option_override_updated',
                actor_user_id=coerced_actor_id,
                resource_type=_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"Updated inherited option override '{override.id}' on field '{field.field_key}'."
                ),
                old_values=old_values,
                new_values=new_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            if session_tx_is_active(active_session):
                for attr, orig_val in original_attrs.items():
                    setattr(override, attr, orig_val)
                _restore_game_platform_revision(active_session, gp, prev_revision)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)
            _translate_and_raise_write_error(
                exc,
                target_override=override,
                operation_label='Inherited option override update',
                action_phrase='update inherited option override',
                context_summary=f"override_id={coerced_override_id}",
                translate_unique=False,
            )

        active_session.refresh(override)
        return _build_override_snapshot(override)

    try:
        return run_write(session, _update)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Inherited option override update',
            action_phrase='update inherited option override',
            context_summary=f"override_id={coerced_override_id}",
            translate_unique=False,
        )


def delete_inherited_option_override(
    override_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete a Mode A inherited option override belonging to an
    unpublished `GamePlatform`, using two-phase audit + deletion handling and
    incrementing `GamePlatform.draft_revision`.

    Blocked with `GamePlatformFieldOptionOverrideDependencyError` whenever the
    owning `GamePlatform` has published history.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_override_uuid(override_id, label='override_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)
    dependency_msg = (
        "Inherited option overrides on a published GamePlatform cannot be "
        "permanently deleted; reset override settings in a draft instead."
    )

    def _delete(active_session: Session) -> None:
        override, _, gp, _, _ = _lock_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field_and_option=False,
        )
        if override.option_id is None:
            raise GamePlatformFieldOptionOverrideConflictError(
                "Cannot delete a platform-added option using delete_inherited_option_override."
            )

        with active_session.no_autoflush:
            if is_game_platform_published(active_session, gp.id, target=gp):
                raise GamePlatformFieldOptionOverrideDependencyError(dependency_msg)

        _execute_two_phase_override_delete(
            active_session,
            override=override,
            gp=gp,
            coerced_override_id=coerced_override_id,
            actor_user_id=coerced_actor_id,
            operation_label='Inherited option override deletion',
            action_phrase='delete inherited option override',
            description=f"Deleted inherited option override '{override.id}'.",
            dependency_message=dependency_msg,
        )

    try:
        run_write(session, _delete)
    except Exception as exc:
        _translate_and_raise_delete_commit_error(
            exc,
            coerced_override_id=coerced_override_id,
            operation_label='Inherited option override deletion',
            action_phrase='delete inherited option override',
            dependency_message=dependency_msg,
        )


def create_platform_added_option(
    game_platform_id: uuid.UUID | str,
    field_id: uuid.UUID | str,
    added_option_value: str,
    added_option_label: str,
    *,
    added_display_order: int = 0,
    added_is_active: bool = True,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideSnapshot:
    """
    Create a Mode B platform-added option on a common (`scope='game'`),
    option-capable `GameListingField` for a specific `GamePlatform`, enforcing both
    same-platform uniqueness and reverse cross-mode uniqueness against common
    `GameListingFieldOption` values, incrementing `GamePlatform.draft_revision`,
    and recording `catalogue.option_override_created`.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_override_uuid(
        game_platform_id,
        label='game_platform_id',
    )
    coerced_field_id = _coerce_override_uuid(field_id, label='field_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)
    normalized_value = _validate_added_option_value(added_option_value)
    normalized_label = _validate_added_option_label(added_option_label)
    validated_display_order = _validate_added_display_order(added_display_order)
    validated_is_active = validate_required_bool(
        added_is_active,
        field_name='added_is_active',
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )

    def _create(active_session: Session) -> GamePlatformFieldOptionOverrideSnapshot:
        game, gp, field = _lock_game_gp_field_for_mode_b_create(
            active_session,
            game_platform_id=coerced_gp_id,
            field_id=coerced_field_id,
        )
        _assert_common_option_capable_field(field)

        with active_session.no_autoflush:
            _check_mode_b_uniqueness_and_cross_mode_collision(
                active_session,
                gp=gp,
                field=field,
                added_option_value=normalized_value,
            )

        override = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=field.id,
            parent_scope=FieldScope.GAME,
            option_id=None,
            is_excluded=False,
            label_override=None,
            display_order_override=None,
            added_option_value=normalized_value,
            added_option_label=normalized_label,
            added_display_order=validated_display_order,
            added_is_active=validated_is_active,
            first_published_at=None,
        )
        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        new_values = _override_audit_state(override)
        audit_metadata = _override_audit_metadata(override, field=field)

        active_session.add(override)
        gp.draft_revision = prev_revision + 1

        try:
            record_audit_event(
                'catalogue.option_override_created',
                actor_user_id=coerced_actor_id,
                resource_type=_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"Created platform-added option '{normalized_value}' on field '{field.field_key}'."
                ),
                new_values=new_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            if session_tx_is_active(active_session):
                if override in active_session.new:
                    active_session.expunge(override)
                _restore_game_platform_revision(active_session, gp, prev_revision)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)
            _translate_and_raise_write_error(
                exc,
                target_override=override,
                operation_label='Platform-added option creation',
                action_phrase='create platform-added option',
                context_summary=(
                    f"gp_id={coerced_gp_id}, field_id={coerced_field_id}, "
                    f"added_option_value={normalized_value}"
                ),
            )

        active_session.refresh(override)
        return _build_override_snapshot(override)

    try:
        return run_write(session, _create)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Platform-added option creation',
            action_phrase='create platform-added option',
            context_summary=(
                f"gp_id={coerced_gp_id}, field_id={coerced_field_id}, "
                f"added_option_value={normalized_value}"
            ),
        )


def update_platform_added_option(
    override_id: uuid.UUID | str,
    *,
    added_option_value: object = UNSET,
    added_option_label: object = UNSET,
    added_display_order: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideSnapshot:
    """
    Partially update a Mode B platform-added option (`added_option_value`,
    `added_option_label`, `added_display_order`). Rejects `added_option_value`
    changes once `first_published_at` is set, enforces intra-platform and reverse
    cross-mode uniqueness on value updates, increments `GamePlatform.draft_revision`,
    and suppresses audit/revision updates on no-op calls.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_override_uuid(override_id, label='override_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)

    validated_value = (
        _validate_added_option_value(added_option_value)
        if added_option_value is not UNSET
        else UNSET
    )
    validated_label = (
        _validate_added_option_label(added_option_label)
        if added_option_label is not UNSET
        else UNSET
    )
    validated_display_order = (
        _validate_added_display_order(added_display_order)
        if added_display_order is not UNSET
        else UNSET
    )

    def _update(active_session: Session) -> GamePlatformFieldOptionOverrideSnapshot:
        override, _, gp, field, _ = _lock_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field_and_option=True,
        )
        if override.option_id is not None:
            raise GamePlatformFieldOptionOverrideConflictError(
                "Cannot update an inherited option override using update_platform_added_option."
            )
        assert field is not None
        _assert_common_option_capable_field(field)

        old_values: dict[str, object] = {}
        new_values: dict[str, object] = {}
        original_attrs: dict[str, object] = {}

        if (
            validated_value is not UNSET
            and validated_value != override.added_option_value
        ):
            if override.first_published_at is not None:
                raise GamePlatformFieldOptionOverrideConflictError(
                    "Cannot change added_option_value after the platform-added option has been published."
                )
            with active_session.no_autoflush:
                _check_mode_b_uniqueness_and_cross_mode_collision(
                    active_session,
                    gp=gp,
                    field=field,
                    added_option_value=validated_value,
                    exclude_override_id=override.id,
                )
            old_values['added_option_value'] = override.added_option_value
            new_values['added_option_value'] = validated_value
            original_attrs['added_option_value'] = override.added_option_value

        if (
            validated_label is not UNSET
            and validated_label != override.added_option_label
        ):
            old_values['added_option_label'] = override.added_option_label
            new_values['added_option_label'] = validated_label
            original_attrs['added_option_label'] = override.added_option_label

        current_display_order = (
            int(override.added_display_order)
            if override.added_display_order is not None
            else None
        )
        if (
            validated_display_order is not UNSET
            and validated_display_order != current_display_order
        ):
            old_values['added_display_order'] = current_display_order
            new_values['added_display_order'] = validated_display_order
            original_attrs['added_display_order'] = override.added_display_order

        if not new_values:
            return _build_override_snapshot(override)

        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)

        for attr, new_val in new_values.items():
            setattr(override, attr, new_val)
        gp.draft_revision = prev_revision + 1
        audit_metadata = _override_audit_metadata(override, field=field)

        try:
            record_audit_event(
                'catalogue.option_override_updated',
                actor_user_id=coerced_actor_id,
                resource_type=_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"Updated platform-added option '{override.added_option_value}' "
                    f"on field '{field.field_key}'."
                ),
                old_values=old_values,
                new_values=new_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            if session_tx_is_active(active_session):
                for attr, orig_val in original_attrs.items():
                    setattr(override, attr, orig_val)
                _restore_game_platform_revision(active_session, gp, prev_revision)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)
            _translate_and_raise_write_error(
                exc,
                target_override=override,
                operation_label='Platform-added option update',
                action_phrase='update platform-added option',
                context_summary=f"override_id={coerced_override_id}",
            )

        active_session.refresh(override)
        return _build_override_snapshot(override)

    try:
        return run_write(session, _update)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Platform-added option update',
            action_phrase='update platform-added option',
            context_summary=f"override_id={coerced_override_id}",
        )


def set_platform_added_option_active(
    override_id: uuid.UUID | str,
    added_is_active: bool,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOptionOverrideSnapshot:
    """
    Activate or deactivate a Mode B platform-added option (`added_is_active`),
    incrementing `GamePlatform.draft_revision` and recording
    `catalogue.platform_option_status_changed`. No-op calls skip audit and revision updates.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_override_uuid(override_id, label='override_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)
    validated_active = validate_required_bool(
        added_is_active,
        field_name='added_is_active',
        error_cls=GamePlatformFieldOptionOverrideValidationError,
    )

    def _set_active(
        active_session: Session,
    ) -> GamePlatformFieldOptionOverrideSnapshot:
        override, _, gp, _, _ = _lock_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field_and_option=False,
        )
        if override.option_id is not None:
            raise GamePlatformFieldOptionOverrideConflictError(
                "Cannot change added_is_active on an inherited option override."
            )

        previous_active = bool(override.added_is_active)
        if previous_active is validated_active:
            return _build_override_snapshot(override)

        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        audit_metadata = _override_audit_metadata(override)
        action_verb = 'Activated' if validated_active else 'Deactivated'

        override.added_is_active = validated_active
        gp.draft_revision = prev_revision + 1

        try:
            record_audit_event(
                'catalogue.platform_option_status_changed',
                actor_user_id=coerced_actor_id,
                resource_type=_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"{action_verb} platform-added option '{override.added_option_value}'."
                ),
                old_values={'added_is_active': previous_active},
                new_values={'added_is_active': validated_active},
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            if session_tx_is_active(active_session):
                override.added_is_active = previous_active
                _restore_game_platform_revision(active_session, gp, prev_revision)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)
            _translate_and_raise_write_error(
                exc,
                target_override=override,
                operation_label='Platform-added option status change',
                action_phrase='update platform-added option status',
                context_summary=f"override_id={coerced_override_id}",
                translate_unique=False,
            )

        active_session.refresh(override)
        return _build_override_snapshot(override)

    try:
        return run_write(session, _set_active)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Platform-added option status change',
            action_phrase='update platform-added option status',
            context_summary=f"override_id={coerced_override_id}",
            translate_unique=False,
        )


def delete_platform_added_option(
    override_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unpublished Mode B platform-added option
    (`first_published_at IS NULL`), using two-phase audit + deletion handling and
    incrementing `GamePlatform.draft_revision`.

    Published Mode B records must be deactivated via `set_platform_added_option_active(..., False)`.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_override_uuid(override_id, label='override_id')
    coerced_actor_id = _coerce_optional_override_actor_uuid(actor_user_id)
    dependency_msg = (
        "Published platform-added option records cannot be deleted; "
        "deactivate with set_platform_added_option_active(..., False) instead."
    )

    def _delete(active_session: Session) -> None:
        override, _, gp, _, _ = _lock_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field_and_option=False,
        )
        if override.option_id is not None:
            raise GamePlatformFieldOptionOverrideConflictError(
                "Cannot delete an inherited option override using delete_platform_added_option."
            )
        if override.first_published_at is not None:
            raise GamePlatformFieldOptionOverrideDependencyError(dependency_msg)

        _execute_two_phase_override_delete(
            active_session,
            override=override,
            gp=gp,
            coerced_override_id=coerced_override_id,
            actor_user_id=coerced_actor_id,
            operation_label='Platform-added option deletion',
            action_phrase='delete platform-added option',
            description=f"Deleted platform-added option '{override.added_option_value}'.",
            dependency_message=dependency_msg,
        )

    try:
        run_write(session, _delete)
    except Exception as exc:
        _translate_and_raise_delete_commit_error(
            exc,
            coerced_override_id=coerced_override_id,
            operation_label='Platform-added option deletion',
            action_phrase='delete platform-added option',
            dependency_message=dependency_msg,
        )
