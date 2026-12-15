"""
Catalogue common-field platform override management service for GGX Backend (Phase 3A).

Implements validated CRUD for `GamePlatformFieldOverride` records targeting
common (`scope='game'`) `GameListingField` definitions on a specific
`GamePlatform`, enforcing:
  - strict common-field scope (`scope='game'`) and same-Game ownership;
  - full `text` / `placeholder` / numeric / date / selection / boolean validation
    (including `help_text_override`, `placeholder_override`, and `clear_*` exclusivity);
  - effective min/max bound compatibility against the inherited base field;
  - deterministic locking (`Game -> GamePlatform -> GameListingField -> Override`)
    with `populate_existing=True` and `no_autoflush`;
  - atomic `GamePlatform.draft_revision` increments, audit logging, and two-phase
    publication-guarded deletion;
  - caller-owned vs standalone Session transaction semantics.
"""
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
import logging
from typing import NoReturn
import uuid
from sqlalchemy import func, inspect, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.models._catalogue_utils import (
    ALL_VALIDATION_ATTRS,
    CatalogueImmutabilityError,
    validate_bounded_string,
    validate_date_bound_value,
    validate_non_negative_int,
    validate_numeric_bound,
    validate_regex_pattern_value,
    validate_validation_rules_for_type,
)
from app.models.audit_log import AuditLog
from app.models.game import Game
from app.models.game_listing_field import FieldScope, GameListingField
from app.models.game_platform import GamePlatform, is_game_platform_published
from app.models.game_platform_field_override import GamePlatformFieldOverride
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
    MAX_DESCRIPTION_LENGTH,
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
from app.services.catalogue.field_service import GameListingFieldNotFoundError
from app.services.catalogue.game_platform_service import GamePlatformNotFoundError
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

_MAX_LABEL_OVERRIDE_LENGTH = 120
_MAX_PLACEHOLDER_OVERRIDE_LENGTH = 160
_NUMERIC_AUDIT_QUANTIZER = Decimal('0.0001')
_FIELD_OVERRIDE_RESOURCE_TYPE = 'game_platform_field_override'

_PAIRED_BOUNDS = (
    ('min_length', 'max_length'),
    ('min_value', 'max_value'),
    ('min_date', 'max_date'),
    ('min_selections', 'max_selections'),
)

_TARGET_FIELD_OVERRIDE_DEPENDENCY_FK_CONSTRAINTS: frozenset[str] = frozenset()

_FIELD_OVERRIDE_DELETION_GUARD_HOOKS: dict[str, frozenset[str]] = {
    '/app/models/game_platform_field_override.py': frozenset({
        '_assert_field_override_deletable',
        '_prevent_published_field_override_delete',
    }),
}
_BEFORE_FLUSH_FIELD_OVERRIDE_DELETION_GUARDS: dict[str, frozenset[str]] = {
    '/app/models/game_platform_field_override.py': frozenset({
        '_guard_field_override_on_before_flush',
    }),
}
_FIELD_OVERRIDE_INVARIANT_HOOKS: dict[str, frozenset[str]] = {
    '/app/models/_catalogue_utils.py': frozenset({
        'enforce_publication_marker_and_immutability',
        'assert_published_immutable_attrs_unchanged',
    }),
    '/app/models/game_platform_field_override.py': frozenset({
        '_guard_field_override_on_before_flush',
        '_validate_field_override_before_insert',
        '_enforce_published_field_override_immutability',
        '_validate_relationship_consistency',
        '_validate_override_rules_compatibility',
    }),
}
_CATALOGUE_MODEL_SUBJECT_KEYS = (
    'target',
    'instance',
    'override',
    'ov',
    'obj',
    'record',
    'self',
)


class GamePlatformFieldOverrideServiceError(RuntimeError):
    """Base exception for GamePlatformFieldOverride catalogue service failures."""


class GamePlatformFieldOverrideValidationError(
    GamePlatformFieldOverrideServiceError,
    ValueError,
):
    """Raised when field override service arguments fail validation."""


class GamePlatformFieldOverrideNotFoundError(
    GamePlatformFieldOverrideServiceError,
):
    """Raised when the requested GamePlatformFieldOverride does not exist."""


class GamePlatformFieldOverrideConflictError(
    GamePlatformFieldOverrideServiceError,
):
    """
    Raised when a field override operation violates uniqueness, scope (`game`),
    cross-game ownership, or post-publication immutability rules.
    """


class GamePlatformFieldOverrideDependencyError(
    GamePlatformFieldOverrideServiceError,
):
    """Raised when a field override cannot be deleted due to published state or dependencies."""


class GamePlatformFieldOverridePersistenceError(
    GamePlatformFieldOverrideServiceError,
):
    """Raised when a field override database or audit persistence failure occurs."""


@dataclass(frozen=True, slots=True)
class GamePlatformFieldOverrideSnapshot:
    """Immutable primitive snapshot of a persisted `GamePlatformFieldOverride` record."""

    id: uuid.UUID
    game_id: uuid.UUID
    game_platform_id: uuid.UUID
    field_id: uuid.UUID
    parent_scope: str
    label_override: str | None
    help_text_override: str | None
    clear_help_text: bool
    placeholder_override: str | None
    clear_placeholder: bool
    is_required_override: bool | None
    is_active_override: bool | None
    display_order_override: int | None
    min_length_override: int | None
    max_length_override: int | None
    regex_pattern_override: str | None
    min_value_override: Decimal | None
    max_value_override: Decimal | None
    allow_decimal_override: bool | None
    min_date_override: date | None
    max_date_override: date | None
    min_selections_override: int | None
    max_selections_override: int | None
    first_published_at: datetime | None
    is_published: bool
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GamePlatformFieldOverrideListResult:
    """Paginated immutable query result containing field override snapshots."""

    items: tuple[GamePlatformFieldOverrideSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_field_override_uuid(
    value: object,
    *,
    label: str = 'override_id',
) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=GamePlatformFieldOverrideValidationError,
    )


def _coerce_optional_actor(actor_user_id: uuid.UUID | str | None) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(
        actor_user_id,
        error_cls=GamePlatformFieldOverrideValidationError,
    )


def _validate_label_override(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'label_override',
            _MAX_LABEL_OVERRIDE_LENGTH,
            required=False,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc


def _validate_help_text_override(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'help_text_override',
            MAX_DESCRIPTION_LENGTH,
            required=False,
            allow_blank_to_none=True,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc


def _validate_placeholder_override(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'placeholder_override',
            _MAX_PLACEHOLDER_OVERRIDE_LENGTH,
            required=False,
            allow_blank_to_none=True,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc


def _validate_display_order_override(value: object) -> int | None:
    try:
        return validate_non_negative_int(
            value,
            'display_order_override',
            required=False,
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc


def _validate_single_validation_override(attr: str, value: object) -> object:
    override_attr = f"{attr}_override"
    try:
        if attr in ('min_length', 'min_selections'):
            return validate_non_negative_int(value, override_attr, required=False)
        if attr in ('max_length', 'max_selections'):
            if value is None:
                return None
            parsed = validate_non_negative_int(value, override_attr, required=False)
            if parsed is not None and parsed < 1:
                raise ValueError(f"{override_attr} must be >= 1.")
            return parsed
        if attr == 'regex_pattern':
            return validate_regex_pattern_value(value, 'regex_pattern_override')
        if attr in ('min_value', 'max_value'):
            return validate_numeric_bound(value, override_attr)
        if attr == 'allow_decimal':
            validate_optional_bool(
                value,
                field_name='allow_decimal_override',
                error_cls=GamePlatformFieldOverrideValidationError,
            )
            return value
        if attr in ('min_date', 'max_date'):
            return validate_date_bound_value(value, override_attr)
    except GamePlatformFieldOverrideValidationError:
        raise
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc
    raise AssertionError(f"Unexpected validation attribute: {attr}")


def _validate_clear_exclusivity(
    *,
    clear_help_text: bool,
    help_text_override: str | None,
    clear_placeholder: bool,
    placeholder_override: str | None,
) -> None:
    if clear_help_text and help_text_override is not None:
        raise GamePlatformFieldOverrideValidationError(
            "clear_help_text and help_text_override cannot both be set."
        )
    if clear_placeholder and placeholder_override is not None:
        raise GamePlatformFieldOverrideValidationError(
            "clear_placeholder and placeholder_override cannot both be set."
        )


def _validate_override_rules_against_field(
    field: GameListingField,
    override_values: dict[str, object],
) -> None:
    """
    Validate type compatibility for populated override rules and ensure effective
    paired min/max bounds remain ordered when combined with the parent field.
    """
    try:
        validate_validation_rules_for_type(
            field.field_type,
            override_values,
            attr_suffix='_override',
        )
    except (TypeError, ValueError) as exc:
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc

    for min_attr, max_attr in _PAIRED_BOUNDS:
        eff_min = (
            override_values[min_attr]
            if override_values[min_attr] is not None
            else getattr(field, min_attr)
        )
        eff_max = (
            override_values[max_attr]
            if override_values[max_attr] is not None
            else getattr(field, max_attr)
        )
        if eff_min is not None and eff_max is not None and eff_max < eff_min:  # type: ignore[operator]
            raise GamePlatformFieldOverrideValidationError(
                f"Effective {max_attr} ({eff_max}) cannot be less than effective {min_attr} ({eff_min})."
            )


def _serialize_audit_value(value: object) -> object:
    if isinstance(value, Decimal):
        return str(value.quantize(_NUMERIC_AUDIT_QUANTIZER))
    if isinstance(value, date) and not isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def _build_field_override_snapshot(
    override: GamePlatformFieldOverride,
) -> GamePlatformFieldOverrideSnapshot:
    published_at = (
        ensure_utc(override.first_published_at)
        if override.first_published_at is not None
        else None
    )
    return GamePlatformFieldOverrideSnapshot(
        id=override.id,
        game_id=override.game_id,
        game_platform_id=override.game_platform_id,
        field_id=override.field_id,
        parent_scope=override.parent_scope,
        label_override=override.label_override,
        help_text_override=override.help_text_override,
        clear_help_text=bool(override.clear_help_text),
        placeholder_override=override.placeholder_override,
        clear_placeholder=bool(override.clear_placeholder),
        is_required_override=(
            bool(override.is_required_override)
            if override.is_required_override is not None
            else None
        ),
        is_active_override=(
            bool(override.is_active_override)
            if override.is_active_override is not None
            else None
        ),
        display_order_override=(
            int(override.display_order_override)
            if override.display_order_override is not None
            else None
        ),
        min_length_override=(
            int(override.min_length_override)
            if override.min_length_override is not None
            else None
        ),
        max_length_override=(
            int(override.max_length_override)
            if override.max_length_override is not None
            else None
        ),
        regex_pattern_override=override.regex_pattern_override,
        min_value_override=override.min_value_override,
        max_value_override=override.max_value_override,
        allow_decimal_override=(
            bool(override.allow_decimal_override)
            if override.allow_decimal_override is not None
            else None
        ),
        min_date_override=override.min_date_override,
        max_date_override=override.max_date_override,
        min_selections_override=(
            int(override.min_selections_override)
            if override.min_selections_override is not None
            else None
        ),
        max_selections_override=(
            int(override.max_selections_override)
            if override.max_selections_override is not None
            else None
        ),
        first_published_at=published_at,
        is_published=published_at is not None,
        created_at=ensure_utc(override.created_at),
        updated_at=ensure_utc(override.updated_at),
    )


def _field_override_audit_state(override: GamePlatformFieldOverride) -> dict[str, object]:
    return {
        'game_id': str(override.game_id),
        'game_platform_id': str(override.game_platform_id),
        'field_id': str(override.field_id),
        'parent_scope': override.parent_scope,
        'label_override': override.label_override,
        'help_text_override': override.help_text_override,
        'clear_help_text': bool(override.clear_help_text),
        'placeholder_override': override.placeholder_override,
        'clear_placeholder': bool(override.clear_placeholder),
        'is_required_override': (
            bool(override.is_required_override)
            if override.is_required_override is not None
            else None
        ),
        'is_active_override': (
            bool(override.is_active_override)
            if override.is_active_override is not None
            else None
        ),
        'display_order_override': (
            int(override.display_order_override)
            if override.display_order_override is not None
            else None
        ),
        'min_length_override': (
            int(override.min_length_override)
            if override.min_length_override is not None
            else None
        ),
        'max_length_override': (
            int(override.max_length_override)
            if override.max_length_override is not None
            else None
        ),
        'regex_pattern_override': override.regex_pattern_override,
        'min_value_override': _serialize_audit_value(override.min_value_override),
        'max_value_override': _serialize_audit_value(override.max_value_override),
        'allow_decimal_override': (
            bool(override.allow_decimal_override)
            if override.allow_decimal_override is not None
            else None
        ),
        'min_date_override': _serialize_audit_value(override.min_date_override),
        'max_date_override': _serialize_audit_value(override.max_date_override),
        'min_selections_override': (
            int(override.min_selections_override)
            if override.min_selections_override is not None
            else None
        ),
        'max_selections_override': (
            int(override.max_selections_override)
            if override.max_selections_override is not None
            else None
        ),
    }


def _field_override_audit_metadata(
    override: GamePlatformFieldOverride,
    *,
    field: GameListingField | None = None,
) -> dict[str, object]:
    meta: dict[str, object] = {
        'game_id': str(override.game_id),
        'game_platform_id': str(override.game_platform_id),
        'field_id': str(override.field_id),
    }
    if field is not None:
        meta['field_key'] = field.field_key
        meta['field_type'] = field.field_type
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
        if key in ('self', 'ov') and not isinstance(candidate, GamePlatformFieldOverride):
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


def _is_field_override_deletion_hook_for_target(
    exc: BaseException,
    target_override: GamePlatformFieldOverride,
) -> bool:
    if not isinstance(exc, CatalogueImmutabilityError):
        return False
    in_deletion_hook = (
        _matches_hook_table(exc, _FIELD_OVERRIDE_DELETION_GUARD_HOOKS)
        or (
            _matches_hook_table(exc, _BEFORE_FLUSH_FIELD_OVERRIDE_DELETION_GUARDS)
            and any(
                frame.f_code.co_name == '_guard_field_override_on_before_flush'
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
            **_FIELD_OVERRIDE_DELETION_GUARD_HOOKS,
            **_BEFORE_FLUSH_FIELD_OVERRIDE_DELETION_GUARDS,
        },
    )
    return subject is target_override


def _is_field_override_invariant_hook_for_target(
    exc: BaseException,
    target_override: GamePlatformFieldOverride,
) -> bool:
    if not isinstance(exc, (CatalogueImmutabilityError, ValueError, TypeError)):
        return False
    if not _matches_hook_table(exc, _FIELD_OVERRIDE_INVARIANT_HOOKS):
        return False
    subject = _extract_catalogue_hook_subject(exc, hook_map=_FIELD_OVERRIDE_INVARIANT_HOOKS)
    return subject is target_override


def _translate_field_override_unique_integrity_error(
    exc: IntegrityError,
) -> GamePlatformFieldOverrideConflictError | None:
    if matches_unique_constraint(exc, 'uq_gpfo_gp_id_field_id'):
        return GamePlatformFieldOverrideConflictError(
            "A field override already exists for this listing field on this game-platform."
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


def _is_field_override_dependency_integrity_error(
    exc: IntegrityError,
    *,
    override_id: uuid.UUID,
) -> bool:
    constraint_name = extract_constraint_name(exc)
    if constraint_name is not None:
        return constraint_name in _TARGET_FIELD_OVERRIDE_DEPENDENCY_FK_CONSTRAINTS

    orig = getattr(exc, 'orig', exc)
    orig_msg = str(orig).strip().lower()
    if 'foreign key constraint failed' not in orig_msg:
        return False

    statement = (getattr(exc, 'statement', None) or '').lstrip().lower()
    if not statement.startswith('delete from game_platform_field_overrides'):
        return False

    return _params_reference_override_id(getattr(exc, 'params', None), override_id)


def _translate_and_raise_write_error(
    exc: Exception,
    *,
    target_override: GamePlatformFieldOverride,
    operation_label: str,
    action_phrase: str,
    context_summary: str,
    translate_unique: bool = True,
) -> NoReturn:
    if isinstance(
        exc,
        (
            GamePlatformFieldOverrideServiceError,
            GamePlatformNotFoundError,
            GameListingFieldNotFoundError,
        ),
    ):
        raise exc
    if isinstance(exc, AuditLoggingPersistenceError):
        if translate_unique and isinstance(exc.__cause__, IntegrityError):
            conflict_error = _translate_field_override_unique_integrity_error(
                exc.__cause__
            )
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "%s failed during audit persistence (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            f"Could not {action_phrase} due to a database error."
        ) from exc
    if isinstance(exc, AuditLoggingServiceError):
        raise exc
    if _is_field_override_invariant_hook_for_target(exc, target_override):
        if isinstance(exc, CatalogueImmutabilityError):
            raise GamePlatformFieldOverrideConflictError(str(exc)) from exc
        raise GamePlatformFieldOverrideValidationError(str(exc)) from exc
    if isinstance(exc, IntegrityError):
        if translate_unique:
            conflict_error = _translate_field_override_unique_integrity_error(exc)
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "%s failed due to a database constraint (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            f"Could not {action_phrase} due to a database constraint."
        ) from exc
    if isinstance(exc, SQLAlchemyError):
        logger.error(
            "%s failed due to a database error (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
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
    if isinstance(
        exc,
        (
            GamePlatformFieldOverrideServiceError,
            GamePlatformNotFoundError,
            GameListingFieldNotFoundError,
            AuditLoggingServiceError,
        ),
    ):
        raise exc
    if isinstance(exc, IntegrityError):
        if translate_unique:
            conflict_error = _translate_field_override_unique_integrity_error(exc)
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "%s failed during commit due to a database constraint (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            f"Could not {action_phrase} due to a database constraint."
        ) from exc
    if isinstance(exc, SQLAlchemyError):
        logger.error(
            "%s failed during commit due to a database error (%s, error=%s).",
            operation_label,
            context_summary,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            f"Could not {action_phrase} due to a database error."
        ) from exc
    raise exc


def _lock_game_gp_field_for_override_create(
    active_session: Session,
    *,
    game_platform_id: uuid.UUID,
    field_id: uuid.UUID,
) -> tuple[Game, GamePlatform, GameListingField]:
    """
    Acquire row locks in global order:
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
            raise GamePlatformFieldOverrideConflictError(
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
            raise GamePlatformFieldOverrideConflictError(
                "GamePlatform and listing field belong to different games."
            )

        return game, gp, field


def _lock_field_override_hierarchy(
    active_session: Session,
    *,
    override_id: uuid.UUID,
    lock_field: bool,
) -> tuple[
    GamePlatformFieldOverride,
    Game,
    GamePlatform,
    GameListingField | None,
]:
    """
    Acquire row locks in global order:
        `Game` -> `GamePlatform` (-> `GameListingField`) -> `GamePlatformFieldOverride`
    inside `no_autoflush` with `populate_existing=True`.
    """
    with active_session.no_autoflush:
        meta = active_session.execute(
            select(
                GamePlatformFieldOverride.game_id,
                GamePlatformFieldOverride.game_platform_id,
                GamePlatformFieldOverride.field_id,
            ).where(GamePlatformFieldOverride.id == override_id)
        ).one_or_none()
        if meta is None:
            raise GamePlatformFieldOverrideNotFoundError(
                "Field override was not found."
            )
        meta_game_id, meta_gp_id, meta_field_id = meta

        game = active_session.execute(
            select(Game)
            .where(Game.id == meta_game_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if game is None or game in active_session.deleted:
            raise GamePlatformFieldOverrideNotFoundError(
                "Field override was not found."
            )

        gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == meta_gp_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if gp is None or gp in active_session.deleted:
            raise GamePlatformFieldOverrideNotFoundError(
                "Field override was not found."
            )

        field: GameListingField | None = None
        if lock_field:
            field = active_session.execute(
                select(GameListingField)
                .where(GameListingField.id == meta_field_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one_or_none()
            if field is None or field in active_session.deleted:
                raise GamePlatformFieldOverrideNotFoundError(
                    "Field override was not found."
                )

        override = active_session.execute(
            select(GamePlatformFieldOverride)
            .where(GamePlatformFieldOverride.id == override_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if override is None or override in active_session.deleted:
            raise GamePlatformFieldOverrideNotFoundError(
                "Field override was not found."
            )

        if (
            override.game_id != game.id
            or override.game_platform_id != gp.id
            or (field is not None and override.field_id != field.id)
        ):
            raise GamePlatformFieldOverridePersistenceError(
                "Field override ownership state changed unexpectedly during lock acquisition."
            )

        return override, game, gp, field


def _check_field_override_uniqueness(
    active_session: Session,
    *,
    gp: GamePlatform,
    field: GameListingField,
) -> None:
    deleted_ids = collect_deleted_ids(
        active_session,
        GamePlatformFieldOverride,
    )
    excluded_db_ids = set(deleted_ids)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GamePlatformFieldOverride):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if obj in active_session.dirty and obj_id is not None:
            excluded_db_ids.add(obj_id)

        if (
            obj_references_target(
                obj,
                target=gp,
                target_cls=GamePlatform,
                fk_attr_name='game_platform_id',
                rel_attr_name='game_platform',
            )
            and obj_references_target(
                obj,
                target=field,
                target_cls=GameListingField,
                fk_attr_name='field_id',
                rel_attr_name='field',
            )
        ):
            raise GamePlatformFieldOverrideConflictError(
                "A field override already exists for this listing field on this game-platform."
            )

    stmt = select(GamePlatformFieldOverride.id).where(
        GamePlatformFieldOverride.game_platform_id == gp.id,
        GamePlatformFieldOverride.field_id == field.id,
    )
    if excluded_db_ids:
        stmt = stmt.where(
            GamePlatformFieldOverride.id.notin_(excluded_db_ids)
        )
    if active_session.execute(stmt.limit(1)).scalar_one_or_none() is not None:
        raise GamePlatformFieldOverrideConflictError(
            "A field override already exists for this listing field on this game-platform."
        )


def get_game_platform_field_override(
    override_id: uuid.UUID | str,
    *,
    session: Session | None = None,
) -> GamePlatformFieldOverrideSnapshot:
    """Retrieve a single `GamePlatformFieldOverride` snapshot by UUID."""
    validate_session_arg(session)
    coerced_override_id = _coerce_field_override_uuid(
        override_id,
        label='override_id',
    )

    def _get(active_session: Session) -> GamePlatformFieldOverrideSnapshot:
        override = active_session.execute(
            select(GamePlatformFieldOverride).where(
                GamePlatformFieldOverride.id == coerced_override_id
            )
        ).scalar_one_or_none()
        if override is None or override in active_session.deleted:
            raise GamePlatformFieldOverrideNotFoundError(
                "Field override was not found."
            )
        return _build_field_override_snapshot(override)

    try:
        return run_read(session, _get)
    except GamePlatformFieldOverrideServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Field override lookup failed due to a database error "
            "(override_id=%s, error=%s).",
            coerced_override_id,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            "Could not load field override due to a database error."
        ) from exc


def list_game_platform_field_overrides(
    *,
    page: int = 1,
    per_page: int = 20,
    game_id: uuid.UUID | str | None = None,
    game_platform_id: uuid.UUID | str | None = None,
    field_id: uuid.UUID | str | None = None,
    is_active_override: bool | None = None,
    is_required_override: bool | None = None,
    is_published: bool | None = None,
    search: str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOverrideListResult:
    """
    List `GamePlatformFieldOverride` records with strict pagination, optional
    filtering, wildcard-escaped case-insensitive search across override text and
    parent field key/label, and deterministic effective ordering.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    coerced_game_id = (
        _coerce_field_override_uuid(game_id, label='game_id')
        if game_id is not None
        else None
    )
    coerced_gp_id = (
        _coerce_field_override_uuid(game_platform_id, label='game_platform_id')
        if game_platform_id is not None
        else None
    )
    coerced_field_id = (
        _coerce_field_override_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )
    validate_optional_bool(
        is_active_override,
        field_name='is_active_override',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    validate_optional_bool(
        is_required_override,
        field_name='is_required_override',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    validate_optional_bool(
        is_published,
        field_name='is_published',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    normalized_search = normalize_search_query(
        search,
        error_cls=GamePlatformFieldOverrideValidationError,
    )

    def _list(active_session: Session) -> GamePlatformFieldOverrideListResult:
        filters = []
        if coerced_game_id is not None:
            filters.append(GamePlatformFieldOverride.game_id == coerced_game_id)
        if coerced_gp_id is not None:
            filters.append(
                GamePlatformFieldOverride.game_platform_id == coerced_gp_id
            )
        if coerced_field_id is not None:
            filters.append(GamePlatformFieldOverride.field_id == coerced_field_id)
        if is_active_override is not None:
            filters.append(
                GamePlatformFieldOverride.is_active_override.is_(is_active_override)
            )
        if is_required_override is not None:
            filters.append(
                GamePlatformFieldOverride.is_required_override.is_(
                    is_required_override
                )
            )
        if is_published is True:
            filters.append(
                GamePlatformFieldOverride.first_published_at.is_not(None)
            )
        elif is_published is False:
            filters.append(
                GamePlatformFieldOverride.first_published_at.is_(None)
            )
        if normalized_search is not None:
            escaped_search = escape_like_pattern(normalized_search)
            search_pattern = f'%{escaped_search}%'
            filters.append(
                or_(
                    GamePlatformFieldOverride.label_override.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GamePlatformFieldOverride.help_text_override.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GamePlatformFieldOverride.placeholder_override.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GameListingField.field_key.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                    GameListingField.label.ilike(
                        search_pattern,
                        escape='\\',
                    ),
                )
            )

        count_stmt = (
            select(func.count(GamePlatformFieldOverride.id))
            .select_from(GamePlatformFieldOverride)
            .join(
                GameListingField,
                GamePlatformFieldOverride.field_id == GameListingField.id,
            )
        )
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(active_session.execute(count_stmt).scalar_one())

        effective_order_expr = func.coalesce(
            GamePlatformFieldOverride.display_order_override,
            GameListingField.display_order,
        )
        rows_stmt = (
            select(GamePlatformFieldOverride)
            .join(
                GameListingField,
                GamePlatformFieldOverride.field_id == GameListingField.id,
            )
            .order_by(
                effective_order_expr.asc(),
                GameListingField.field_key.asc(),
                GamePlatformFieldOverride.id.asc(),
            )
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        )
        if filters:
            rows_stmt = rows_stmt.where(*filters)

        rows = active_session.execute(rows_stmt).scalars().all()
        items = tuple(_build_field_override_snapshot(ov) for ov in rows)
        return GamePlatformFieldOverrideListResult(
            items=items,
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except GamePlatformFieldOverrideServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Field override listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            "Could not list field overrides due to a database error."
        ) from exc


def create_game_platform_field_override(
    game_platform_id: uuid.UUID | str,
    field_id: uuid.UUID | str,
    *,
    label_override: str | None = None,
    help_text_override: str | None = None,
    clear_help_text: bool = False,
    placeholder_override: str | None = None,
    clear_placeholder: bool = False,
    is_required_override: bool | None = None,
    is_active_override: bool | None = None,
    display_order_override: int | None = None,
    min_length_override: int | None = None,
    max_length_override: int | None = None,
    regex_pattern_override: str | None = None,
    min_value_override: Decimal | int | float | str | None = None,
    max_value_override: Decimal | int | float | str | None = None,
    allow_decimal_override: bool | None = None,
    min_date_override: date | None = None,
    max_date_override: date | None = None,
    min_selections_override: int | None = None,
    max_selections_override: int | None = None,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOverrideSnapshot:
    """
    Create a platform-specific `GamePlatformFieldOverride` for a common (`scope='game'`)
    `GameListingField` belonging to the same `Game`, increment `GamePlatform.draft_revision`,
    and record `catalogue.game_platform_field_override_created`.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_field_override_uuid(
        game_platform_id,
        label='game_platform_id',
    )
    coerced_field_id = _coerce_field_override_uuid(field_id, label='field_id')
    coerced_actor_id = _coerce_optional_actor(actor_user_id)

    validated_label = _validate_label_override(label_override)
    validated_help_text = _validate_help_text_override(help_text_override)
    validated_clear_help_text = validate_required_bool(
        clear_help_text,
        field_name='clear_help_text',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    validated_placeholder = _validate_placeholder_override(placeholder_override)
    validated_clear_placeholder = validate_required_bool(
        clear_placeholder,
        field_name='clear_placeholder',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    _validate_clear_exclusivity(
        clear_help_text=validated_clear_help_text,
        help_text_override=validated_help_text,
        clear_placeholder=validated_clear_placeholder,
        placeholder_override=validated_placeholder,
    )
    validate_optional_bool(
        is_required_override,
        field_name='is_required_override',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    validate_optional_bool(
        is_active_override,
        field_name='is_active_override',
        error_cls=GamePlatformFieldOverrideValidationError,
    )
    validated_display_order = _validate_display_order_override(display_order_override)

    raw_validation_args: dict[str, object] = {
        'min_length': min_length_override,
        'max_length': max_length_override,
        'regex_pattern': regex_pattern_override,
        'min_value': min_value_override,
        'max_value': max_value_override,
        'allow_decimal': allow_decimal_override,
        'min_date': min_date_override,
        'max_date': max_date_override,
        'min_selections': min_selections_override,
        'max_selections': max_selections_override,
    }
    validated_rules: dict[str, object] = {
        attr: _validate_single_validation_override(attr, val)
        for attr, val in raw_validation_args.items()
    }

    def _create(active_session: Session) -> GamePlatformFieldOverrideSnapshot:
        game, gp, field = _lock_game_gp_field_for_override_create(
            active_session,
            game_platform_id=coerced_gp_id,
            field_id=coerced_field_id,
        )
        if field.scope != FieldScope.GAME:
            raise GamePlatformFieldOverrideConflictError(
                "GamePlatformFieldOverride can only target common ('game') fields."
            )
        _validate_override_rules_against_field(field, validated_rules)

        with active_session.no_autoflush:
            _check_field_override_uniqueness(
                active_session,
                gp=gp,
                field=field,
            )

        override = GamePlatformFieldOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=field.id,
            parent_scope=FieldScope.GAME,
            label_override=validated_label,
            help_text_override=validated_help_text,
            clear_help_text=validated_clear_help_text,
            placeholder_override=validated_placeholder,
            clear_placeholder=validated_clear_placeholder,
            is_required_override=is_required_override,
            is_active_override=is_active_override,
            display_order_override=validated_display_order,
            min_length_override=validated_rules['min_length'],
            max_length_override=validated_rules['max_length'],
            regex_pattern_override=validated_rules['regex_pattern'],
            min_value_override=validated_rules['min_value'],
            max_value_override=validated_rules['max_value'],
            allow_decimal_override=validated_rules['allow_decimal'],
            min_date_override=validated_rules['min_date'],
            max_date_override=validated_rules['max_date'],
            min_selections_override=validated_rules['min_selections'],
            max_selections_override=validated_rules['max_selections'],
            first_published_at=None,
        )
        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        new_values = _field_override_audit_state(override)
        audit_metadata = _field_override_audit_metadata(override, field=field)

        active_session.add(override)
        gp.draft_revision = prev_revision + 1

        try:
            record_audit_event(
                'catalogue.game_platform_field_override_created',
                actor_user_id=coerced_actor_id,
                resource_type=_FIELD_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"Created field override for '{field.field_key}' on game-platform '{gp.id}'."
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
                operation_label='Field override creation',
                action_phrase='create field override',
                context_summary=f"gp_id={coerced_gp_id}, field_id={coerced_field_id}",
            )

        active_session.refresh(override)
        return _build_field_override_snapshot(override)

    try:
        return run_write(session, _create)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Field override creation',
            action_phrase='create field override',
            context_summary=f"gp_id={coerced_gp_id}, field_id={coerced_field_id}",
        )


def update_game_platform_field_override(
    override_id: uuid.UUID | str,
    *,
    label_override: object = UNSET,
    help_text_override: object = UNSET,
    clear_help_text: object = UNSET,
    placeholder_override: object = UNSET,
    clear_placeholder: object = UNSET,
    is_required_override: object = UNSET,
    is_active_override: object = UNSET,
    display_order_override: object = UNSET,
    min_length_override: object = UNSET,
    max_length_override: object = UNSET,
    regex_pattern_override: object = UNSET,
    min_value_override: object = UNSET,
    max_value_override: object = UNSET,
    allow_decimal_override: object = UNSET,
    min_date_override: object = UNSET,
    max_date_override: object = UNSET,
    min_selections_override: object = UNSET,
    max_selections_override: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformFieldOverrideSnapshot:
    """
    Partially update a `GamePlatformFieldOverride`, validating text/clear-flag
    exclusivity and field-type/effective-bound compatibility. Suppresses audit and
    revision increments when no attribute actually changes.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_field_override_uuid(
        override_id,
        label='override_id',
    )
    coerced_actor_id = _coerce_optional_actor(actor_user_id)

    validated_label = (
        _validate_label_override(label_override)
        if label_override is not UNSET
        else UNSET
    )
    validated_help_text = (
        _validate_help_text_override(help_text_override)
        if help_text_override is not UNSET
        else UNSET
    )
    validated_clear_help_text = (
        validate_required_bool(
            clear_help_text,
            field_name='clear_help_text',
            error_cls=GamePlatformFieldOverrideValidationError,
        )
        if clear_help_text is not UNSET
        else UNSET
    )
    validated_placeholder = (
        _validate_placeholder_override(placeholder_override)
        if placeholder_override is not UNSET
        else UNSET
    )
    validated_clear_placeholder = (
        validate_required_bool(
            clear_placeholder,
            field_name='clear_placeholder',
            error_cls=GamePlatformFieldOverrideValidationError,
        )
        if clear_placeholder is not UNSET
        else UNSET
    )
    if is_required_override is not UNSET:
        validate_optional_bool(
            is_required_override,
            field_name='is_required_override',
            error_cls=GamePlatformFieldOverrideValidationError,
        )
    if is_active_override is not UNSET:
        validate_optional_bool(
            is_active_override,
            field_name='is_active_override',
            error_cls=GamePlatformFieldOverrideValidationError,
        )
    validated_display_order = (
        _validate_display_order_override(display_order_override)
        if display_order_override is not UNSET
        else UNSET
    )

    raw_rule_updates: dict[str, object] = {
        'min_length': min_length_override,
        'max_length': max_length_override,
        'regex_pattern': regex_pattern_override,
        'min_value': min_value_override,
        'max_value': max_value_override,
        'allow_decimal': allow_decimal_override,
        'min_date': min_date_override,
        'max_date': max_date_override,
        'min_selections': min_selections_override,
        'max_selections': max_selections_override,
    }
    validated_rule_updates: dict[str, object] = {
        attr: (
            _validate_single_validation_override(attr, val)
            if val is not UNSET
            else UNSET
        )
        for attr, val in raw_rule_updates.items()
    }

    def _update(active_session: Session) -> GamePlatformFieldOverrideSnapshot:
        override, _, gp, field = _lock_field_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field=True,
        )
        assert field is not None
        if field.scope != FieldScope.GAME:
            raise GamePlatformFieldOverrideConflictError(
                "GamePlatformFieldOverride can only target common ('game') fields."
            )

        final_clear_help = (
            bool(validated_clear_help_text)
            if validated_clear_help_text is not UNSET
            else bool(override.clear_help_text)
        )
        final_help_text = (
            validated_help_text
            if validated_help_text is not UNSET
            else override.help_text_override
        )
        final_clear_placeholder = (
            bool(validated_clear_placeholder)
            if validated_clear_placeholder is not UNSET
            else bool(override.clear_placeholder)
        )
        final_placeholder = (
            validated_placeholder
            if validated_placeholder is not UNSET
            else override.placeholder_override
        )
        _validate_clear_exclusivity(
            clear_help_text=final_clear_help,
            help_text_override=final_help_text,  # type: ignore[arg-type]
            clear_placeholder=final_clear_placeholder,
            placeholder_override=final_placeholder,  # type: ignore[arg-type]
        )

        candidate_rules: dict[str, object] = {}
        for attr in ALL_VALIDATION_ATTRS:
            if validated_rule_updates[attr] is not UNSET:
                candidate_rules[attr] = validated_rule_updates[attr]
            else:
                candidate_rules[attr] = getattr(override, f"{attr}_override")
        _validate_override_rules_against_field(field, candidate_rules)

        candidate_attrs: dict[str, object] = {}
        if validated_label is not UNSET:
            candidate_attrs['label_override'] = validated_label
        if validated_help_text is not UNSET:
            candidate_attrs['help_text_override'] = validated_help_text
        if validated_clear_help_text is not UNSET:
            candidate_attrs['clear_help_text'] = validated_clear_help_text
        if validated_placeholder is not UNSET:
            candidate_attrs['placeholder_override'] = validated_placeholder
        if validated_clear_placeholder is not UNSET:
            candidate_attrs['clear_placeholder'] = validated_clear_placeholder
        if is_required_override is not UNSET:
            candidate_attrs['is_required_override'] = is_required_override
        if is_active_override is not UNSET:
            candidate_attrs['is_active_override'] = is_active_override
        if validated_display_order is not UNSET:
            candidate_attrs['display_order_override'] = validated_display_order
        for attr in ALL_VALIDATION_ATTRS:
            if validated_rule_updates[attr] is not UNSET:
                candidate_attrs[f"{attr}_override"] = validated_rule_updates[attr]

        old_values: dict[str, object] = {}
        new_values: dict[str, object] = {}
        original_attrs: dict[str, object] = {}

        for attr_name, candidate_val in candidate_attrs.items():
            current_val = getattr(override, attr_name)
            if isinstance(current_val, Decimal) and isinstance(candidate_val, Decimal):
                changed = (
                    current_val.quantize(_NUMERIC_AUDIT_QUANTIZER)
                    != candidate_val.quantize(_NUMERIC_AUDIT_QUANTIZER)
                )
            elif attr_name in (
                'clear_help_text',
                'clear_placeholder',
            ):
                changed = bool(current_val) is not bool(candidate_val)
            elif isinstance(current_val, bool) or isinstance(candidate_val, bool):
                changed = current_val is not candidate_val
            else:
                changed = current_val != candidate_val

            if changed:
                old_values[attr_name] = _serialize_audit_value(current_val)
                new_values[attr_name] = _serialize_audit_value(candidate_val)
                original_attrs[attr_name] = current_val
                setattr(override, attr_name, candidate_val)

        if not new_values:
            return _build_field_override_snapshot(override)

        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        gp.draft_revision = prev_revision + 1
        audit_metadata = _field_override_audit_metadata(override, field=field)

        try:
            record_audit_event(
                'catalogue.game_platform_field_override_updated',
                actor_user_id=coerced_actor_id,
                resource_type=_FIELD_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=(
                    f"Updated field override '{override.id}' for field '{field.field_key}'."
                ),
                old_values=old_values,
                new_values=new_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            if session_tx_is_active(active_session):
                for attr_name, orig_val in original_attrs.items():
                    setattr(override, attr_name, orig_val)
                _restore_game_platform_revision(active_session, gp, prev_revision)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)
            _translate_and_raise_write_error(
                exc,
                target_override=override,
                operation_label='Field override update',
                action_phrase='update field override',
                context_summary=f"override_id={coerced_override_id}",
                translate_unique=False,
            )

        active_session.refresh(override)
        return _build_field_override_snapshot(override)

    try:
        return run_write(session, _update)
    except Exception as exc:
        _translate_and_raise_commit_error(
            exc,
            operation_label='Field override update',
            action_phrase='update field override',
            context_summary=f"override_id={coerced_override_id}",
            translate_unique=False,
        )


def delete_game_platform_field_override(
    override_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unpublished `GamePlatformFieldOverride` belonging to
    an unpublished `GamePlatform` using two-phase audit + deletion handling,
    and increment `GamePlatform.draft_revision`.

    Blocked with `GamePlatformFieldOverrideDependencyError` when `override` has
    `first_published_at` set or its owning `GamePlatform` has published history.
    """
    validate_session_arg(session)
    coerced_override_id = _coerce_field_override_uuid(
        override_id,
        label='override_id',
    )
    coerced_actor_id = _coerce_optional_actor(actor_user_id)
    dependency_msg = (
        "Published GamePlatformFieldOverride records (or overrides on a published "
        "GamePlatform) cannot be deleted; deactivate with is_active_override=False instead."
    )

    def _delete(active_session: Session) -> None:
        override, _, gp, _ = _lock_field_override_hierarchy(
            active_session,
            override_id=coerced_override_id,
            lock_field=False,
        )
        with active_session.no_autoflush:
            if override.first_published_at is not None or is_game_platform_published(
                active_session, gp.id, target=gp
            ):
                raise GamePlatformFieldOverrideDependencyError(dependency_msg)

        prev_revision = int(gp.draft_revision)
        preexisting_new = set(active_session.new)
        old_values = _field_override_audit_state(override)
        audit_metadata = _field_override_audit_metadata(override)

        # Phase 1: audit recording before deletion mark or revision increment.
        try:
            record_audit_event(
                'catalogue.game_platform_field_override_deleted',
                actor_user_id=coerced_actor_id,
                resource_type=_FIELD_OVERRIDE_RESOURCE_TYPE,
                resource_id=override.id,
                description=f"Deleted field override '{override.id}'.",
                old_values=old_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            _expunge_unsaved_audit_logs(active_session, preexisting_new)
            if isinstance(exc, GamePlatformFieldOverrideServiceError):
                raise
            if isinstance(exc, AuditLoggingPersistenceError):
                logger.error(
                    "Field override deletion failed during audit persistence "
                    "(override_id=%s, error=%s).",
                    coerced_override_id,
                    type(exc).__name__,
                )
                raise GamePlatformFieldOverridePersistenceError(
                    "Could not delete field override due to a database error."
                ) from exc
            if isinstance(exc, AuditLoggingServiceError):
                raise
            if isinstance(exc, (IntegrityError, SQLAlchemyError)):
                logger.error(
                    "Field override deletion audit flush failed due to a database error "
                    "(override_id=%s, error=%s).",
                    coerced_override_id,
                    type(exc).__name__,
                )
                raise GamePlatformFieldOverridePersistenceError(
                    "Could not delete field override due to a database error."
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
            if isinstance(exc, GamePlatformFieldOverrideServiceError):
                raise
            if _is_field_override_deletion_hook_for_target(exc, override):
                raise GamePlatformFieldOverrideDependencyError(dependency_msg) from exc
            if _is_field_override_invariant_hook_for_target(exc, override):
                raise GamePlatformFieldOverrideConflictError(str(exc)) from exc
            if isinstance(exc, IntegrityError):
                if _is_field_override_dependency_integrity_error(
                    exc,
                    override_id=coerced_override_id,
                ):
                    logger.error(
                        "Field override deletion blocked by database dependency constraint "
                        "(override_id=%s, error=%s).",
                        coerced_override_id,
                        type(exc).__name__,
                    )
                    raise GamePlatformFieldOverrideDependencyError(dependency_msg) from exc
                logger.error(
                    "Field override deletion failed due to an unrelated database constraint "
                    "(override_id=%s, error=%s).",
                    coerced_override_id,
                    type(exc).__name__,
                )
                raise GamePlatformFieldOverridePersistenceError(
                    "Could not delete field override due to a database constraint."
                ) from exc
            if isinstance(exc, SQLAlchemyError):
                logger.error(
                    "Field override deletion failed due to a database error "
                    "(override_id=%s, error=%s).",
                    coerced_override_id,
                    type(exc).__name__,
                )
                raise GamePlatformFieldOverridePersistenceError(
                    "Could not delete field override due to a database error."
                ) from exc
            raise

    try:
        run_write(session, _delete)
    except (GamePlatformFieldOverrideServiceError, AuditLoggingServiceError):
        raise
    except IntegrityError as exc:
        if _is_field_override_dependency_integrity_error(
            exc, override_id=coerced_override_id
        ):
            logger.error(
                "Field override deletion blocked during commit by database constraint "
                "(override_id=%s, error=%s).",
                coerced_override_id,
                type(exc).__name__,
            )
            raise GamePlatformFieldOverrideDependencyError(dependency_msg) from exc
        logger.error(
            "Field override deletion failed during commit due to an unrelated constraint "
            "(override_id=%s, error=%s).",
            coerced_override_id,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            "Could not delete field override due to a database constraint."
        ) from exc
    except SQLAlchemyError as exc:
        logger.error(
            "Field override deletion failed during commit due to a database error "
            "(override_id=%s, error=%s).",
            coerced_override_id,
            type(exc).__name__,
        )
        raise GamePlatformFieldOverridePersistenceError(
            "Could not delete field override due to a database error."
        ) from exc
