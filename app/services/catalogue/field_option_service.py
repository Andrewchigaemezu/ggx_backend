"""
Catalogue listing field option management service for GGX Backend (Phase 3A).

Implements validated CRUD, status transitions, cross-mode option_value
uniqueness enforcement, deterministic locking, atomic `GamePlatform.draft_revision`
updates, audit logging integration, and explicit caller-owned vs standalone
transaction ownership semantics for `GameListingFieldOption` records.
"""
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import logging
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
from app.models.game_platform import GamePlatform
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
from app.services.catalogue.field_service import GameListingFieldNotFoundError
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

_MAX_OPTION_VALUE_LENGTH = 64
_MAX_OPTION_LABEL_LENGTH = 120
_TARGET_OPTION_DEPENDENCY_FK_CONSTRAINTS = frozenset({
    'fk_gpfoo_option_id_field_id',
})

_OPTION_DELETION_GUARD_HOOKS: dict[str, frozenset[str]] = {
    '/app/models/game_listing_field_option.py': frozenset({
        '_assert_option_deletable',
        '_prevent_published_option_delete',
    }),
    '/app/models/game_platform_field_option_override.py': frozenset({
        '_assert_option_override_deletable',
    }),
}
_BEFORE_FLUSH_OPTION_DELETION_GUARDS: dict[str, frozenset[str]] = {
    '/app/models/game_listing_field_option.py': frozenset({
        '_guard_option_on_before_flush',
    }),
}
_OPTION_INVARIANT_HOOKS: dict[str, frozenset[str]] = {
    '/app/models/_catalogue_utils.py': frozenset({
        'enforce_publication_marker_and_immutability',
    }),
    '/app/models/game_listing_field_option.py': frozenset({
        '_guard_option_on_before_flush',
        '_validate_option_field_consistency_and_type',
        '_validate_option_parent_field_type',
        '_enforce_published_option_immutability',
    }),
}
_CATALOGUE_MODEL_SUBJECT_KEYS = (
    'target',
    'instance',
    'option',
    'override',
    'obj',
    'record',
)


class GameListingFieldOptionServiceError(RuntimeError):
    """Base exception for GameListingFieldOption catalogue service failures."""


class GameListingFieldOptionValidationError(
    GameListingFieldOptionServiceError,
    ValueError,
):
    """Raised when GameListingFieldOption service arguments fail validation."""


class GameListingFieldOptionNotFoundError(GameListingFieldOptionServiceError):
    """Raised when the requested GameListingFieldOption does not exist."""


class GameListingFieldOptionConflictError(GameListingFieldOptionServiceError):
    """Raised when a listing field option violates uniqueness or state/immutability rules."""


class GameListingFieldOptionDependencyError(GameListingFieldOptionServiceError):
    """Raised when a listing field option cannot be deleted due to published state or dependencies."""


class GameListingFieldOptionPersistenceError(GameListingFieldOptionServiceError):
    """Raised when a listing field option database or audit persistence failure occurs."""


@dataclass(frozen=True, slots=True)
class GameListingFieldOptionSnapshot:
    """Immutable primitive snapshot of a persisted GameListingFieldOption record."""

    id: uuid.UUID
    field_id: uuid.UUID
    game_id: uuid.UUID
    game_platform_id: uuid.UUID | None
    scope: str
    option_value: str
    option_label: str
    display_order: int
    is_active: bool
    first_published_at: datetime | None
    is_published: bool
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GameListingFieldOptionListResult:
    """Paginated immutable query result containing GameListingFieldOption snapshots."""

    items: tuple[GameListingFieldOptionSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_option_uuid(
    value: uuid.UUID | str,
    *,
    label: str = 'option_id',
) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=GameListingFieldOptionValidationError,
    )


def _coerce_optional_option_actor_uuid(
    actor_user_id: uuid.UUID | str | None,
) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(
        actor_user_id,
        error_cls=GameListingFieldOptionValidationError,
    )


def _validate_option_value(value: object) -> str:
    try:
        return validate_snake_case_identifier(
            value,
            'option_value',
            max_length=_MAX_OPTION_VALUE_LENGTH,
        )
    except (TypeError, ValueError) as exc:
        raise GameListingFieldOptionValidationError(str(exc)) from exc


def _validate_option_label(value: object) -> str:
    try:
        validated = validate_bounded_string(
            value,
            'option_label',
            _MAX_OPTION_LABEL_LENGTH,
            required=True,
        )
    except (TypeError, ValueError) as exc:
        raise GameListingFieldOptionValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _validate_display_order(value: object) -> int:
    try:
        validated = validate_non_negative_int(value, 'display_order', required=True)
    except (TypeError, ValueError) as exc:
        raise GameListingFieldOptionValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _build_option_snapshot(
    option: GameListingFieldOption,
    *,
    field: GameListingField | None = None,
) -> GameListingFieldOptionSnapshot:
    resolved_field = field if field is not None else option.field
    first_published_at = (
        ensure_utc(option.first_published_at)
        if option.first_published_at is not None
        else None
    )
    return GameListingFieldOptionSnapshot(
        id=option.id,
        field_id=option.field_id,
        game_id=resolved_field.game_id,
        game_platform_id=resolved_field.game_platform_id,
        scope=resolved_field.scope,
        option_value=option.option_value,
        option_label=option.option_label,
        display_order=int(option.display_order),
        is_active=bool(option.is_active),
        first_published_at=first_published_at,
        is_published=first_published_at is not None,
        created_at=ensure_utc(option.created_at),
        updated_at=ensure_utc(option.updated_at),
    )


def _option_audit_state(
    option: GameListingFieldOption,
    *,
    field: GameListingField | None = None,
) -> dict[str, object]:
    resolved_field = field if field is not None else option.field
    return {
        'field_id': str(option.field_id),
        'game_id': str(resolved_field.game_id),
        'game_platform_id': (
            str(resolved_field.game_platform_id)
            if resolved_field.game_platform_id is not None
            else None
        ),
        'scope': resolved_field.scope,
        'option_value': option.option_value,
        'option_label': option.option_label,
        'display_order': int(option.display_order),
        'is_active': bool(option.is_active),
    }


def _option_audit_metadata(
    option: GameListingFieldOption,
    *,
    field: GameListingField,
    affected_game_platform_ids: list[str],
) -> dict[str, object]:
    return {
        'field_id': str(field.id),
        'field_key': field.field_key,
        'game_id': str(field.game_id),
        'game_platform_id': (
            str(field.game_platform_id)
            if field.game_platform_id is not None
            else None
        ),
        'scope': field.scope,
        'option_value': option.option_value,
        'affected_game_platform_ids': affected_game_platform_ids,
    }


def _expunge_unsaved_audit_logs(
    active_session: Session,
    preexisting_new: set[object],
) -> None:
    if not session_tx_is_active(active_session):
        return
    for pending in list(active_session.new):
        if isinstance(pending, AuditLog) and pending not in preexisting_new:
            active_session.expunge(pending)


def _restore_game_platform_revisions(
    active_session: Session,
    gp_revisions: list[tuple[GamePlatform, int]],
) -> None:
    if not session_tx_is_active(active_session):
        return
    for gp, prev_rev in gp_revisions:
        if gp not in active_session.deleted and not inspect(gp).expired:
            gp.draft_revision = prev_rev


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
        if candidate is not None:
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


def _is_option_deletion_hook_for_target(
    exc: BaseException,
    target_option: GameListingFieldOption,
) -> bool:
    if not isinstance(exc, CatalogueImmutabilityError):
        return False
    in_deletion_hook = (
        _matches_hook_table(exc, _OPTION_DELETION_GUARD_HOOKS)
        or (
            _matches_hook_table(exc, _BEFORE_FLUSH_OPTION_DELETION_GUARDS)
            and any(
                frame.f_code.co_name == '_guard_option_on_before_flush'
                and frame.f_locals.get('obj') is target_option
                for frame in _iter_traceback_frames(exc)
            )
        )
    )
    if not in_deletion_hook:
        return False

    subject = _extract_catalogue_hook_subject(
        exc,
        hook_map={**_OPTION_DELETION_GUARD_HOOKS, **_BEFORE_FLUSH_OPTION_DELETION_GUARDS},
    )
    if subject is target_option:
        return True
    if isinstance(subject, GamePlatformFieldOptionOverride):
        return obj_references_target(
            subject,
            target=target_option,
            target_cls=GameListingFieldOption,
            fk_attr_name='option_id',
            rel_attr_name='option',
        )
    return False


def _is_option_invariant_hook_for_target(
    exc: BaseException,
    target_option: GameListingFieldOption,
) -> bool:
    if not isinstance(exc, (CatalogueImmutabilityError, ValueError, TypeError)):
        return False
    if not _matches_hook_table(exc, _OPTION_INVARIANT_HOOKS):
        return False
    subject = _extract_catalogue_hook_subject(exc, hook_map=_OPTION_INVARIANT_HOOKS)
    return subject is target_option


def _lock_scope_context_for_field(
    active_session: Session,
    *,
    field_id: uuid.UUID,
) -> tuple[GameListingField, list[GamePlatform]]:
    """
    Acquire locks in strict hierarchy: Game -> affected GamePlatform(s) (id ASC)
    -> GameListingField, refreshing identity-map attributes via `populate_existing`.
    """
    row = active_session.execute(
        select(GameListingField.game_id, GameListingField.game_platform_id)
        .where(GameListingField.id == field_id)
    ).one_or_none()
    if row is None:
        raise GameListingFieldNotFoundError("Listing field not found.")

    initial_game_id, initial_gp_id = row

    locked_game = active_session.execute(
        select(Game)
        .where(Game.id == initial_game_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if locked_game is None:
        raise GameListingFieldNotFoundError("Listing field not found.")

    if initial_gp_id is None:
        affected_gps = list(
            active_session.execute(
                select(GamePlatform)
                .where(GamePlatform.game_id == locked_game.id)
                .order_by(GamePlatform.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalars().all()
        )
    else:
        locked_gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == initial_gp_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        affected_gps = [locked_gp] if locked_gp is not None else []

    locked_field = active_session.execute(
        select(GameListingField)
        .where(GameListingField.id == field_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if locked_field is None:
        raise GameListingFieldNotFoundError("Listing field not found.")

    return locked_field, affected_gps


def _lock_scope_context_for_option(
    active_session: Session,
    *,
    option_id: uuid.UUID,
    expected_field_id: uuid.UUID | None = None,
) -> tuple[GameListingFieldOption, GameListingField, list[GamePlatform]]:
    """
    Acquire locks in strict hierarchy: Game -> affected GamePlatform(s) (id ASC)
    -> GameListingField -> GameListingFieldOption, with `populate_existing=True`.
    When `expected_field_id` is provided, verify option ownership belongs to that field.
    """
    row = active_session.execute(
        select(
            GameListingFieldOption.field_id,
            GameListingField.game_id,
            GameListingField.game_platform_id,
        )
        .join(
            GameListingField,
            GameListingFieldOption.field_id == GameListingField.id,
        )
        .where(GameListingFieldOption.id == option_id)
    ).one_or_none()
    if row is None:
        raise GameListingFieldOptionNotFoundError("Listing field option not found.")

    initial_field_id, initial_game_id, initial_gp_id = row
    if expected_field_id is not None and initial_field_id != expected_field_id:
        raise GameListingFieldOptionNotFoundError("Listing field option not found.")

    locked_game = active_session.execute(
        select(Game)
        .where(Game.id == initial_game_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if locked_game is None:
        raise GameListingFieldOptionNotFoundError("Listing field option not found.")

    if initial_gp_id is None:
        affected_gps = list(
            active_session.execute(
                select(GamePlatform)
                .where(GamePlatform.game_id == locked_game.id)
                .order_by(GamePlatform.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalars().all()
        )
    else:
        locked_gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == initial_gp_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        affected_gps = [locked_gp] if locked_gp is not None else []

    locked_field = active_session.execute(
        select(GameListingField)
        .where(GameListingField.id == initial_field_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if locked_field is None:
        raise GameListingFieldOptionNotFoundError("Listing field option not found.")

    locked_option = active_session.execute(
        select(GameListingFieldOption)
        .where(GameListingFieldOption.id == option_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if locked_option is None:
        raise GameListingFieldOptionNotFoundError("Listing field option not found.")
    if expected_field_id is not None and locked_option.field_id != expected_field_id:
        raise GameListingFieldOptionNotFoundError("Listing field option not found.")

    return locked_option, locked_field, affected_gps


def _assert_option_capable_field(field: GameListingField) -> None:
    if field.field_type not in FieldType.OPTION_TYPES:
        raise GameListingFieldOptionConflictError(
            "Listing field options can only be managed on 'select' or 'multi_select' fields."
        )


def _override_is_mode_a_in_memory(override: GamePlatformFieldOptionOverride) -> bool:
    if getattr(override, 'option_id', None) is not None:
        return True
    state = inspect(override)
    if 'option' not in state.unloaded:
        return getattr(override, 'option', None) is not None
    return False


def _check_option_uniqueness(
    active_session: Session,
    *,
    field: GameListingField,
    option_value: str,
    exclude_option_id: uuid.UUID | None = None,
) -> None:
    """
    Validate option_value uniqueness within the field and, for common (`scope='game'`)
    fields, across Mode B (`option_id IS NULL`) platform option overrides.

    Intended to execute inside `active_session.no_autoflush`.
    """
    normalized_value = option_value.strip().lower()

    # 1. Check intra-field uniqueness across non-deleted in-session options + DB.
    deleted_option_ids = collect_deleted_ids(active_session, GameListingFieldOption)
    excluded_db_option_ids = set(deleted_option_ids)
    if exclude_option_id is not None:
        excluded_db_option_ids.add(exclude_option_id)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GameListingFieldOption):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if exclude_option_id is not None and obj_id == exclude_option_id:
            continue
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
        raw_val = getattr(obj, 'option_value', None)
        if isinstance(raw_val, str) and raw_val.strip().lower() == normalized_value:
            raise GameListingFieldOptionConflictError(
                "An option with this option_value already exists for this listing field."
            )

    option_stmt = select(GameListingFieldOption.id).where(
        GameListingFieldOption.field_id == field.id,
        func.lower(GameListingFieldOption.option_value) == normalized_value,
    )
    if excluded_db_option_ids:
        option_stmt = option_stmt.where(
            GameListingFieldOption.id.notin_(excluded_db_option_ids)
        )
    if active_session.execute(option_stmt.limit(1)).scalar_one_or_none() is not None:
        raise GameListingFieldOptionConflictError(
            "An option with this option_value already exists for this listing field."
        )

    # 2. For common fields (`scope='game'`), reject collisions with Mode B
    # (`option_id IS NULL`) overrides on any associated GamePlatform.
    if field.scope != FieldScope.GAME:
        return

    deleted_override_ids = collect_deleted_ids(
        active_session,
        GamePlatformFieldOptionOverride,
    )
    excluded_db_override_ids = set(deleted_override_ids)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GamePlatformFieldOptionOverride):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if obj in active_session.dirty and obj_id is not None:
            excluded_db_override_ids.add(obj_id)

        if _override_is_mode_a_in_memory(obj):
            continue
        if not obj_references_target(
            obj,
            target=field,
            target_cls=GameListingField,
            fk_attr_name='field_id',
            rel_attr_name='field',
        ):
            continue
        added_val = getattr(obj, 'added_option_value', None)
        if isinstance(added_val, str) and added_val.strip().lower() == normalized_value:
            raise GameListingFieldOptionConflictError(
                "This option_value conflicts with a platform-added option override on "
                "one of the game's platforms."
            )

    override_stmt = select(GamePlatformFieldOptionOverride.id).where(
        GamePlatformFieldOptionOverride.field_id == field.id,
        GamePlatformFieldOptionOverride.option_id.is_(None),
        func.lower(GamePlatformFieldOptionOverride.added_option_value) == normalized_value,
    )
    if excluded_db_override_ids:
        override_stmt = override_stmt.where(
            GamePlatformFieldOptionOverride.id.notin_(excluded_db_override_ids)
        )
    if active_session.execute(override_stmt.limit(1)).scalar_one_or_none() is not None:
        raise GameListingFieldOptionConflictError(
            "This option_value conflicts with a platform-added option override on "
            "one of the game's platforms."
        )


def _check_option_deletion_dependencies(
    active_session: Session,
    *,
    option: GameListingFieldOption,
) -> None:
    """
    Verify no published state or Mode A `GamePlatformFieldOptionOverride` records
    (published or unpublished, persisted or pending/dirty non-deleted in Session)
    reference `option`, preventing accidental `cascade='all'` removal of draft overrides.
    """
    if option.first_published_at is not None:
        raise GameListingFieldOptionDependencyError(
            "Cannot delete a published listing field option; deactivate it instead."
        )

    deleted_override_ids = collect_deleted_ids(
        active_session,
        GamePlatformFieldOptionOverride,
    )
    dirty_override_ids: set[uuid.UUID] = set()

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GamePlatformFieldOptionOverride):
            continue
        if obj in active_session.deleted:
            continue
        obj_id = getattr(obj, 'id', None)
        if obj in active_session.dirty and obj_id is not None:
            dirty_override_ids.add(obj_id)

        if obj_references_target(
            obj,
            target=option,
            target_cls=GameListingFieldOption,
            fk_attr_name='option_id',
            rel_attr_name='option',
        ):
            raise GameListingFieldOptionDependencyError(
                "Cannot delete listing field option while platform option overrides "
                "reference it; deactivate the option or remove dependent overrides first."
            )

    excluded_db_ids = deleted_override_ids | dirty_override_ids
    override_stmt = select(GamePlatformFieldOptionOverride.id).where(
        GamePlatformFieldOptionOverride.option_id == option.id,
    )
    if excluded_db_ids:
        override_stmt = override_stmt.where(
            GamePlatformFieldOptionOverride.id.notin_(excluded_db_ids)
        )
    if active_session.execute(override_stmt.limit(1)).scalar_one_or_none() is not None:
        raise GameListingFieldOptionDependencyError(
            "Cannot delete listing field option while platform option overrides "
            "reference it; deactivate the option or remove dependent overrides first."
        )


def _translate_option_unique_integrity_error(
    exc: IntegrityError,
) -> GameListingFieldOptionConflictError | None:
    if matches_unique_constraint(exc, 'uq_glfo_field_id_value_lower'):
        return GameListingFieldOptionConflictError(
            "An option with this option_value already exists for this listing field."
        )
    return None


def _params_reference_option_id(params: object, option_id: uuid.UUID) -> bool:
    if params is None:
        return False
    target_hex = option_id.hex.lower()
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
        if val == option_id:
            return True
        if isinstance(val, (str, uuid.UUID)):
            if str(val).strip().lower().replace('-', '') == target_hex:
                return True
    return False


def _is_option_dependency_integrity_error(
    exc: IntegrityError,
    *,
    option_id: uuid.UUID,
) -> bool:
    """
    Determine conservatively whether `exc` represents a foreign-key dependency
    violation blocking deletion of `option_id`. Unrelated constraints or errors
    lacking diagnostic attribution return False so they map to persistence failures.
    """
    constraint_name = extract_constraint_name(exc)
    if constraint_name is not None:
        return constraint_name in _TARGET_OPTION_DEPENDENCY_FK_CONSTRAINTS

    orig = getattr(exc, 'orig', exc)
    orig_msg = str(orig).strip().lower()
    if 'foreign key constraint failed' not in orig_msg:
        return False

    statement = (getattr(exc, 'statement', None) or '').lstrip().lower()
    if not statement.startswith('delete from game_listing_field_options'):
        return False

    return _params_reference_option_id(getattr(exc, 'params', None), option_id)


def create_game_listing_field_option(
    field_id: uuid.UUID | str,
    option_value: str,
    option_label: str,
    *,
    display_order: int = 0,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldOptionSnapshot:
    """
    Create an active `GameListingFieldOption` on an option-capable field, atomically
    increment affected `GamePlatform.draft_revision` counters, and log
    `catalogue.game_listing_field_option_created`.

    Caller-owned sessions are neither committed, rolled back, nor closed by this
    service; if an operation fails after modifying the session, the caller must roll
    back its outer transaction.
    """
    validate_session_arg(session)
    coerced_field_id = _coerce_option_uuid(field_id, label='field_id')
    coerced_actor_id = _coerce_optional_option_actor_uuid(actor_user_id)
    normalized_value = _validate_option_value(option_value)
    normalized_label = _validate_option_label(option_label)
    validated_display_order = _validate_display_order(display_order)

    def _create(active_session: Session) -> GameListingFieldOptionSnapshot:
        field, affected_gps = _lock_scope_context_for_field(
            active_session,
            field_id=coerced_field_id,
        )
        _assert_option_capable_field(field)

        with active_session.no_autoflush:
            _check_option_uniqueness(
                active_session,
                field=field,
                option_value=normalized_value,
            )

        option = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=field.id,
            option_value=normalized_value,
            option_label=normalized_label,
            display_order=validated_display_order,
            is_active=True,
        )
        affected_gp_ids = [str(gp.id) for gp in affected_gps]
        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        preexisting_new = set(active_session.new)

        new_audit_values = _option_audit_state(option, field=field)
        audit_metadata = _option_audit_metadata(
            option,
            field=field,
            affected_game_platform_ids=affected_gp_ids,
        )

        active_session.add(option)
        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1

        def _restore_in_memory() -> None:
            if session_tx_is_active(active_session):
                if option in active_session.new:
                    active_session.expunge(option)
                _restore_game_platform_revisions(active_session, gp_revisions)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)

        try:
            # record_audit_event flushes the new option, draft_revision increments,
            # and AuditLog atomically within the active transaction.
            record_audit_event(
                'catalogue.game_listing_field_option_created',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field_option',
                resource_id=option.id,
                description=(
                    f"Created listing field option '{normalized_value}' on field '{field.field_key}'."
                ),
                new_values=new_audit_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            _restore_in_memory()
            if isinstance(
                exc,
                (
                    GameListingFieldOptionServiceError,
                    GameListingFieldNotFoundError,
                ),
            ):
                raise
            if isinstance(exc, AuditLoggingPersistenceError):
                if isinstance(exc.__cause__, IntegrityError):
                    conflict_error = _translate_option_unique_integrity_error(exc.__cause__)
                    if conflict_error is not None:
                        raise conflict_error from exc
                logger.error(
                    "Listing field option creation failed during audit persistence "
                    "(field_id=%s, option_value=%s, error=%s).",
                    coerced_field_id,
                    normalized_value,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not create listing field option due to a database error."
                ) from exc
            if isinstance(exc, AuditLoggingServiceError):
                raise
            if _is_option_invariant_hook_for_target(exc, option):
                raise GameListingFieldOptionConflictError(str(exc)) from exc
            if isinstance(exc, IntegrityError):
                conflict_error = _translate_option_unique_integrity_error(exc)
                if conflict_error is not None:
                    raise conflict_error from exc
                logger.error(
                    "Listing field option creation failed due to a database constraint "
                    "(field_id=%s, option_value=%s, error=%s).",
                    coerced_field_id,
                    normalized_value,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not create listing field option due to a database constraint."
                ) from exc
            if isinstance(exc, SQLAlchemyError):
                logger.error(
                    "Listing field option creation failed due to a database error "
                    "(field_id=%s, option_value=%s, error=%s).",
                    coerced_field_id,
                    normalized_value,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not create listing field option due to a database error."
                ) from exc
            raise

        active_session.refresh(option)
        return _build_option_snapshot(option, field=field)

    try:
        return run_write(session, _create)
    except (GameListingFieldOptionServiceError, GameListingFieldNotFoundError):
        raise
    except AuditLoggingPersistenceError as exc:
        logger.error(
            "Listing field option creation failed during audit persistence "
            "(field_id=%s, option_value=%s, error=%s).",
            coerced_field_id,
            normalized_value,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not create listing field option due to a database error."
        ) from exc
    except AuditLoggingServiceError:
        raise
    except IntegrityError as exc:
        conflict_error = _translate_option_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "Listing field option creation failed due to a database constraint "
            "(field_id=%s, option_value=%s, error=%s).",
            coerced_field_id,
            normalized_value,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not create listing field option due to a database constraint."
        ) from exc
    except SQLAlchemyError as exc:
        logger.error(
            "Listing field option creation failed due to a database error "
            "(field_id=%s, option_value=%s, error=%s).",
            coerced_field_id,
            normalized_value,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not create listing field option due to a database error."
        ) from exc


def get_game_listing_field_option(
    option_id: uuid.UUID | str,
    *,
    field_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldOptionSnapshot:
    """
    Retrieve a single `GameListingFieldOption` snapshot by UUID.

    When `field_id` is supplied, verifies the option belongs to that field or
    raises `GameListingFieldOptionNotFoundError`.
    """
    validate_session_arg(session)
    coerced_option_id = _coerce_option_uuid(option_id, label='option_id')
    coerced_expected_field_id = (
        _coerce_option_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )

    def _get(active_session: Session) -> GameListingFieldOptionSnapshot:
        stmt = (
            select(GameListingFieldOption, GameListingField)
            .join(
                GameListingField,
                GameListingFieldOption.field_id == GameListingField.id,
            )
            .where(GameListingFieldOption.id == coerced_option_id)
        )
        if coerced_expected_field_id is not None:
            stmt = stmt.where(
                GameListingFieldOption.field_id == coerced_expected_field_id
            )
        row = active_session.execute(stmt).one_or_none()
        if row is None:
            raise GameListingFieldOptionNotFoundError("Listing field option not found.")
        option, field = row
        return _build_option_snapshot(option, field=field)

    try:
        return run_read(session, _get)
    except GameListingFieldOptionServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Listing field option lookup failed due to a database error "
            "(option_id=%s, error=%s).",
            coerced_option_id,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not load listing field option due to a database error."
        ) from exc


def list_game_listing_field_options(
    *,
    page: int = 1,
    per_page: int = 20,
    field_id: uuid.UUID | str | None = None,
    game_id: uuid.UUID | str | None = None,
    game_platform_id: uuid.UUID | str | None = None,
    is_active: bool | None = None,
    is_published: bool | None = None,
    search: str | None = None,
    session: Session | None = None,
) -> GameListingFieldOptionListResult:
    """
    List `GameListingFieldOption` snapshots with optional filtering, escaped LIKE
    search across `option_value` and `option_label`, deterministic ordering, and
    strict pagination.

    When supplied, `game_platform_id` filters options belonging to platform-specific
    fields directly owned by that `GamePlatform`.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=GameListingFieldOptionValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=GameListingFieldOptionValidationError,
    )
    coerced_field_id = (
        _coerce_option_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )
    coerced_game_id = (
        _coerce_option_uuid(game_id, label='game_id')
        if game_id is not None
        else None
    )
    coerced_game_platform_id = (
        _coerce_option_uuid(game_platform_id, label='game_platform_id')
        if game_platform_id is not None
        else None
    )
    validate_optional_bool(
        is_active,
        field_name='is_active',
        error_cls=GameListingFieldOptionValidationError,
    )
    validate_optional_bool(
        is_published,
        field_name='is_published',
        error_cls=GameListingFieldOptionValidationError,
    )
    normalized_search = normalize_search_query(
        search,
        error_cls=GameListingFieldOptionValidationError,
    )

    def _list(active_session: Session) -> GameListingFieldOptionListResult:
        filters = []
        if coerced_field_id is not None:
            filters.append(GameListingFieldOption.field_id == coerced_field_id)
        if coerced_game_id is not None:
            filters.append(GameListingField.game_id == coerced_game_id)
        if coerced_game_platform_id is not None:
            filters.append(
                GameListingField.game_platform_id == coerced_game_platform_id
            )
        if is_active is not None:
            filters.append(GameListingFieldOption.is_active.is_(is_active))
        if is_published is True:
            filters.append(GameListingFieldOption.first_published_at.is_not(None))
        elif is_published is False:
            filters.append(GameListingFieldOption.first_published_at.is_(None))
        if normalized_search is not None:
            escaped_search = escape_like_pattern(normalized_search)
            search_pattern = f'%{escaped_search}%'
            filters.append(
                or_(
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
            select(func.count(GameListingFieldOption.id))
            .select_from(GameListingFieldOption)
            .join(
                GameListingField,
                GameListingFieldOption.field_id == GameListingField.id,
            )
        )
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(active_session.execute(count_stmt).scalar_one())

        rows_stmt = (
            select(GameListingFieldOption, GameListingField)
            .join(
                GameListingField,
                GameListingFieldOption.field_id == GameListingField.id,
            )
            .order_by(
                GameListingFieldOption.display_order.asc(),
                GameListingFieldOption.option_value.asc(),
                GameListingFieldOption.id.asc(),
            )
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        )
        if filters:
            rows_stmt = rows_stmt.where(*filters)

        rows = active_session.execute(rows_stmt).all()
        items = tuple(
            _build_option_snapshot(option, field=field)
            for option, field in rows
        )
        return GameListingFieldOptionListResult(
            items=items,
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except GameListingFieldOptionServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Listing field option listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not list listing field options due to a database error."
        ) from exc


def update_game_listing_field_option(
    option_id: uuid.UUID | str,
    *,
    field_id: uuid.UUID | str | None = None,
    option_value: object = UNSET,
    option_label: object = UNSET,
    display_order: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldOptionSnapshot:
    """
    Partially update a `GameListingFieldOption`, enforce post-publication immutability
    of `option_value`, validate uniqueness across intra-field and common/Mode-B scopes,
    increment affected `GamePlatform.draft_revision` values, and log
    `catalogue.game_listing_field_option_updated` only when values actually change.

    When `field_id` is supplied, verifies ownership within the locking transaction.
    """
    validate_session_arg(session)
    coerced_option_id = _coerce_option_uuid(option_id, label='option_id')
    coerced_expected_field_id = (
        _coerce_option_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )
    coerced_actor_id = _coerce_optional_option_actor_uuid(actor_user_id)

    validated_value = (
        _validate_option_value(option_value)
        if option_value is not UNSET
        else UNSET
    )
    validated_label = (
        _validate_option_label(option_label)
        if option_label is not UNSET
        else UNSET
    )
    validated_display_order = (
        _validate_display_order(display_order)
        if display_order is not UNSET
        else UNSET
    )

    def _update(active_session: Session) -> GameListingFieldOptionSnapshot:
        option, field, affected_gps = _lock_scope_context_for_option(
            active_session,
            option_id=coerced_option_id,
            expected_field_id=coerced_expected_field_id,
        )
        _assert_option_capable_field(field)

        old_values: dict[str, object] = {}
        new_values: dict[str, object] = {}
        original_attrs: dict[str, object] = {}

        if validated_value is not UNSET and validated_value != option.option_value:
            if option.first_published_at is not None:
                raise GameListingFieldOptionConflictError(
                    "Cannot change option_value after the listing field option has been published."
                )
            with active_session.no_autoflush:
                _check_option_uniqueness(
                    active_session,
                    field=field,
                    option_value=validated_value,
                    exclude_option_id=option.id,
                )
            old_values['option_value'] = option.option_value
            new_values['option_value'] = validated_value
            original_attrs['option_value'] = option.option_value

        if validated_label is not UNSET and validated_label != option.option_label:
            old_values['option_label'] = option.option_label
            new_values['option_label'] = validated_label
            original_attrs['option_label'] = option.option_label

        if (
            validated_display_order is not UNSET
            and validated_display_order != int(option.display_order)
        ):
            old_values['display_order'] = int(option.display_order)
            new_values['display_order'] = validated_display_order
            original_attrs['display_order'] = int(option.display_order)

        if not new_values:
            return _build_option_snapshot(option, field=field)

        affected_gp_ids = [str(gp.id) for gp in affected_gps]
        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        preexisting_new = set(active_session.new)

        for attr, new_val in new_values.items():
            setattr(option, attr, new_val)
        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1

        audit_metadata = _option_audit_metadata(
            option,
            field=field,
            affected_game_platform_ids=affected_gp_ids,
        )

        def _restore_in_memory() -> None:
            if session_tx_is_active(active_session):
                for attr, orig_val in original_attrs.items():
                    setattr(option, attr, orig_val)
                _restore_game_platform_revisions(active_session, gp_revisions)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)

        try:
            # record_audit_event flushes option updates, draft_revision increments,
            # and AuditLog atomically within the active transaction.
            record_audit_event(
                'catalogue.game_listing_field_option_updated',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field_option',
                resource_id=option.id,
                description=(
                    f"Updated listing field option '{option.option_value}' on field '{field.field_key}'."
                ),
                old_values=old_values,
                new_values=new_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            _restore_in_memory()
            if isinstance(
                exc,
                (
                    GameListingFieldOptionServiceError,
                    GameListingFieldNotFoundError,
                ),
            ):
                raise
            if isinstance(exc, AuditLoggingPersistenceError):
                logger.error(
                    "Listing field option update failed during audit persistence "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not update listing field option due to a database error."
                ) from exc
            if isinstance(exc, AuditLoggingServiceError):
                raise
            if _is_option_invariant_hook_for_target(exc, option):
                raise GameListingFieldOptionConflictError(str(exc)) from exc
            if isinstance(exc, IntegrityError):
                conflict_error = _translate_option_unique_integrity_error(exc)
                if conflict_error is not None:
                    raise conflict_error from exc
                logger.error(
                    "Listing field option update failed due to a database constraint "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not update listing field option due to a database constraint."
                ) from exc
            if isinstance(exc, SQLAlchemyError):
                logger.error(
                    "Listing field option update failed due to a database error "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not update listing field option due to a database error."
                ) from exc
            raise

        active_session.refresh(option)
        return _build_option_snapshot(option, field=field)

    try:
        return run_write(session, _update)
    except (GameListingFieldOptionServiceError, GameListingFieldNotFoundError):
        raise
    except IntegrityError as exc:
        conflict_error = _translate_option_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "Listing field option update failed during commit due to a database constraint "
            "(option_id=%s, error=%s).",
            coerced_option_id,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not update listing field option due to a database constraint."
        ) from exc
    except SQLAlchemyError as exc:
        logger.error(
            "Listing field option update failed during commit due to a database error "
            "(option_id=%s, error=%s).",
            coerced_option_id,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not update listing field option due to a database error."
        ) from exc


def set_game_listing_field_option_active(
    option_id: uuid.UUID | str,
    is_active: bool,
    *,
    field_id: uuid.UUID | str | None = None,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldOptionSnapshot:
    """
    Activate or deactivate a `GameListingFieldOption`, allowing deactivation even
    down to zero active options (publication/resolution enforces minimum active
    option rules). Avoids redundant audit events and draft_revision increments on
    no-op status transitions.

    When `field_id` is supplied, verifies ownership within the locking transaction.
    """
    validate_session_arg(session)
    coerced_option_id = _coerce_option_uuid(option_id, label='option_id')
    coerced_expected_field_id = (
        _coerce_option_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )
    validate_required_bool(
        is_active,
        field_name='is_active',
        error_cls=GameListingFieldOptionValidationError,
    )
    validated_is_active = bool(is_active)
    coerced_actor_id = _coerce_optional_option_actor_uuid(actor_user_id)

    def _set_active(active_session: Session) -> GameListingFieldOptionSnapshot:
        option, field, affected_gps = _lock_scope_context_for_option(
            active_session,
            option_id=coerced_option_id,
            expected_field_id=coerced_expected_field_id,
        )
        _assert_option_capable_field(field)

        previous_is_active = bool(option.is_active)
        if previous_is_active is validated_is_active:
            return _build_option_snapshot(option, field=field)

        affected_gp_ids = [str(gp.id) for gp in affected_gps]
        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        preexisting_new = set(active_session.new)

        option.is_active = validated_is_active
        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1

        audit_metadata = _option_audit_metadata(
            option,
            field=field,
            affected_game_platform_ids=affected_gp_ids,
        )

        def _restore_in_memory() -> None:
            if session_tx_is_active(active_session):
                option.is_active = previous_is_active
                _restore_game_platform_revisions(active_session, gp_revisions)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)

        try:
            # record_audit_event flushes status change, draft_revision increments,
            # and AuditLog atomically within the active transaction.
            record_audit_event(
                'catalogue.game_listing_field_option_status_changed',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field_option',
                resource_id=option.id,
                description=(
                    f"{'Activated' if validated_is_active else 'Deactivated'} listing field "
                    f"option '{option.option_value}' on field '{field.field_key}'."
                ),
                old_values={'is_active': previous_is_active},
                new_values={'is_active': validated_is_active},
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            _restore_in_memory()
            if isinstance(
                exc,
                (
                    GameListingFieldOptionServiceError,
                    GameListingFieldNotFoundError,
                ),
            ):
                raise
            if isinstance(exc, AuditLoggingPersistenceError):
                logger.error(
                    "Listing field option status change failed during audit persistence "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not update listing field option status due to a database error."
                ) from exc
            if isinstance(exc, AuditLoggingServiceError):
                raise
            if _is_option_invariant_hook_for_target(exc, option):
                raise GameListingFieldOptionConflictError(str(exc)) from exc
            if isinstance(exc, (IntegrityError, SQLAlchemyError)):
                logger.error(
                    "Listing field option status change failed due to a database error "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not update listing field option status due to a database error."
                ) from exc
            raise

        active_session.refresh(option)
        return _build_option_snapshot(option, field=field)

    try:
        return run_write(session, _set_active)
    except (GameListingFieldOptionServiceError, GameListingFieldNotFoundError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Listing field option status change failed during commit due to a database error "
            "(option_id=%s, error=%s).",
            coerced_option_id,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not update listing field option status due to a database error."
        ) from exc


def delete_game_listing_field_option(
    option_id: uuid.UUID | str,
    *,
    field_id: uuid.UUID | str | None = None,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unpublished `GameListingFieldOption` only when no Mode A
    `GamePlatformFieldOptionOverride` records (published or unpublished, persisted
    or pending/dirty in Session) reference it, recording
    `catalogue.game_listing_field_option_deleted` and incrementing affected
    `GamePlatform.draft_revision` counters atomically.

    When `field_id` is supplied, verifies ownership within the locking transaction.

    Caller-owned sessions are never committed, rolled back, or closed by this
    service; if an error occurs after modifying or flushing the session, the caller
    must roll back its outer transaction.
    """
    validate_session_arg(session)
    coerced_option_id = _coerce_option_uuid(option_id, label='option_id')
    coerced_expected_field_id = (
        _coerce_option_uuid(field_id, label='field_id')
        if field_id is not None
        else None
    )
    coerced_actor_id = _coerce_optional_option_actor_uuid(actor_user_id)

    def _delete(active_session: Session) -> None:
        option, field, affected_gps = _lock_scope_context_for_option(
            active_session,
            option_id=coerced_option_id,
            expected_field_id=coerced_expected_field_id,
        )

        with active_session.no_autoflush:
            _check_option_deletion_dependencies(active_session, option=option)

        affected_gp_ids = [str(gp.id) for gp in affected_gps]
        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        preexisting_new = set(active_session.new)
        old_values = _option_audit_state(option, field=field)
        audit_metadata = _option_audit_metadata(
            option,
            field=field,
            affected_game_platform_ids=affected_gp_ids,
        )

        # Phase 1: record the audit event before marking the target option deleted.
        # Because record_audit_event() flushes the whole Session, unrelated pending
        # ORM objects may fire model hooks here; propagate such errors unmasked.
        try:
            record_audit_event(
                'catalogue.game_listing_field_option_deleted',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field_option',
                resource_id=option.id,
                description=(
                    f"Deleted listing field option '{option.option_value}' from field '{field.field_key}'."
                ),
                old_values=old_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception as exc:
            _expunge_unsaved_audit_logs(active_session, preexisting_new)
            if isinstance(
                exc,
                (
                    GameListingFieldOptionServiceError,
                    GameListingFieldNotFoundError,
                ),
            ):
                raise
            if isinstance(exc, AuditLoggingPersistenceError):
                logger.error(
                    "Listing field option deletion failed during audit persistence "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not delete listing field option due to a database error."
                ) from exc
            if isinstance(exc, AuditLoggingServiceError):
                raise
            if isinstance(exc, (IntegrityError, SQLAlchemyError)):
                logger.error(
                    "Listing field option deletion audit flush failed due to a database error "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not delete listing field option due to a database error."
                ) from exc
            raise

        # Phase 2: apply draft_revision increments and flush target deletion.
        def _restore_phase2_in_memory() -> None:
            if session_tx_is_active(active_session):
                _restore_game_platform_revisions(active_session, gp_revisions)
                _expunge_unsaved_audit_logs(active_session, preexisting_new)

        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1
        active_session.delete(option)

        try:
            active_session.flush()
        except Exception as exc:
            _restore_phase2_in_memory()
            if isinstance(
                exc,
                (
                    GameListingFieldOptionServiceError,
                    GameListingFieldNotFoundError,
                ),
            ):
                raise
            if _is_option_deletion_hook_for_target(exc, option):
                raise GameListingFieldOptionDependencyError(
                    "Cannot delete listing field option because it is published or has "
                    "dependent platform option overrides; deactivate it instead."
                ) from exc
            if _is_option_invariant_hook_for_target(exc, option):
                raise GameListingFieldOptionConflictError(str(exc)) from exc
            if isinstance(exc, IntegrityError):
                if _is_option_dependency_integrity_error(
                    exc,
                    option_id=coerced_option_id,
                ):
                    logger.error(
                        "Listing field option deletion blocked by database dependency constraint "
                        "(option_id=%s, error=%s).",
                        coerced_option_id,
                        type(exc).__name__,
                    )
                    raise GameListingFieldOptionDependencyError(
                        "Cannot delete listing field option because dependent configuration "
                        "records or published history exist; deactivate it instead."
                    ) from exc
                logger.error(
                    "Listing field option deletion failed due to an unrelated database constraint "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not delete listing field option due to a database constraint."
                ) from exc
            if isinstance(exc, SQLAlchemyError):
                logger.error(
                    "Listing field option deletion failed due to a database error "
                    "(option_id=%s, error=%s).",
                    coerced_option_id,
                    type(exc).__name__,
                )
                raise GameListingFieldOptionPersistenceError(
                    "Could not delete listing field option due to a database error."
                ) from exc
            raise

    try:
        run_write(session, _delete)
    except (GameListingFieldOptionServiceError, GameListingFieldNotFoundError):
        raise
    except IntegrityError as exc:
        if _is_option_dependency_integrity_error(exc, option_id=coerced_option_id):
            logger.error(
                "Listing field option deletion blocked during commit by database constraint "
                "(option_id=%s, error=%s).",
                coerced_option_id,
                type(exc).__name__,
            )
            raise GameListingFieldOptionDependencyError(
                "Cannot delete listing field option because dependent configuration "
                "records or published history exist; deactivate it instead."
            ) from exc
        logger.error(
            "Listing field option deletion failed during commit due to an unrelated database constraint "
            "(option_id=%s, error=%s).",
            coerced_option_id,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not delete listing field option due to a database constraint."
        ) from exc
    except SQLAlchemyError as exc:
        logger.error(
            "Listing field option deletion failed during commit due to a database error "
            "(option_id=%s, error=%s).",
            coerced_option_id,
            type(exc).__name__,
        )
        raise GameListingFieldOptionPersistenceError(
            "Could not delete listing field option due to a database error."
        ) from exc
