"""
Dynamic listing field (`GameListingField`) management service for GGX Backend (Phase 3A).

Implements validated CRUD, scope-derived ownership (`game` vs `game_platform`),
active-status transitions, atomic `GamePlatform.draft_revision` updates
(including fanout across all associated platforms for common fields),
published-structural immutability enforcement, safe dependency/published
deletion guards, Decimal/date-safe audit logging integration, deterministic
`Game` -> `GamePlatform (id ASC)` -> `GameListingField` row locking, and
caller-owned vs standalone transaction ownership semantics.
"""
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
import logging
import traceback
import uuid
from sqlalchemy import func, inspect, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.orm.base import NO_VALUE
from app.models._catalogue_utils import (
    ALL_VALIDATION_ATTRS,
    CatalogueImmutabilityError,
    VALIDATION_ATTRS_BY_TYPE,
    validate_bounded_string,
    validate_date_bound_value,
    validate_non_negative_int,
    validate_numeric_bound,
    validate_regex_pattern_value,
    validate_snake_case_identifier,
    validate_validation_rules_for_type,
)
from app.models.audit_log import AuditLog
from app.models.game import Game
from app.models.game_listing_field import FieldScope, FieldType, GameListingField
from app.models.game_listing_field_option import GameListingFieldOption
from app.models.game_platform import GamePlatform, is_game_platform_published
from app.models.game_platform_field_option_override import (
    GamePlatformFieldOptionOverride,
)
from app.models.game_platform_field_override import GamePlatformFieldOverride
from app.services.audit_logging import (
    AuditLoggingPersistenceError,
    AuditLoggingServiceError,
    record_audit_event,
)
from app.services.authentication.db_errors import matches_unique_constraint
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
    safe_coerce_uuid,
    session_tx_is_active,
    validate_optional_bool,
    validate_positive_int,
    validate_required_bool,
    validate_session_arg,
)
from app.services.catalogue.game_platform_service import GamePlatformNotFoundError
from app.services.catalogue.game_service import GameNotFoundError
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

_MAX_FIELD_KEY_LENGTH = 64
_MAX_FIELD_LABEL_LENGTH = 120
_MAX_PLACEHOLDER_LENGTH = 160
_NUMERIC_AUDIT_QUANTIZER = Decimal('0.0001')

_FIELD_UPDATABLE_ATTRS = (
    'field_key',
    'field_type',
    'label',
    'help_text',
    'placeholder',
    'is_required',
    'display_order',
    *ALL_VALIDATION_ATTRS,
)

_FIELD_DEPENDENCY_MODELS = (
    GameListingFieldOption,
    GamePlatformFieldOverride,
    GamePlatformFieldOptionOverride,
)

_OVERRIDE_PAIRED_BOUNDS = (
    ('min_length', 'max_length'),
    ('min_value', 'max_value'),
    ('min_date', 'max_date'),
    ('min_selections', 'max_selections'),
)

_CATALOGUE_DELETION_HOOKS: frozenset[tuple[str, str]] = frozenset({
    ('/app/models/game_listing_field.py', '_assert_field_deletable'),
    ('/app/models/game_listing_field.py', '_prevent_published_field_delete'),
    ('/app/models/game_listing_field_option.py', '_assert_option_deletable'),
    ('/app/models/game_listing_field_option.py', '_prevent_published_option_delete'),
    ('/app/models/game_platform_field_override.py', '_assert_field_override_deletable'),
    ('/app/models/game_platform_field_override.py', '_prevent_published_field_override_delete'),
    ('/app/models/game_platform_field_option_override.py', '_assert_option_override_deletable'),
    ('/app/models/game_platform_field_option_override.py', '_prevent_published_option_override_delete'),
    ('/app/models/game_platform.py', '_assert_game_platform_deletable'),
    ('/app/models/game_platform.py', '_prevent_published_game_platform_delete'),
    ('/app/models/game_platform.py', '_guard_published_game_platform_delete_before_cascades'),
    ('/app/models/game_platform.py', '_assert_override_deletable_on_flush'),
})

_BEFORE_FLUSH_DELETION_GUARDS: dict[tuple[str, str], str] = {
    ('/app/models/game_listing_field.py', '_guard_published_field_delete_before_cascades'): '_assert_field_deletable',
    ('/app/models/game_listing_field_option.py', '_guard_option_on_before_flush'): '_assert_option_deletable',
    ('/app/models/game_platform_field_override.py', '_guard_field_override_on_before_flush'): '_assert_field_override_deletable',
    ('/app/models/game_platform_field_option_override.py', '_guard_option_override_on_before_flush'): '_assert_option_override_deletable',
}

_CATALOGUE_INVARIANT_HOOKS: frozenset[tuple[str, str]] = frozenset({
    ('/app/models/_catalogue_utils.py', 'enforce_publication_marker_and_immutability'),
    ('/app/models/_catalogue_utils.py', 'assert_published_immutable_attrs_unchanged'),
    ('/app/models/_catalogue_utils.py', '_verify_first_publication_authorized'),
    ('/app/models/_catalogue_utils.py', '_get_validated_pub_auth_registry'),
    ('/app/models/_catalogue_utils.py', '_require_tz_aware_datetime'),
    ('/app/models/_catalogue_utils.py', 'resolve_parent_record'),
    ('/app/models/_catalogue_utils.py', 'validate_validation_rules_for_type'),
    ('/app/models/game_platform.py', '_resolve_gp_instance'),
    ('/app/models/game_listing_field.py', '_guard_published_field_delete_before_cascades'),
    ('/app/models/game_listing_field.py', '_validate_field_before_insert'),
    ('/app/models/game_listing_field.py', '_enforce_published_field_immutability'),
    ('/app/models/game_listing_field.py', '_validate_game_and_platform_consistency'),
    ('/app/models/game_listing_field.py', '_validate_scope_and_platform_presence'),
    ('/app/models/game_listing_field.py', 'validate_validation_rules_compatibility'),
    ('/app/models/game_listing_field.py', '_assert_no_option_dependencies_on_type_change'),
    ('/app/models/game_listing_field_option.py', '_guard_option_on_before_flush'),
    ('/app/models/game_listing_field_option.py', '_validate_option_parent_field_type'),
    ('/app/models/game_listing_field_option.py', '_enforce_published_option_immutability'),
    ('/app/models/game_listing_field_option.py', '_validate_option_field_consistency_and_type'),
    ('/app/models/game_platform_field_override.py', '_guard_field_override_on_before_flush'),
    ('/app/models/game_platform_field_override.py', '_validate_field_override_before_insert'),
    ('/app/models/game_platform_field_override.py', '_enforce_published_field_override_immutability'),
    ('/app/models/game_platform_field_override.py', '_validate_override_rules_compatibility'),
    ('/app/models/game_platform_field_override.py', '_validate_relationship_consistency'),
    ('/app/models/game_platform_field_option_override.py', '_guard_option_override_on_before_flush'),
    ('/app/models/game_platform_field_option_override.py', '_validate_option_override_before_insert'),
    ('/app/models/game_platform_field_option_override.py', '_enforce_published_option_override_immutability'),
    ('/app/models/game_platform_field_option_override.py', '_enforce_option_override_immutability_and_markers'),
    ('/app/models/game_platform_field_option_override.py', '_validate_relationship_consistency_and_mode'),
})


_CATALOGUE_MODEL_SUBJECT_TYPES = (
    GameListingField,
    GamePlatform,
    GameListingFieldOption,
    GamePlatformFieldOverride,
    GamePlatformFieldOptionOverride,
)

_HOOK_SUBJECT_LOCAL_NAMES = ('ov', 'target', 'field_obj', 'obj', 'self')

_OVERRIDE_COMPATIBILITY_HOOKS: frozenset[tuple[str, str]] = frozenset({
    ('/app/models/game_platform_field_override.py', '_validate_override_rules_compatibility'),
})


def _frame_matches_hook_set(
    frame: traceback.FrameSummary,
    hooks: frozenset[tuple[str, str]],
) -> bool:
    path = frame.filename.replace('\\', '/')
    return any(
        path.endswith(module_suffix) and frame.name == func_name
        for module_suffix, func_name in hooks
    )


def _tb_frame_matches_hook_set(
    frame,
    hooks: frozenset[tuple[str, str]],
) -> bool:
    path = frame.f_code.co_filename.replace('\\', '/')
    func_name = frame.f_code.co_name
    return any(
        path.endswith(module_suffix) and func_name == hook_name
        for module_suffix, hook_name in hooks
    )


def _extract_catalogue_hook_subject(
    exc: BaseException,
    hooks: frozenset[tuple[str, str]],
) -> object | None:
    """
    Walk traceback frames from innermost to outermost within `hooks` and return
    the first GGX catalogue ORM instance being validated or guarded.
    Skips parent-resolution helper frames (`_resolve_gp_instance`) so attribution
    resolves to the entity whose hook invoked the helper.
    """
    for frame, _ in reversed(list(traceback.walk_tb(exc.__traceback__))):
        path = frame.f_code.co_filename.replace('\\', '/')
        func_name = frame.f_code.co_name
        if path.endswith('/app/models/game_platform.py') and func_name == '_resolve_gp_instance':
            continue
        if not _tb_frame_matches_hook_set(frame, hooks):
            continue
        local_vars = frame.f_locals
        for var_name in _HOOK_SUBJECT_LOCAL_NAMES:
            candidate = local_vars.get(var_name)
            if isinstance(candidate, _CATALOGUE_MODEL_SUBJECT_TYPES):
                return candidate
    return None


def _matches_target_field(candidate: object, field: GameListingField) -> bool:
    if not isinstance(candidate, GameListingField):
        return False
    return candidate is field or getattr(candidate, 'id', None) == field.id


def _is_catalogue_deletion_hook_exc(exc: BaseException) -> bool:
    """
    Return True only when `exc` originated from an explicit GGX catalogue model
    deletion-prohibition guard (`_assert_*_deletable`, `_prevent_published_*_delete`,
    or `_guard_published_game_platform_delete_before_cascades`).
    """
    for frame in traceback.extract_tb(exc.__traceback__):
        if _frame_matches_hook_set(frame, _CATALOGUE_DELETION_HOOKS):
            return True
        path = frame.filename.replace('\\', '/')
        for (module_suffix, func_name), callee in _BEFORE_FLUSH_DELETION_GUARDS.items():
            if (
                path.endswith(module_suffix)
                and frame.name == func_name
                and callee in (frame.line or '')
            ):
                return True
    return False


def _is_catalogue_deletion_hook_for_target(
    exc: BaseException,
    *,
    field: GameListingField,
) -> bool:
    """
    Return True only when a catalogue deletion-hook exception explicitly targets
    `field` (or one of its direct dependency records).
    """
    if not _is_catalogue_deletion_hook_exc(exc):
        return False
    combined_hooks = _CATALOGUE_DELETION_HOOKS | frozenset(
        _BEFORE_FLUSH_DELETION_GUARDS.keys()
    )
    subject = _extract_catalogue_hook_subject(exc, combined_hooks)
    if subject is None:
        return False
    if _matches_target_field(subject, field):
        return True
    if isinstance(subject, _FIELD_DEPENDENCY_MODELS):
        return obj_references_target(
            subject,
            target=field,
            target_cls=GameListingField,
            fk_attr_name='field_id',
            rel_attr_name='field',
        )
    return False


def _is_catalogue_invariant_hook_exc(exc: BaseException) -> bool:
    """
    Return True only when `exc` originated inside a verified GGX catalogue model
    invariant or compatibility hook under `app/models/` rather than an
    unrelated SQLAlchemy event listener or programming error.
    """
    return any(
        _frame_matches_hook_set(frame, _CATALOGUE_INVARIANT_HOOKS)
        for frame in traceback.extract_tb(exc.__traceback__)
    )


def _is_catalogue_invariant_hook_for_target(
    exc: BaseException,
    *,
    field: GameListingField,
) -> bool:
    """
    Return True only when a catalogue invariant-hook exception is directly
    attributable to `field` or compatibility validation (`_validate_override_rules_compatibility`)
    on a `GamePlatformFieldOverride` referencing `field`. Unrelated pending objects
    (including unrelated changes or hooks on an affected `GamePlatform`) return False
    so their original exceptions propagate unmasked.
    """
    if not _is_catalogue_invariant_hook_exc(exc):
        return False
    subject = _extract_catalogue_hook_subject(exc, _CATALOGUE_INVARIANT_HOOKS)
    if subject is None:
        return False
    if _matches_target_field(subject, field):
        return True
    if isinstance(subject, GamePlatformFieldOverride) and any(
        _frame_matches_hook_set(frame, _OVERRIDE_COMPATIBILITY_HOOKS)
        for frame in traceback.extract_tb(exc.__traceback__)
    ):
        return obj_references_target(
            subject,
            target=field,
            target_cls=GameListingField,
            fk_attr_name='field_id',
            rel_attr_name='field',
        )
    return False


def _expunge_unsaved_audit_logs(
    active_session: Session,
    existing_audit_obj_ids: set[int],
) -> None:
    """
    Expunge any pending `AuditLog` instances added during an aborted flush while
    the Session transaction remains active so orphaned audit rows are not left
    staged in `session.new`.
    """
    for pending in list(active_session.new):
        if isinstance(pending, AuditLog) and id(pending) not in existing_audit_obj_ids:
            active_session.expunge(pending)


class GameListingFieldServiceError(RuntimeError):
    """Base exception for GameListingField catalogue service failures."""


class GameListingFieldValidationError(GameListingFieldServiceError, ValueError):
    """Raised when GameListingField service arguments fail validation."""


class GameListingFieldNotFoundError(GameListingFieldServiceError):
    """Raised when the requested GameListingField does not exist."""


class GameListingFieldConflictError(GameListingFieldServiceError):
    """
    Raised when a GameListingField operation violates key uniqueness,
    published structural immutability, override compatibility, or type-change rules.
    """


class GameListingFieldDependencyError(GameListingFieldServiceError):
    """
    Raised when a GameListingField cannot be deleted due to published state
    or dependent options or overrides.
    """


class GameListingFieldPersistenceError(GameListingFieldServiceError):
    """Raised when a GameListingField database or audit persistence operation fails unexpectedly."""


@dataclass(frozen=True, slots=True)
class GameListingFieldSnapshot:
    """Immutable primitive snapshot of a persisted GameListingField record."""

    id: uuid.UUID
    game_id: uuid.UUID
    game_platform_id: uuid.UUID | None
    scope: str
    field_key: str
    label: str
    field_type: str
    help_text: str | None
    placeholder: str | None
    is_required: bool
    is_active: bool
    display_order: int
    min_length: int | None
    max_length: int | None
    regex_pattern: str | None
    min_value: Decimal | None
    max_value: Decimal | None
    allow_decimal: bool | None
    min_date: date | None
    max_date: date | None
    min_selections: int | None
    max_selections: int | None
    first_published_at: datetime | None
    is_published: bool
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GameListingFieldListResult:
    """Paginated immutable query result containing GameListingField snapshots."""

    items: tuple[GameListingFieldSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_field_uuid(
    value: uuid.UUID | str,
    *,
    label: str = 'field_id',
) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=GameListingFieldValidationError,
    )


def _coerce_optional_field_actor_uuid(
    actor_user_id: uuid.UUID | str | None,
) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(
        actor_user_id,
        error_cls=GameListingFieldValidationError,
    )


def _validate_field_key(value: object) -> str:
    try:
        return validate_snake_case_identifier(
            value,
            'field_key',
            max_length=_MAX_FIELD_KEY_LENGTH,
        )
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc


def _validate_field_label(value: object) -> str:
    try:
        validated = validate_bounded_string(
            value,
            'label',
            _MAX_FIELD_LABEL_LENGTH,
            required=True,
        )
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _validate_field_type(value: object) -> str:
    if not isinstance(value, str):
        raise GameListingFieldValidationError("field_type must be a string.")
    normalized = value.strip().lower()
    if normalized not in FieldType.ALL:
        raise GameListingFieldValidationError(
            f"Invalid field_type '{value}'. Allowed types: {', '.join(FieldType.ALL)}"
        )
    return normalized


def _validate_field_scope_filter(value: object) -> str:
    if not isinstance(value, str):
        raise GameListingFieldValidationError("scope must be a string.")
    normalized = value.strip().lower()
    if normalized not in FieldScope.ALL:
        raise GameListingFieldValidationError(
            f"Invalid scope '{value}'. Allowed scopes: {', '.join(FieldScope.ALL)}"
        )
    return normalized


def _validate_help_text(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'help_text',
            MAX_DESCRIPTION_LENGTH,
            required=False,
            allow_blank_to_none=True,
        )
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc


def _validate_placeholder(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'placeholder',
            _MAX_PLACEHOLDER_LENGTH,
            required=False,
            allow_blank_to_none=True,
        )
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc


def _validate_display_order(value: object) -> int:
    try:
        validated = validate_non_negative_int(value, 'display_order', required=True)
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _validate_single_validation_attr(attr: str, value: object) -> object:
    try:
        if attr in ('min_length', 'min_selections'):
            return validate_non_negative_int(value, attr, required=False)
        if attr in ('max_length', 'max_selections'):
            if value is None:
                return None
            parsed = validate_non_negative_int(value, attr, required=False)
            if parsed is not None and parsed < 1:
                raise ValueError(f"{attr} must be >= 1.")
            return parsed
        if attr == 'regex_pattern':
            return validate_regex_pattern_value(value, 'regex_pattern')
        if attr in ('min_value', 'max_value'):
            return validate_numeric_bound(value, attr)
        if attr == 'allow_decimal':
            validate_optional_bool(
                value,
                field_name='allow_decimal',
                error_cls=GameListingFieldValidationError,
            )
            return value
        if attr in ('min_date', 'max_date'):
            return validate_date_bound_value(value, attr)
    except GameListingFieldValidationError:
        raise
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc
    raise AssertionError(f"Unexpected validation attribute: {attr}")


def _validate_complete_rules_for_type(
    field_type: str,
    values: dict[str, object],
) -> None:
    try:
        validate_validation_rules_for_type(field_type, values)
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc


def _serialize_audit_value(value: object) -> object:
    if isinstance(value, Decimal):
        return str(value.quantize(_NUMERIC_AUDIT_QUANTIZER))
    if isinstance(value, date) and not isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def _build_field_snapshot(field: GameListingField) -> GameListingFieldSnapshot:
    published_at = (
        ensure_utc(field.first_published_at)
        if field.first_published_at is not None
        else None
    )
    return GameListingFieldSnapshot(
        id=field.id,
        game_id=field.game_id,
        game_platform_id=field.game_platform_id,
        scope=field.scope,
        field_key=field.field_key,
        label=field.label,
        field_type=field.field_type,
        help_text=field.help_text,
        placeholder=field.placeholder,
        is_required=bool(field.is_required),
        is_active=bool(field.is_active),
        display_order=int(field.display_order),
        min_length=int(field.min_length) if field.min_length is not None else None,
        max_length=int(field.max_length) if field.max_length is not None else None,
        regex_pattern=field.regex_pattern,
        min_value=field.min_value,
        max_value=field.max_value,
        allow_decimal=(
            bool(field.allow_decimal) if field.allow_decimal is not None else None
        ),
        min_date=field.min_date,
        max_date=field.max_date,
        min_selections=(
            int(field.min_selections) if field.min_selections is not None else None
        ),
        max_selections=(
            int(field.max_selections) if field.max_selections is not None else None
        ),
        first_published_at=published_at,
        is_published=published_at is not None,
        created_at=ensure_utc(field.created_at),
        updated_at=ensure_utc(field.updated_at),
    )


def _field_audit_state(field: GameListingField) -> dict[str, object]:
    return {
        'game_id': str(field.game_id),
        'game_platform_id': (
            str(field.game_platform_id)
            if field.game_platform_id is not None
            else None
        ),
        'scope': field.scope,
        'field_key': field.field_key,
        'label': field.label,
        'field_type': field.field_type,
        'help_text': field.help_text,
        'placeholder': field.placeholder,
        'is_required': bool(field.is_required),
        'is_active': bool(field.is_active),
        'display_order': int(field.display_order),
        'min_length': int(field.min_length) if field.min_length is not None else None,
        'max_length': int(field.max_length) if field.max_length is not None else None,
        'regex_pattern': field.regex_pattern,
        'min_value': _serialize_audit_value(field.min_value),
        'max_value': _serialize_audit_value(field.max_value),
        'allow_decimal': (
            bool(field.allow_decimal) if field.allow_decimal is not None else None
        ),
        'min_date': _serialize_audit_value(field.min_date),
        'max_date': _serialize_audit_value(field.max_date),
        'min_selections': (
            int(field.min_selections) if field.min_selections is not None else None
        ),
        'max_selections': (
            int(field.max_selections) if field.max_selections is not None else None
        ),
    }


def _field_metadata(field: GameListingField) -> dict[str, object]:
    return {
        'game_id': str(field.game_id),
        'game_platform_id': (
            str(field.game_platform_id)
            if field.game_platform_id is not None
            else None
        ),
        'scope': field.scope,
    }


def _translate_field_unique_integrity_error(
    exc: IntegrityError,
) -> GameListingFieldConflictError | None:
    if matches_unique_constraint(exc, 'uq_glf_game_field_key_lower'):
        return GameListingFieldConflictError(
            "A common listing field with this field_key already exists for this game."
        )
    if matches_unique_constraint(exc, 'uq_glf_gp_field_key_lower'):
        return GameListingFieldConflictError(
            "A platform-specific listing field with this field_key already exists for this game-platform."
        )
    return None


def _in_session_field_is_common_for_game(obj: GameListingField, game: Game) -> bool:
    if not obj_references_target(
        obj,
        target=game,
        target_cls=Game,
        fk_attr_name='game_id',
        rel_attr_name='game',
    ):
        return False
    state = inspect(obj)
    gp_fk_val = state.attrs['game_platform_id'].loaded_value
    gp_rel_val = state.attrs['game_platform'].loaded_value
    has_gp_fk = safe_coerce_uuid(gp_fk_val) is not None
    has_gp_rel = gp_rel_val is not NO_VALUE and gp_rel_val is not None
    if has_gp_fk or has_gp_rel:
        return False
    return getattr(obj, 'scope', FieldScope.GAME) == FieldScope.GAME


def _check_field_key_uniqueness(
    active_session: Session,
    *,
    game: Game,
    game_platform: GamePlatform | None,
    scope: str,
    field_key: str,
    exclude_field_id: uuid.UUID | None = None,
) -> None:
    """
    Check case-insensitive `field_key` uniqueness within the target scope across
    both in-session (`new`/`dirty`, excluding `deleted`) and persisted rows.
    """
    normalized_key = field_key.lower()
    deleted_ids = collect_deleted_ids(active_session, GameListingField)

    for obj in (*active_session.new, *active_session.dirty):
        if not isinstance(obj, GameListingField) or obj in active_session.deleted:
            continue
        if exclude_field_id is not None and getattr(obj, 'id', None) == exclude_field_id:
            continue
        obj_key = getattr(obj, 'field_key', None)
        if not isinstance(obj_key, str) or obj_key.strip().lower() != normalized_key:
            continue
        if scope == FieldScope.GAME:
            if _in_session_field_is_common_for_game(obj, game):
                raise GameListingFieldConflictError(
                    f"Common listing field key '{field_key}' already exists for game '{game.slug}'."
                )
        else:
            assert game_platform is not None
            if obj_references_target(
                obj,
                target=game_platform,
                target_cls=GamePlatform,
                fk_attr_name='game_platform_id',
                rel_attr_name='game_platform',
            ):
                raise GameListingFieldConflictError(
                    f"Platform-specific listing field key '{field_key}' already exists for this game-platform."
                )

    if scope == FieldScope.GAME:
        db_stmt = select(GameListingField.id).where(
            GameListingField.game_id == game.id,
            GameListingField.game_platform_id.is_(None),
            func.lower(GameListingField.field_key) == normalized_key,
        )
    else:
        assert game_platform is not None
        db_stmt = select(GameListingField.id).where(
            GameListingField.game_platform_id == game_platform.id,
            func.lower(GameListingField.field_key) == normalized_key,
        )
    if exclude_field_id is not None:
        db_stmt = db_stmt.where(GameListingField.id != exclude_field_id)
    if deleted_ids:
        db_stmt = db_stmt.where(GameListingField.id.notin_(deleted_ids))

    if active_session.execute(db_stmt.limit(1)).scalar_one_or_none() is not None:
        if scope == FieldScope.GAME:
            raise GameListingFieldConflictError(
                f"Common listing field key '{field_key}' already exists for game '{game.slug}'."
            )
        raise GameListingFieldConflictError(
            f"Platform-specific listing field key '{field_key}' already exists for this game-platform."
        )


def _lock_game_platforms_for_field_scope(
    active_session: Session,
    *,
    game_id: uuid.UUID,
    game_platform_id: uuid.UUID | None,
) -> list[GamePlatform]:
    """
    Lock all affected GamePlatform rows for a field mutation in deterministic
    ascending UUID order using `populate_existing=True` so revision updates
    cannot rely on stale identity-map values.
    """
    if game_platform_id is None:
        gps = list(
            active_session.execute(
                select(GamePlatform)
                .where(GamePlatform.game_id == game_id)
                .order_by(GamePlatform.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalars().all()
        )
        return [gp for gp in gps if gp not in active_session.deleted]

    gp = active_session.execute(
        select(GamePlatform)
        .where(
            GamePlatform.id == game_platform_id,
            GamePlatform.game_id == game_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if gp is None or gp in active_session.deleted:
        raise GamePlatformNotFoundError("GamePlatform was not found.")
    return [gp]


def _lock_field_hierarchy(
    active_session: Session,
    coerced_field_id: uuid.UUID,
) -> tuple[Game, list[GamePlatform], GameListingField]:
    """
    Acquire `FOR UPDATE` row locks in deterministic global order:
        `Game` -> affected `GamePlatform` (id ASC) -> `GameListingField`
    with `populate_existing=True` inside a `no_autoflush` block.
    """
    field_meta = active_session.execute(
        select(
            GameListingField.game_id,
            GameListingField.game_platform_id,
        ).where(GameListingField.id == coerced_field_id)
    ).first()
    if field_meta is None:
        raise GameListingFieldNotFoundError("GameListingField was not found.")

    field_game_id, field_gp_id = field_meta
    game = active_session.execute(
        select(Game)
        .where(Game.id == field_game_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if game is None:
        raise GameListingFieldNotFoundError("GameListingField was not found.")

    affected_gps = _lock_game_platforms_for_field_scope(
        active_session,
        game_id=game.id,
        game_platform_id=field_gp_id,
    )

    field = active_session.execute(
        select(GameListingField)
        .where(GameListingField.id == coerced_field_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if field is None or field in active_session.deleted:
        raise GameListingFieldNotFoundError("GameListingField was not found.")

    if field.game_id != game.id or field.game_platform_id != field_gp_id:
        raise GameListingFieldPersistenceError(
            "Listing field ownership state changed unexpectedly during lock acquisition."
        )
    return game, affected_gps, field


def _has_model_dependency_on_field(
    active_session: Session,
    field: GameListingField,
    model_cls: type,
) -> bool:
    has_pending_or_dirty = any(
        isinstance(obj, model_cls)
        and obj not in active_session.deleted
        and obj_references_target(
            obj,
            target=field,
            target_cls=GameListingField,
            fk_attr_name='field_id',
            rel_attr_name='field',
        )
        for obj in (*active_session.new, *active_session.dirty)
    )
    if has_pending_or_dirty:
        return True

    deleted_ids = collect_deleted_ids(active_session, model_cls)
    db_stmt = select(model_cls.id).where(model_cls.field_id == field.id)
    if deleted_ids:
        db_stmt = db_stmt.where(model_cls.id.notin_(deleted_ids))
    return active_session.execute(db_stmt.limit(1)).scalar_one_or_none() is not None


def _check_type_change_dependencies(
    active_session: Session,
    field: GameListingField,
    candidate_field_type: str,
) -> None:
    if candidate_field_type in FieldType.OPTION_TYPES:
        return
    if _has_model_dependency_on_field(active_session, field, GameListingFieldOption):
        raise GameListingFieldConflictError(
            "Cannot change field_type away from select/multi_select while options exist."
        )
    if _has_model_dependency_on_field(
        active_session, field, GamePlatformFieldOptionOverride
    ):
        raise GameListingFieldConflictError(
            "Cannot change field_type away from select/multi_select while option overrides exist."
        )


def _check_override_compatibility(
    active_session: Session,
    field: GameListingField,
    candidate_field_type: str,
    candidate_values: dict[str, object],
) -> None:
    """
    Pre-validate all active (non-deleted) `GamePlatformFieldOverride` rows and
    pending/dirty override instances against `candidate_field_type` and
    `candidate_values` before mutating the field.
    """
    deleted_override_ids = collect_deleted_ids(
        active_session, GamePlatformFieldOverride
    )
    db_stmt = select(GamePlatformFieldOverride).where(
        GamePlatformFieldOverride.field_id == field.id
    )
    if deleted_override_ids:
        db_stmt = db_stmt.where(
            GamePlatformFieldOverride.id.notin_(deleted_override_ids)
        )
    persisted_overrides = list(active_session.execute(db_stmt).scalars().all())

    overrides_by_identity: dict[int, GamePlatformFieldOverride] = {}
    for ov in persisted_overrides:
        if ov not in active_session.deleted:
            overrides_by_identity[id(ov)] = ov

    for obj in (*active_session.new, *active_session.dirty):
        if (
            isinstance(obj, GamePlatformFieldOverride)
            and obj not in active_session.deleted
            and obj_references_target(
                obj,
                target=field,
                target_cls=GameListingField,
                fk_attr_name='field_id',
                rel_attr_name='field',
            )
        ):
            overrides_by_identity[id(obj)] = obj

    for ov in overrides_by_identity.values():
        override_values = {
            attr: getattr(ov, f"{attr}_override")
            for attr in ALL_VALIDATION_ATTRS
        }
        try:
            validate_validation_rules_for_type(
                candidate_field_type,
                override_values,
                attr_suffix='_override',
            )
            for min_attr, max_attr in _OVERRIDE_PAIRED_BOUNDS:
                eff_min = (
                    override_values[min_attr]
                    if override_values[min_attr] is not None
                    else candidate_values[min_attr]
                )
                eff_max = (
                    override_values[max_attr]
                    if override_values[max_attr] is not None
                    else candidate_values[max_attr]
                )
                if eff_min is not None and eff_max is not None and eff_max < eff_min:  # type: ignore[operator]
                    raise ValueError(
                        f"Effective {max_attr} ({eff_max}) cannot be less than effective {min_attr} ({eff_min})."
                    )
        except (TypeError, ValueError) as exc:
            raise GameListingFieldConflictError(str(exc)) from exc


def _assert_field_can_be_deleted(
    active_session: Session,
    field: GameListingField,
    affected_gps: list[GamePlatform],
) -> None:
    """
    Verify deletion safety under `no_autoflush` before marking `field` deleted:
    - Never allow deleting published fields (`first_published_at IS NOT NULL`).
    - Respect model guard blocking deletion of any `scope='game_platform'` field
      on a `GamePlatform` that has published history.
    - Block deletion whenever persisted or non-deleted pending/dirty options,
      field overrides, or option overrides reference the field.
    """
    if field.first_published_at is not None:
        raise GameListingFieldDependencyError(
            "Published GameListingField records cannot be deleted; "
            "deactivate with set_game_listing_field_active(..., False) instead."
        )

    if field.scope == FieldScope.GAME_PLATFORM:
        owning_gp = affected_gps[0]
        if is_game_platform_published(
            active_session, owning_gp.id, target=owning_gp
        ):
            raise GameListingFieldDependencyError(
                "GameListingField belonging to a published GamePlatform cannot be deleted; "
                "deactivate with set_game_listing_field_active(..., False) instead."
            )

    for model_cls in _FIELD_DEPENDENCY_MODELS:
        if _has_model_dependency_on_field(active_session, field, model_cls):
            raise GameListingFieldDependencyError(
                "Cannot delete listing field because dependent options or overrides exist; "
                "deactivate with set_game_listing_field_active(..., False) instead."
            )


def create_game_listing_field(
    game_id: uuid.UUID | str,
    field_key: str,
    label: str,
    field_type: str,
    *,
    game_platform_id: uuid.UUID | str | None = None,
    help_text: str | None = None,
    placeholder: str | None = None,
    is_required: bool = False,
    display_order: int = 0,
    min_length: int | None = None,
    max_length: int | None = None,
    regex_pattern: str | None = None,
    min_value: Decimal | int | float | str | None = None,
    max_value: Decimal | int | float | str | None = None,
    allow_decimal: bool | None = None,
    min_date: date | None = None,
    max_date: date | None = None,
    min_selections: int | None = None,
    max_selections: int | None = None,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldSnapshot:
    """
    Create a common (`scope='game'`) or platform-specific (`scope='game_platform'`)
    dynamic listing field, increment affected `GamePlatform.draft_revision`
    values atomically, and log `catalogue.game_listing_field_created`.

    Caller-owned sessions are never committed, rolled back, or closed by this
    service. If a database flush fails inside a caller-owned session, the caller
    must roll back the outer transaction before reusing that Session.
    """
    validate_session_arg(session)
    coerced_game_id = _coerce_field_uuid(game_id, label='game_id')
    coerced_gp_id = (
        _coerce_field_uuid(game_platform_id, label='game_platform_id')
        if game_platform_id is not None
        else None
    )
    coerced_actor_id = _coerce_optional_field_actor_uuid(actor_user_id)

    derived_scope = (
        FieldScope.GAME_PLATFORM if coerced_gp_id is not None else FieldScope.GAME
    )
    normalized_key = _validate_field_key(field_key)
    normalized_label = _validate_field_label(label)
    normalized_type = _validate_field_type(field_type)
    normalized_help_text = _validate_help_text(help_text)
    normalized_placeholder = _validate_placeholder(placeholder)
    validated_required = validate_required_bool(
        is_required,
        field_name='is_required',
        error_cls=GameListingFieldValidationError,
    )
    validated_display_order = _validate_display_order(display_order)

    raw_validation_args: dict[str, object] = {
        'min_length': min_length,
        'max_length': max_length,
        'regex_pattern': regex_pattern,
        'min_value': min_value,
        'max_value': max_value,
        'allow_decimal': allow_decimal,
        'min_date': min_date,
        'max_date': max_date,
        'min_selections': min_selections,
        'max_selections': max_selections,
    }
    validated_rules: dict[str, object] = {
        attr: _validate_single_validation_attr(attr, val)
        for attr, val in raw_validation_args.items()
    }
    _validate_complete_rules_for_type(normalized_type, validated_rules)

    def _create(active_session: Session) -> GameListingFieldSnapshot:
        with active_session.no_autoflush:
            # Lock Game first to serialize against concurrent GamePlatform creations.
            game = active_session.execute(
                select(Game)
                .where(Game.id == coerced_game_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one_or_none()
            if game is None:
                raise GameNotFoundError("Game was not found.")

            owning_gp: GamePlatform | None = None
            if coerced_gp_id is not None:
                gp_owner_game_id = active_session.execute(
                    select(GamePlatform.game_id).where(GamePlatform.id == coerced_gp_id)
                ).scalar_one_or_none()
                if gp_owner_game_id is None:
                    raise GamePlatformNotFoundError("GamePlatform was not found.")
                if gp_owner_game_id != game.id:
                    raise GameListingFieldValidationError(
                        "game_platform_id does not belong to the specified game_id."
                    )

            affected_gps = _lock_game_platforms_for_field_scope(
                active_session,
                game_id=game.id,
                game_platform_id=coerced_gp_id,
            )
            if coerced_gp_id is not None:
                owning_gp = affected_gps[0]

            _check_field_key_uniqueness(
                active_session,
                game=game,
                game_platform=owning_gp,
                scope=derived_scope,
                field_key=normalized_key,
            )

            field = GameListingField(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=owning_gp.id if owning_gp is not None else None,
                scope=derived_scope,
                field_key=normalized_key,
                label=normalized_label,
                field_type=normalized_type,
                help_text=normalized_help_text,
                placeholder=normalized_placeholder,
                is_required=validated_required,
                is_active=True,
                display_order=validated_display_order,
                first_published_at=None,
                **validated_rules,  # type: ignore[arg-type]
            )
            new_audit_values = _field_audit_state(field)
            audit_metadata = _field_metadata(field)

        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1
        active_session.add(field)
        try:
            # record_audit_event flushes field, draft_revision increments, and AuditLog together.
            record_audit_event(
                'catalogue.game_listing_field_created',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field',
                resource_id=field.id,
                description=(
                    f"Created {derived_scope} listing field '{normalized_key}' "
                    f"for game '{game.slug}'."
                ),
                new_values=new_audit_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session):
                if field in active_session.new:
                    active_session.expunge(field)
                for gp, prev_rev in gp_revisions:
                    if not inspect(gp).expired:
                        gp.draft_revision = prev_rev
            raise

        active_session.refresh(field)
        return _build_field_snapshot(field)

    try:
        return run_write(session, _create)
    except (
        GameListingFieldServiceError,
        GameNotFoundError,
        GamePlatformNotFoundError,
    ):
        raise
    except IntegrityError as exc:
        conflict_error = _translate_field_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "GameListingField creation failed due to a database constraint "
            "(game_id=%s, field_key=%s, error=%s).",
            coerced_game_id,
            normalized_key,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not create listing field due to a database constraint."
        ) from exc
    except AuditLoggingPersistenceError as exc:
        if isinstance(exc.__cause__, IntegrityError):
            conflict_error = _translate_field_unique_integrity_error(exc.__cause__)
            if conflict_error is not None:
                raise conflict_error from exc
        logger.error(
            "GameListingField creation failed due to a database error "
            "(game_id=%s, field_key=%s, error=%s).",
            coerced_game_id,
            normalized_key,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not create listing field due to a database error."
        ) from exc
    except AuditLoggingServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "GameListingField creation failed due to a database error "
            "(game_id=%s, field_key=%s, error=%s).",
            coerced_game_id,
            normalized_key,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not create listing field due to a database error."
        ) from exc
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc


def get_game_listing_field(
    field_id: uuid.UUID | str,
    *,
    session: Session | None = None,
) -> GameListingFieldSnapshot:
    """Retrieve a single GameListingField snapshot by UUID."""
    validate_session_arg(session)
    coerced_field_id = _coerce_field_uuid(field_id)

    def _get(active_session: Session) -> GameListingFieldSnapshot:
        field = active_session.execute(
            select(GameListingField).where(GameListingField.id == coerced_field_id)
        ).scalar_one_or_none()
        if field is None:
            raise GameListingFieldNotFoundError("GameListingField was not found.")
        return _build_field_snapshot(field)

    try:
        return run_read(session, _get)
    except GameListingFieldServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "GameListingField lookup failed due to a database error "
            "(field_id=%s, error=%s).",
            coerced_field_id,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not load listing field due to a database error."
        ) from exc


def list_game_listing_fields(
    *,
    page: int = 1,
    per_page: int = 20,
    game_id: uuid.UUID | str | None = None,
    game_platform_id: uuid.UUID | str | None = None,
    scope: str | None = None,
    field_type: str | None = None,
    is_active: bool | None = None,
    is_published: bool | None = None,
    search: str | None = None,
    session: Session | None = None,
) -> GameListingFieldListResult:
    """
    List GameListingField records with strict pagination, filtering across
    game/platform/scope/type/active/published status, wildcard-escaped
    case-insensitive search over `field_key` and `label`, and deterministic ordering.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=GameListingFieldValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=GameListingFieldValidationError,
    )
    coerced_game_id = (
        _coerce_field_uuid(game_id, label='game_id')
        if game_id is not None
        else None
    )
    coerced_gp_id = (
        _coerce_field_uuid(game_platform_id, label='game_platform_id')
        if game_platform_id is not None
        else None
    )
    normalized_scope = (
        _validate_field_scope_filter(scope) if scope is not None else None
    )
    normalized_type = (
        _validate_field_type(field_type) if field_type is not None else None
    )
    validate_optional_bool(
        is_active,
        field_name='is_active',
        error_cls=GameListingFieldValidationError,
    )
    validate_optional_bool(
        is_published,
        field_name='is_published',
        error_cls=GameListingFieldValidationError,
    )
    normalized_search = normalize_search_query(
        search,
        error_cls=GameListingFieldValidationError,
    )

    filters = []
    if coerced_game_id is not None:
        filters.append(GameListingField.game_id == coerced_game_id)
    if coerced_gp_id is not None:
        filters.append(GameListingField.game_platform_id == coerced_gp_id)
    if normalized_scope is not None:
        filters.append(GameListingField.scope == normalized_scope)
    if normalized_type is not None:
        filters.append(GameListingField.field_type == normalized_type)
    if is_active is not None:
        filters.append(GameListingField.is_active == is_active)
    if is_published is True:
        filters.append(GameListingField.first_published_at.is_not(None))
    elif is_published is False:
        filters.append(GameListingField.first_published_at.is_(None))
    if normalized_search is not None:
        pattern = f"%{escape_like_pattern(normalized_search)}%"
        filters.append(
            or_(
                GameListingField.field_key.ilike(pattern, escape='\\'),
                GameListingField.label.ilike(pattern, escape='\\'),
            )
        )

    def _list(active_session: Session) -> GameListingFieldListResult:
        total = int(
            active_session.execute(
                select(func.count(GameListingField.id)).where(*filters)
            ).scalar_one()
        )
        fields = active_session.execute(
            select(GameListingField)
            .where(*filters)
            .order_by(
                GameListingField.display_order.asc(),
                GameListingField.field_key.asc(),
                GameListingField.id.asc(),
            )
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        ).scalars().all()

        return GameListingFieldListResult(
            items=tuple(_build_field_snapshot(field) for field in fields),
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except SQLAlchemyError as exc:
        logger.error(
            "GameListingField listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not list listing fields due to a database error."
        ) from exc


def update_game_listing_field(
    field_id: uuid.UUID | str,
    *,
    field_key: object = UNSET,
    field_type: object = UNSET,
    label: object = UNSET,
    help_text: object = UNSET,
    placeholder: object = UNSET,
    is_required: object = UNSET,
    display_order: object = UNSET,
    min_length: object = UNSET,
    max_length: object = UNSET,
    regex_pattern: object = UNSET,
    min_value: object = UNSET,
    max_value: object = UNSET,
    allow_decimal: object = UNSET,
    min_date: object = UNSET,
    max_date: object = UNSET,
    min_selections: object = UNSET,
    max_selections: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldSnapshot:
    """
    Partially update a GameListingField under deterministic `Game` ->
    `GamePlatform` -> `GameListingField` `FOR UPDATE` row locks.

    Uses `UNSET` vs `None` to allow explicit clearing of nullable attributes,
    enforces published immutability of `field_key`/`field_type`, checks option
    and override compatibility before mutation, suppresses no-op updates/revision
    bumps/audit events, and atomically increments affected `draft_revision`
    counters alongside `catalogue.game_listing_field_updated`.
    """
    validate_session_arg(session)
    coerced_field_id = _coerce_field_uuid(field_id)
    coerced_actor_id = _coerce_optional_field_actor_uuid(actor_user_id)

    raw_updates: dict[str, object] = {
        'field_key': field_key,
        'field_type': field_type,
        'label': label,
        'help_text': help_text,
        'placeholder': placeholder,
        'is_required': is_required,
        'display_order': display_order,
        'min_length': min_length,
        'max_length': max_length,
        'regex_pattern': regex_pattern,
        'min_value': min_value,
        'max_value': max_value,
        'allow_decimal': allow_decimal,
        'min_date': min_date,
        'max_date': max_date,
        'min_selections': min_selections,
        'max_selections': max_selections,
    }
    provided_updates = {
        attr: val for attr, val in raw_updates.items() if val is not UNSET
    }
    if not provided_updates:
        raise GameListingFieldValidationError(
            "At least one listing field attribute must be provided for update."
        )

    validated_updates: dict[str, object] = {}
    for attr, raw_val in provided_updates.items():
        if attr == 'field_key':
            validated_updates[attr] = _validate_field_key(raw_val)
        elif attr == 'field_type':
            validated_updates[attr] = _validate_field_type(raw_val)
        elif attr == 'label':
            validated_updates[attr] = _validate_field_label(raw_val)
        elif attr == 'help_text':
            validated_updates[attr] = _validate_help_text(raw_val)
        elif attr == 'placeholder':
            validated_updates[attr] = _validate_placeholder(raw_val)
        elif attr == 'is_required':
            validated_updates[attr] = validate_required_bool(
                raw_val,
                field_name='is_required',
                error_cls=GameListingFieldValidationError,
            )
        elif attr == 'display_order':
            validated_updates[attr] = _validate_display_order(raw_val)
        else:
            validated_updates[attr] = _validate_single_validation_attr(attr, raw_val)

    def _update(active_session: Session) -> GameListingFieldSnapshot:
        with active_session.no_autoflush:
            game, affected_gps, field = _lock_field_hierarchy(
                active_session, coerced_field_id
            )
            previous_values: dict[str, object] = {
                'field_key': field.field_key,
                'field_type': field.field_type,
                'label': field.label,
                'help_text': field.help_text,
                'placeholder': field.placeholder,
                'is_required': bool(field.is_required),
                'display_order': int(field.display_order),
                'min_length': (
                    int(field.min_length) if field.min_length is not None else None
                ),
                'max_length': (
                    int(field.max_length) if field.max_length is not None else None
                ),
                'regex_pattern': field.regex_pattern,
                'min_value': field.min_value,
                'max_value': field.max_value,
                'allow_decimal': (
                    bool(field.allow_decimal)
                    if field.allow_decimal is not None
                    else None
                ),
                'min_date': field.min_date,
                'max_date': field.max_date,
                'min_selections': (
                    int(field.min_selections)
                    if field.min_selections is not None
                    else None
                ),
                'max_selections': (
                    int(field.max_selections)
                    if field.max_selections is not None
                    else None
                ),
            }

            changed_fields = [
                attr
                for attr in _FIELD_UPDATABLE_ATTRS
                if attr in validated_updates
                and previous_values[attr] != validated_updates[attr]
            ]
            if not changed_fields:
                return _build_field_snapshot(field)

            if field.first_published_at is not None and (
                'field_key' in changed_fields or 'field_type' in changed_fields
            ):
                raise GameListingFieldConflictError(
                    "Published GameListingField records cannot modify field_key or field_type."
                )

            candidate_values = {**previous_values, **validated_updates}
            candidate_field_type = candidate_values['field_type']
            assert isinstance(candidate_field_type, str)

            if 'field_type' in changed_fields:
                _check_type_change_dependencies(
                    active_session, field, candidate_field_type
                )

            _validate_complete_rules_for_type(candidate_field_type, candidate_values)

            if 'field_key' in changed_fields:
                _check_field_key_uniqueness(
                    active_session,
                    game=game,
                    game_platform=(
                        affected_gps[0]
                        if field.scope == FieldScope.GAME_PLATFORM
                        else None
                    ),
                    scope=field.scope,
                    field_key=candidate_values['field_key'],  # type: ignore[arg-type]
                    exclude_field_id=field.id,
                )

            _check_override_compatibility(
                active_session, field, candidate_field_type, candidate_values
            )

        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        for attr in changed_fields:
            setattr(field, attr, candidate_values[attr])
        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1

        old_changed = {
            attr: _serialize_audit_value(previous_values[attr])
            for attr in changed_fields
        }
        new_changed = {
            attr: _serialize_audit_value(candidate_values[attr])
            for attr in changed_fields
        }
        audit_metadata = _field_metadata(field)
        audit_metadata['changed_fields'] = sorted(changed_fields)

        try:
            # record_audit_event flushes field updates, draft_revision increments, and AuditLog together.
            record_audit_event(
                'catalogue.game_listing_field_updated',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field',
                resource_id=field.id,
                description=f"Updated listing field '{field.field_key}'.",
                old_values=old_changed,
                new_values=new_changed,
                metadata=audit_metadata,
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session):
                if not inspect(field).expired:
                    for attr in changed_fields:
                        setattr(field, attr, previous_values[attr])
                for gp, prev_rev in gp_revisions:
                    if not inspect(gp).expired:
                        gp.draft_revision = prev_rev
            raise

        active_session.refresh(field)
        return _build_field_snapshot(field)

    try:
        return run_write(session, _update)
    except (GameListingFieldServiceError, GamePlatformNotFoundError):
        raise
    except IntegrityError as exc:
        conflict_error = _translate_field_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "GameListingField update failed due to a database constraint "
            "(field_id=%s, error=%s).",
            coerced_field_id,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not update listing field due to a database constraint."
        ) from exc
    except CatalogueImmutabilityError as exc:
        raise GameListingFieldConflictError(str(exc)) from exc
    except AuditLoggingPersistenceError as exc:
        cause = exc.__cause__
        if isinstance(cause, IntegrityError):
            conflict_error = _translate_field_unique_integrity_error(cause)
            if conflict_error is not None:
                raise conflict_error from exc
        if isinstance(cause, CatalogueImmutabilityError):
            raise GameListingFieldConflictError(str(cause)) from exc
        logger.error(
            "GameListingField update failed due to a database error "
            "(field_id=%s, error=%s).",
            coerced_field_id,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not update listing field due to a database error."
        ) from exc
    except AuditLoggingServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "GameListingField update failed due to a database error "
            "(field_id=%s, error=%s).",
            coerced_field_id,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not update listing field due to a database error."
        ) from exc
    except (TypeError, ValueError) as exc:
        raise GameListingFieldValidationError(str(exc)) from exc


def set_game_listing_field_active(
    field_id: uuid.UUID | str,
    is_active: bool,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameListingFieldSnapshot:
    """
    Activate or deactivate a GameListingField under deterministic `Game` ->
    `GamePlatform` -> `GameListingField` `FOR UPDATE` row locks without altering
    options, overrides, publication markers, or snapshots.

    Repeated transitions are treated as no-ops (no revision increment, no audit).

    Caller-owned sessions must be rolled back by the caller after a failed flush
    before reusing that Session.
    """
    validate_session_arg(session)
    coerced_field_id = _coerce_field_uuid(field_id)
    coerced_actor_id = _coerce_optional_field_actor_uuid(actor_user_id)
    validate_required_bool(
        is_active,
        field_name='is_active',
        error_cls=GameListingFieldValidationError,
    )

    def _set_active(active_session: Session) -> GameListingFieldSnapshot:
        with active_session.no_autoflush:
            _, affected_gps, field = _lock_field_hierarchy(
                active_session, coerced_field_id
            )
            previous_active = bool(field.is_active)
            if previous_active == is_active:
                return _build_field_snapshot(field)

        existing_audit_ids = {
            id(obj) for obj in active_session.new if isinstance(obj, AuditLog)
        }
        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]
        field.is_active = is_active
        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1

        action_verb = "Activated" if is_active else "Deactivated"

        def _restore_in_memory_if_active() -> None:
            if session_tx_is_active(active_session):
                if not inspect(field).expired:
                    field.is_active = previous_active
                for gp, prev_rev in gp_revisions:
                    if not inspect(gp).expired:
                        gp.draft_revision = prev_rev
                _expunge_unsaved_audit_logs(active_session, existing_audit_ids)

        try:
            # record_audit_event flushes status change, draft_revision increments, and AuditLog together.
            record_audit_event(
                'catalogue.game_listing_field_status_changed',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field',
                resource_id=field.id,
                description=f"{action_verb} listing field '{field.field_key}'.",
                old_values={'is_active': previous_active},
                new_values={'is_active': is_active},
                metadata=_field_metadata(field),
                session=active_session,
            )
        except CatalogueImmutabilityError as exc:
            _restore_in_memory_if_active()
            if _is_catalogue_invariant_hook_for_target(exc, field=field):
                raise GameListingFieldConflictError(str(exc)) from exc
            raise
        except AuditLoggingPersistenceError as exc:
            _restore_in_memory_if_active()
            logger.error(
                "GameListingField status update failed due to an audit/database error "
                "(field_id=%s, error=%s).",
                coerced_field_id,
                type(exc).__name__,
            )
            raise GameListingFieldPersistenceError(
                "Could not update listing field status due to a database error."
            ) from exc
        except AuditLoggingServiceError:
            _restore_in_memory_if_active()
            raise
        except SQLAlchemyError as exc:
            _restore_in_memory_if_active()
            logger.error(
                "GameListingField status update failed due to a database error "
                "(field_id=%s, error=%s).",
                coerced_field_id,
                type(exc).__name__,
            )
            raise GameListingFieldPersistenceError(
                "Could not update listing field status due to a database error."
            ) from exc
        except (ValueError, TypeError) as exc:
            _restore_in_memory_if_active()
            # Only translate verified catalogue model invariant/compatibility hook
            # failures directly attributable to the target field or compatibility checks
            # on its overrides; unrelated pending objects, affected-GamePlatform hooks,
            # external listeners, and programming errors propagate unmasked.
            if _is_catalogue_invariant_hook_for_target(exc, field=field):
                raise GameListingFieldConflictError(str(exc)) from exc
            raise
        except BaseException:
            _restore_in_memory_if_active()
            raise

        active_session.refresh(field)
        return _build_field_snapshot(field)

    try:
        return run_write(session, _set_active)
    except (GameListingFieldServiceError, GamePlatformNotFoundError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "GameListingField status update failed due to a database error "
            "(field_id=%s, error=%s).",
            coerced_field_id,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not update listing field status due to a database error."
        ) from exc


def delete_game_listing_field(
    field_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unused unpublished draft GameListingField after
    explicitly verifying no dependent options, overrides, or blocking published
    states exist, recording `catalogue.game_listing_field_deleted`, and
    incrementing affected `GamePlatform.draft_revision` counters atomically.

    Caller-owned sessions must be rolled back by the caller after a failed flush
    before reusing that Session.
    """
    validate_session_arg(session)
    coerced_field_id = _coerce_field_uuid(field_id)
    coerced_actor_id = _coerce_optional_field_actor_uuid(actor_user_id)

    def _delete(active_session: Session) -> None:
        with active_session.no_autoflush:
            _, affected_gps, field = _lock_field_hierarchy(
                active_session, coerced_field_id
            )
            _assert_field_can_be_deleted(active_session, field, affected_gps)
            old_audit_values = _field_audit_state(field)
            audit_metadata = _field_metadata(field)

        existing_audit_ids = {
            id(obj) for obj in active_session.new if isinstance(obj, AuditLog)
        }
        gp_revisions = [(gp, int(gp.draft_revision)) for gp in affected_gps]

        # Phase 1: record audit event (flushes pending session state + AuditLog).
        # `field` has not been marked deleted yet; model-hook exceptions raised during
        # this flush originate from unrelated caller-staged objects and must propagate
        # unmasked rather than being misattributed to `field`.
        try:
            record_audit_event(
                'catalogue.game_listing_field_deleted',
                actor_user_id=coerced_actor_id,
                resource_type='game_listing_field',
                resource_id=field.id,
                description=f"Deleted listing field '{field.field_key}'.",
                old_values=old_audit_values,
                metadata=audit_metadata,
                session=active_session,
            )
        except (AuditLoggingPersistenceError, SQLAlchemyError) as exc:
            if session_tx_is_active(active_session):
                _expunge_unsaved_audit_logs(active_session, existing_audit_ids)
            logger.error(
                "GameListingField deletion audit failed due to a database error "
                "(field_id=%s, error=%s).",
                coerced_field_id,
                type(exc).__name__,
            )
            raise GameListingFieldPersistenceError(
                "Could not delete listing field due to a database error."
            ) from exc
        except BaseException:
            if session_tx_is_active(active_session):
                _expunge_unsaved_audit_logs(active_session, existing_audit_ids)
            raise

        # Phase 2: apply draft_revision increments and flush target deletion.
        def _restore_revisions_if_active() -> None:
            if session_tx_is_active(active_session):
                for gp, prev_rev in gp_revisions:
                    if not inspect(gp).expired:
                        gp.draft_revision = prev_rev

        for gp, prev_rev in gp_revisions:
            gp.draft_revision = prev_rev + 1
        try:
            with active_session.no_autoflush:
                active_session.delete(field)
            active_session.flush()
        except IntegrityError as exc:
            _restore_revisions_if_active()
            logger.error(
                "GameListingField deletion blocked by database constraint "
                "(field_id=%s, error=%s).",
                coerced_field_id,
                type(exc).__name__,
            )
            raise GameListingFieldDependencyError(
                "Cannot delete listing field because dependent configuration records "
                "or published history exist; deactivate it instead."
            ) from exc
        except CatalogueImmutabilityError as exc:
            _restore_revisions_if_active()
            if _is_catalogue_deletion_hook_for_target(exc, field=field):
                logger.error(
                    "GameListingField deletion blocked by immutability guard "
                    "(field_id=%s, error=%s).",
                    coerced_field_id,
                    type(exc).__name__,
                )
                raise GameListingFieldDependencyError(
                    "Cannot delete listing field because dependent configuration records "
                    "or published history exist; deactivate it instead."
                ) from exc
            if _is_catalogue_invariant_hook_for_target(exc, field=field):
                raise GameListingFieldConflictError(str(exc)) from exc
            raise
        except (ValueError, TypeError) as exc:
            _restore_revisions_if_active()
            if isinstance(exc, ValueError) and _is_catalogue_deletion_hook_for_target(
                exc, field=field
            ):
                raise GameListingFieldDependencyError(str(exc)) from exc
            if _is_catalogue_invariant_hook_for_target(exc, field=field):
                raise GameListingFieldConflictError(str(exc)) from exc
            raise
        except SQLAlchemyError as exc:
            _restore_revisions_if_active()
            logger.error(
                "GameListingField deletion failed due to a database error "
                "(field_id=%s, error=%s).",
                coerced_field_id,
                type(exc).__name__,
            )
            raise GameListingFieldPersistenceError(
                "Could not delete listing field due to a database error."
            ) from exc
        except BaseException:
            _restore_revisions_if_active()
            raise

    try:
        run_write(session, _delete)
    except (GameListingFieldServiceError, GamePlatformNotFoundError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "GameListingField deletion failed due to a database error "
            "(field_id=%s, error=%s).",
            coerced_field_id,
            type(exc).__name__,
        )
        raise GameListingFieldPersistenceError(
            "Could not delete listing field due to a database error."
        ) from exc
