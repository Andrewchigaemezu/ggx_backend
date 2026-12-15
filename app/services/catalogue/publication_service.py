"""
Catalogue configuration publication service for GGX Backend (Phase 3B).

Implements atomic publication of a `GamePlatform`'s effective listing schema:
  - strict validation of caller inputs and unflushed caller-owned Session state;
  - persisted actor verification (`users.id`) when `actor_user_id` is supplied;
  - deadlock-free `FOR UPDATE` locking (`Game -> Platform -> GamePlatform ->
    GameListingField -> GamePlatformFieldOverride -> GameListingFieldOption ->
    GamePlatformFieldOptionOverride`) with `populate_existing=True` and `no_autoflush`;
  - schema readiness validation, canonical JSON v1 snapshot generation, and
    deterministic SHA-256 hashing delegated strictly to `schema_resolver_service`;
  - immutable `GamePlatformConfigVersion` creation on new/changed schemas, or
    redundant-version-free `published_revision` synchronization on unchanged hashes;
  - authorized `first_published_at` stamping via `authorize_first_publication()`
    for newly published snapshot-included entities (never Mode A option overrides);
  - single-transaction audit recording via `catalogue.game_platform_config_published`.

Caller-owned Session contract:
    When `session` is provided, callers must flush intended draft changes to the
    target Game, Platform, GamePlatform, or configuration records before calling
    `publish_game_platform_config()`. Publication never auto-flushes, commits,
    rolls back, or closes a caller-owned Session, and callers must roll back their
    outer transaction following any database flush failure.
"""
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import uuid
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.orm.base import NO_VALUE
from app.models import (
    AuditLog,
    FieldScope,
    Game,
    GameListingField,
    GameListingFieldOption,
    GamePlatform,
    GamePlatformConfigVersion,
    GamePlatformFieldOptionOverride,
    GamePlatformFieldOverride,
    Platform,
    User,
)
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    authorize_first_publication,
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
    coerce_domain_uuid,
    coerce_optional_actor_uuid,
    collect_deleted_ids,
    ensure_utc,
    run_write,
    safe_coerce_uuid,
    session_tx_is_active,
    validate_positive_int,
    validate_session_arg,
)
from app.services.catalogue.game_platform_service import GamePlatformNotFoundError
from app.services.catalogue.schema_resolver_service import (
    OPTION_SOURCE_BASE,
    OPTION_SOURCE_INHERITED_OVERRIDE,
    OPTION_SOURCE_PLATFORM_ADDED,
    EffectiveListingSchema,
    PublishedListingSchema,
    SchemaResolverPersistenceError,
    SchemaResolverServiceError,
    SchemaValidationIssue,
    validate_listing_schema_for_publication,
)

logger = logging.getLogger(__name__)

PUBLICATION_AUDIT_ACTION = 'catalogue.game_platform_config_published'
_GAME_PLATFORM_RESOURCE_TYPE = 'game_platform'
_VERSION_UNIQUE_CONSTRAINT = 'uq_gpcv_gp_id_version_number'
_ACTOR_FK_CONSTRAINTS = frozenset({
    'fk_gpcv_created_by_users',
    'fk_audit_logs_actor_user_id_users',
})


class PublicationServiceError(RuntimeError):
    """Base exception for catalogue publication service failures."""


class PublicationValidationError(PublicationServiceError, ValueError):
    """
    Raised when publication inputs fail validation or the effective schema fails
    publication-readiness checks (`issues` contains structured errors/warnings).
    """

    def __init__(
        self,
        message: str,
        *,
        issues: tuple[SchemaValidationIssue, ...] = (),
    ) -> None:
        super().__init__(message)
        self.issues: tuple[SchemaValidationIssue, ...] = tuple(issues)


class PublicationConflictError(PublicationServiceError):
    """
    Raised when target entities are inactive, the caller Session has unflushed
    target-related changes, concurrency/version checks conflict, or immutability
    constraints prevent publication.
    """


class PublicationRevisionMismatchError(PublicationConflictError):
    """Raised when `expected_draft_revision` does not match locked `draft_revision`."""

    def __init__(
        self,
        message: str,
        *,
        expected_draft_revision: int | None = None,
        actual_draft_revision: int | None = None,
    ) -> None:
        super().__init__(message)
        self.expected_draft_revision = expected_draft_revision
        self.actual_draft_revision = actual_draft_revision


class PublicationPersistenceError(PublicationServiceError):
    """Raised when snapshot, publication metadata, or audit persistence fails."""


@dataclass(frozen=True, slots=True)
class PublishGamePlatformConfigResult:
    """Immutable outcome DTO returned by `publish_game_platform_config()`."""

    game_platform_id: uuid.UUID
    game_id: uuid.UUID
    platform_id: uuid.UUID
    published: bool
    version_created: bool
    unchanged: bool
    config_version_id: uuid.UUID | None
    version_number: int
    draft_revision: int
    published_revision: int
    has_unpublished_changes: bool
    schema_hash: str
    created_at: datetime | None
    created_by: uuid.UUID | None
    first_published_entities_stamped: int
    published_schema: PublishedListingSchema | None


def _coerce_pub_uuid(value: object, *, label: str) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=PublicationValidationError,
    )


def _resolve_link_uuids(
    obj: object,
    fk_attr_name: str,
    rel_attr_name: str | None,
    rel_cls: type | None,
) -> tuple[uuid.UUID | None, object | None, set[uuid.UUID], object | None]:
    """
    Resolve effective current UUID, current relationship object, previous UUIDs,
    and previous relationship object on an in-session ORM object without triggering
    lazy loads or unintended autoflush, honoring whichever of FK or relationship
    changed in the Session.
    """
    state = inspect(obj)
    fk_attr = state.attrs[fk_attr_name]
    curr_fk = safe_coerce_uuid(fk_attr.loaded_value)
    fk_changed = fk_attr.history.has_changes()
    prev_fk = (
        safe_coerce_uuid(fk_attr.history.deleted[0])
        if fk_attr.history.deleted
        else None
    )

    curr_rel = None
    prev_rel = None
    curr_rel_id: uuid.UUID | None = None
    prev_rel_id: uuid.UUID | None = None
    rel_changed = False

    if rel_attr_name is not None and rel_attr_name in state.attrs:
        rel_attr = state.attrs[rel_attr_name]
        rel_changed = rel_attr.history.has_changes()
        rel_loaded = rel_attr.loaded_value
        curr_rel = None if rel_loaded is NO_VALUE else rel_loaded
        if rel_attr.history.deleted:
            prev_rel = rel_attr.history.deleted[0]
        if rel_cls is not None:
            curr_rel_id = _obj_pk_uuid(curr_rel) if isinstance(curr_rel, rel_cls) else None
            prev_rel_id = _obj_pk_uuid(prev_rel) if isinstance(prev_rel, rel_cls) else None

    if fk_changed and not rel_changed:
        effective_curr_id = curr_fk
        effective_curr_rel = None
    elif rel_changed and not fk_changed:
        effective_curr_id = curr_rel_id
        effective_curr_rel = curr_rel
    else:
        effective_curr_id = curr_rel_id if curr_rel_id is not None else curr_fk
        effective_curr_rel = curr_rel

    prev_ids: set[uuid.UUID] = set()
    if prev_fk is not None:
        prev_ids.add(prev_fk)
    if prev_rel_id is not None:
        prev_ids.add(prev_rel_id)

    return effective_curr_id, effective_curr_rel, prev_ids, prev_rel


def _obj_pk_uuid(obj: object) -> uuid.UUID | None:
    state = inspect(obj)
    if state.identity:
        return safe_coerce_uuid(state.identity[0])
    return safe_coerce_uuid(state.attrs.id.loaded_value)


def _is_dirty_scalar_or_fk(active_session: Session, obj: object) -> bool:
    return active_session.is_modified(obj, include_collections=False)


def _is_target_field_candidate(
    field_obj: GameListingField,
    *,
    target_game_id: uuid.UUID,
    target_gp_id: uuid.UUID,
    persisted_field_ids: set[uuid.UUID],
) -> bool:
    field_pk = _obj_pk_uuid(field_obj)
    if field_pk is not None and field_pk in persisted_field_ids:
        return True

    eff_curr_game_id, _, prev_game_ids, _ = _resolve_link_uuids(
        field_obj, 'game_id', 'game', Game
    )
    eff_curr_gp_id, _, prev_gp_ids, _ = _resolve_link_uuids(
        field_obj, 'game_platform_id', 'game_platform', GamePlatform
    )

    state = inspect(field_obj)
    scope_attr = state.attrs.scope
    curr_scope = scope_attr.loaded_value if scope_attr.loaded_value is not NO_VALUE else None
    prev_scope = scope_attr.history.deleted[0] if scope_attr.history.deleted else None

    # Common field for target game, or platform-specific field targeting target_gp_id.
    if eff_curr_game_id == target_game_id:
        if eff_curr_gp_id == target_gp_id:
            return True
        if eff_curr_gp_id is None and curr_scope in (FieldScope.GAME, None):
            return True

    if target_game_id in prev_game_ids:
        if target_gp_id in prev_gp_ids:
            return True
        if not prev_gp_ids and (prev_scope == FieldScope.GAME or curr_scope == FieldScope.GAME):
            return True

    # Catch platform-specific fields referencing target_gp_id (even if game_id wasn't set yet)
    # or moved between target_gp_id and another association/scope.
    if eff_curr_gp_id == target_gp_id or target_gp_id in prev_gp_ids:
        return True

    return False


def _detect_unflushed_target_gp_in_new(
    active_session: Session,
    target_gp_id: uuid.UUID,
) -> None:
    """Reject publication if the target GamePlatform itself is pending in `session.new`."""
    for obj in active_session.new:
        if isinstance(obj, GamePlatform) and _obj_pk_uuid(obj) == target_gp_id:
            raise PublicationConflictError(
                "Caller Session contains an unflushed target GamePlatform; "
                "flush draft changes before publishing."
            )


def _assert_no_unflushed_target_changes(
    active_session: Session,
    *,
    target_gp_id: uuid.UUID,
    target_game_id: uuid.UUID,
    target_platform_id: uuid.UUID,
) -> None:
    """
    Detect any pending (`new`, scalar-dirty `dirty`, or `deleted`) ORM changes in
    the caller-owned Session associated with the target Game, Platform,
    GamePlatform, or any configuration entity contributing to its schema.
    Unrelated pending objects in the same Session are intentionally ignored.
    """
    with active_session.no_autoflush:
        persisted_field_ids = set(
            active_session.execute(
                select(GameListingField.id).where(
                    GameListingField.game_id == target_game_id,
                    (GameListingField.scope == FieldScope.GAME)
                    | (GameListingField.game_platform_id == target_gp_id),
                )
            ).scalars().all()
        )
        persisted_field_override_ids = set(
            active_session.execute(
                select(GamePlatformFieldOverride.id).where(
                    GamePlatformFieldOverride.game_platform_id == target_gp_id,
                )
            ).scalars().all()
        )
        persisted_option_ids: set[uuid.UUID] = set()
        if persisted_field_ids:
            persisted_option_ids = set(
                active_session.execute(
                    select(GameListingFieldOption.id).where(
                        GameListingFieldOption.field_id.in_(persisted_field_ids)
                    )
                ).scalars().all()
            )
        persisted_option_override_ids = set(
            active_session.execute(
                select(GamePlatformFieldOptionOverride.id).where(
                    GamePlatformFieldOptionOverride.game_platform_id == target_gp_id,
                )
            ).scalars().all()
        )
        persisted_config_version_ids = set(
            active_session.execute(
                select(GamePlatformConfigVersion.id).where(
                    GamePlatformConfigVersion.game_platform_id == target_gp_id,
                )
            ).scalars().all()
        )

    pending_target_fields: list[GameListingField] = []
    pending_target_field_ids: set[uuid.UUID] = set()

    def _iter_pending_objects():
        for obj in active_session.new:
            yield 'new', obj
        for obj in active_session.deleted:
            yield 'deleted', obj
        for obj in active_session.dirty:
            if _is_dirty_scalar_or_fk(active_session, obj):
                yield 'dirty', obj

    # Pass 1: inspect parents, GamePlatform, config versions, overrides, and target fields.
    deferred_options: list[GameListingFieldOption] = []
    for kind, obj in _iter_pending_objects():
        if isinstance(obj, Game) and _obj_pk_uuid(obj) == target_game_id:
            raise PublicationConflictError(
                f"Caller Session contains unflushed ({kind}) changes to target Game; "
                "flush draft changes before publishing."
            )
        if isinstance(obj, Platform) and _obj_pk_uuid(obj) == target_platform_id:
            raise PublicationConflictError(
                f"Caller Session contains unflushed ({kind}) changes to target Platform; "
                "flush draft changes before publishing."
            )
        if isinstance(obj, GamePlatform):
            obj_id = _obj_pk_uuid(obj)
            if obj_id == target_gp_id:
                raise PublicationConflictError(
                    f"Caller Session contains unflushed ({kind}) changes to target GamePlatform; "
                    "flush draft changes before publishing."
                )
        if isinstance(obj, GamePlatformConfigVersion):
            obj_id = _obj_pk_uuid(obj)
            curr_gp_id, _, prev_gp_ids, _ = _resolve_link_uuids(
                obj, 'game_platform_id', None, None
            )
            if (
                (obj_id is not None and obj_id in persisted_config_version_ids)
                or curr_gp_id == target_gp_id
                or target_gp_id in prev_gp_ids
            ):
                raise PublicationConflictError(
                    "Caller Session contains unflushed GamePlatformConfigVersion changes; "
                    "flush draft changes before publishing."
                )
        if isinstance(obj, GameListingField):
            if _is_target_field_candidate(
                obj,
                target_game_id=target_game_id,
                target_gp_id=target_gp_id,
                persisted_field_ids=persisted_field_ids,
            ):
                pending_target_fields.append(obj)
                obj_id = _obj_pk_uuid(obj)
                if obj_id is not None:
                    pending_target_field_ids.add(obj_id)
                raise PublicationConflictError(
                    f"Caller Session contains unflushed ({kind}) GameListingField changes "
                    "for the target GamePlatform schema; flush draft changes before publishing."
                )
        if isinstance(obj, GamePlatformFieldOverride):
            obj_id = _obj_pk_uuid(obj)
            eff_gp_id, _, prev_gp_ids, _ = _resolve_link_uuids(
                obj, 'game_platform_id', 'game_platform', GamePlatform
            )
            if (
                (obj_id is not None and obj_id in persisted_field_override_ids)
                or eff_gp_id == target_gp_id
                or target_gp_id in prev_gp_ids
            ):
                raise PublicationConflictError(
                    f"Caller Session contains unflushed ({kind}) GamePlatformFieldOverride changes "
                    "for the target GamePlatform; flush draft changes before publishing."
                )
        if isinstance(obj, GamePlatformFieldOptionOverride):
            obj_id = _obj_pk_uuid(obj)
            eff_gp_id, _, prev_gp_ids, _ = _resolve_link_uuids(
                obj, 'game_platform_id', 'game_platform', GamePlatform
            )
            if (
                (obj_id is not None and obj_id in persisted_option_override_ids)
                or eff_gp_id == target_gp_id
                or target_gp_id in prev_gp_ids
            ):
                raise PublicationConflictError(
                    f"Caller Session contains unflushed ({kind}) GamePlatformFieldOptionOverride "
                    "changes for the target GamePlatform; flush draft changes before publishing."
                )
        if isinstance(obj, GameListingFieldOption):
            deferred_options.append(obj)

    # Pass 2: check GameListingFieldOption objects tied to target fields.
    all_target_field_ids = persisted_field_ids | pending_target_field_ids
    for opt_obj in deferred_options:
        opt_id = _obj_pk_uuid(opt_obj)
        eff_field_id, curr_field_rel, prev_field_ids, prev_field_rel = _resolve_link_uuids(
            opt_obj, 'field_id', 'field', GameListingField
        )
        if (
            (opt_id is not None and opt_id in persisted_option_ids)
            or eff_field_id in all_target_field_ids
            or bool(prev_field_ids & all_target_field_ids)
            or any(curr_field_rel is tf or prev_field_rel is tf for tf in pending_target_fields)
            or (
                isinstance(curr_field_rel, GameListingField)
                and _is_target_field_candidate(
                    curr_field_rel,
                    target_game_id=target_game_id,
                    target_gp_id=target_gp_id,
                    persisted_field_ids=persisted_field_ids,
                )
            )
            or (
                isinstance(prev_field_rel, GameListingField)
                and _is_target_field_candidate(
                    prev_field_rel,
                    target_game_id=target_game_id,
                    target_gp_id=target_gp_id,
                    persisted_field_ids=persisted_field_ids,
                )
            )
        ):
            raise PublicationConflictError(
                "Caller Session contains unflushed GameListingFieldOption changes for "
                "the target GamePlatform schema; flush draft changes before publishing."
            )


def _lock_parent_hierarchy(
    active_session: Session,
    *,
    game_platform_id: uuid.UUID,
    game_id: uuid.UUID,
    platform_id: uuid.UUID,
) -> tuple[Game, Platform, GamePlatform]:
    """
    Acquire `FOR UPDATE` row locks with `populate_existing=True` under `no_autoflush`
    in the exact approved order: `Game -> Platform -> GamePlatform`.
    """
    with active_session.no_autoflush:
        game = active_session.execute(
            select(Game)
            .where(Game.id == game_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if game is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        platform = active_session.execute(
            select(Platform)
            .where(Platform.id == platform_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if platform is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        gp = active_session.execute(
            select(GamePlatform)
            .where(GamePlatform.id == game_platform_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if gp is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

    return game, platform, gp


def _lock_child_configuration(
    active_session: Session,
    *,
    game_id: uuid.UUID,
    game_platform_id: uuid.UUID,
) -> tuple[
    dict[uuid.UUID, GameListingField],
    dict[uuid.UUID, GamePlatformFieldOverride],
    dict[uuid.UUID, GameListingFieldOption],
    dict[uuid.UUID, GamePlatformFieldOptionOverride],
]:
    """
    Acquire deterministic primary-key-ordered `FOR UPDATE` locks across all
    applicable catalogue configuration entities in the approved sequence:
        GameListingField -> GamePlatformFieldOverride ->
        GameListingFieldOption -> GamePlatformFieldOptionOverride
    """
    with active_session.no_autoflush:
        locked_fields = list(
            active_session.execute(
                select(GameListingField)
                .where(
                    GameListingField.game_id == game_id,
                    (GameListingField.scope == FieldScope.GAME)
                    | (GameListingField.game_platform_id == game_platform_id),
                )
                .order_by(GameListingField.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalars().all()
        )
        fields_by_id = {f.id: f for f in locked_fields}

        locked_field_overrides = list(
            active_session.execute(
                select(GamePlatformFieldOverride)
                .where(GamePlatformFieldOverride.game_platform_id == game_platform_id)
                .order_by(GamePlatformFieldOverride.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalars().all()
        )
        field_overrides_by_id = {ov.id: ov for ov in locked_field_overrides}

        locked_options: list[GameListingFieldOption] = []
        if fields_by_id:
            locked_options = list(
                active_session.execute(
                    select(GameListingFieldOption)
                    .where(GameListingFieldOption.field_id.in_(tuple(fields_by_id.keys())))
                    .order_by(GameListingFieldOption.id.asc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).scalars().all()
            )
        options_by_id = {opt.id: opt for opt in locked_options}

        locked_option_overrides = list(
            active_session.execute(
                select(GamePlatformFieldOptionOverride)
                .where(GamePlatformFieldOptionOverride.game_platform_id == game_platform_id)
                .order_by(GamePlatformFieldOptionOverride.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalars().all()
        )
        option_overrides_by_id = {ov.id: ov for ov in locked_option_overrides}

    return (
        fields_by_id,
        field_overrides_by_id,
        options_by_id,
        option_overrides_by_id,
    )


def _verify_actor_user_exists(
    active_session: Session,
    actor_user_id: uuid.UUID,
) -> None:
    """Verify a supplied `actor_user_id` corresponds to a persisted `User`."""
    deleted_user_ids = collect_deleted_ids(active_session, User)
    if actor_user_id in deleted_user_ids:
        raise PublicationValidationError("Referenced actor_user_id does not exist.")
    with active_session.no_autoflush:
        found = active_session.execute(
            select(User.id).where(User.id == actor_user_id)
        ).scalar_one_or_none()
    if found is None:
        raise PublicationValidationError("Referenced actor_user_id does not exist.")


def _collect_unpublished_snapshot_targets(
    effective_schema: EffectiveListingSchema,
    *,
    fields_by_id: dict[uuid.UUID, GameListingField],
    field_overrides_by_id: dict[uuid.UUID, GamePlatformFieldOverride],
    options_by_id: dict[uuid.UUID, GameListingFieldOption],
    option_overrides_by_id: dict[uuid.UUID, GamePlatformFieldOptionOverride],
) -> list[object]:
    """
    Collect persistent ORM entities included in `effective_schema` whose
    `first_published_at` is currently NULL. Never includes Mode A option overrides.
    """
    targets: list[object] = []
    seen_keys: set[tuple[type, uuid.UUID]] = set()

    def _append_if_unpublished(rec: object | None) -> None:
        if rec is None:
            return
        if getattr(rec, 'first_published_at', None) is not None:
            return
        key = (type(rec), rec.id)  # type: ignore[attr-defined]
        if key not in seen_keys:
            seen_keys.add(key)
            targets.append(rec)

    for field_dto in effective_schema.fields:
        _append_if_unpublished(fields_by_id.get(field_dto.id))
        if field_dto.field_override_id is not None:
            _append_if_unpublished(field_overrides_by_id.get(field_dto.field_override_id))
        for opt_dto in field_dto.options:
            if opt_dto.source in (OPTION_SOURCE_BASE, OPTION_SOURCE_INHERITED_OVERRIDE):
                if opt_dto.base_option_id is not None:
                    _append_if_unpublished(options_by_id.get(opt_dto.base_option_id))
            elif opt_dto.source == OPTION_SOURCE_PLATFORM_ADDED:
                if opt_dto.override_id is not None:
                    mode_b_override = option_overrides_by_id.get(opt_dto.override_id)
                    if mode_b_override is not None and mode_b_override.is_platform_addition:
                        _append_if_unpublished(mode_b_override)

    return targets


def _build_published_schema_dto(cfg_version: GamePlatformConfigVersion) -> PublishedListingSchema:
    return PublishedListingSchema(
        config_version_id=cfg_version.id,
        game_platform_id=cfg_version.game_platform_id,
        version_number=int(cfg_version.version_number),
        draft_revision_at_publish=int(cfg_version.draft_revision_at_publish),
        schema_hash=cfg_version.schema_hash,
        created_at=ensure_utc(cfg_version.created_at),
        created_by=cfg_version.created_by,
        schema_snapshot=copy.deepcopy(cfg_version.schema_snapshot),
    )


def _restore_in_memory_publication_state(
    active_session: Session,
    *,
    gp: GamePlatform,
    prev_version: int,
    prev_published_revision: int | None,
    stamped_targets: list[object],
    preexisting_new: set[object],
    staged_version: GamePlatformConfigVersion | None,
) -> None:
    """
    Restore staged in-memory publication state on failure when the active
    Session transaction has not already transitioned to inactive/NeedsRollback.
    """
    if not session_tx_is_active(active_session):
        return
    if gp not in active_session.deleted and not inspect(gp).expired:
        gp.current_config_version = prev_version
        gp.published_revision = prev_published_revision
    for target_obj in stamped_targets:
        if target_obj not in active_session.deleted and not inspect(target_obj).expired:
            target_obj.first_published_at = None  # type: ignore[attr-defined]
    if staged_version is not None and staged_version in active_session.new:
        active_session.expunge(staged_version)
    for pending in list(active_session.new):
        if isinstance(pending, AuditLog) and pending not in preexisting_new:
            active_session.expunge(pending)


def _is_version_conflict_integrity_error(exc: IntegrityError) -> bool:
    return matches_unique_constraint(
        exc,
        _VERSION_UNIQUE_CONSTRAINT,
        sqlite_target='game_platform_id, version_number',
    )


def _is_actor_fk_integrity_error(exc: IntegrityError) -> bool:
    detected = extract_constraint_name(exc)
    if detected is not None:
        return detected in _ACTOR_FK_CONSTRAINTS
    return False


def _flush_publication_and_audit(
    active_session: Session,
    *,
    gp: GamePlatform,
    actor_user_id: uuid.UUID | None,
    config_version: GamePlatformConfigVersion,
    version_number: int,
    draft_revision: int,
    prev_version: int,
    prev_published_revision: int | None,
    prev_schema_hash: str | None,
    schema_hash: str,
    version_created: bool,
    targets: list[object],
    stamped_targets: list[object],
    now_utc: datetime,
    staged_version: GamePlatformConfigVersion | None = None,
) -> None:
    """
    Stage publication entity mutations, optional `authorize_first_publication()`
    stamps, and the canonical audit record, flushing atomically in one transaction.
    """
    description = (
        f"Published game-platform '{gp.id}' configuration version v{version_number}."
        if version_created
        else f"Synchronized game-platform '{gp.id}' published revision to v{version_number} (schema unchanged)."
    )
    audit_kwargs = {
        'actor_user_id': actor_user_id,
        'resource_type': _GAME_PLATFORM_RESOURCE_TYPE,
        'resource_id': gp.id,
        'description': description,
        'old_values': {
            'current_config_version': prev_version,
            'published_revision': prev_published_revision,
            'draft_revision': draft_revision,
            'schema_hash': prev_schema_hash,
        },
        'new_values': {
            'current_config_version': version_number,
            'published_revision': draft_revision,
            'draft_revision': draft_revision,
            'schema_hash': schema_hash,
            'config_version_id': str(config_version.id),
        },
        'metadata': {
            'game_id': str(gp.game_id),
            'platform_id': str(gp.platform_id),
            'game_platform_id': str(gp.id),
            'config_version_id': str(config_version.id),
            'version_number': version_number,
            'draft_revision': draft_revision,
            'published_revision': draft_revision,
            'schema_hash': schema_hash,
            'version_created': version_created,
            'unchanged': not version_created,
            'first_published_entities_stamped': len(targets),
        },
        'session': active_session,
    }

    if targets:
        with authorize_first_publication(active_session, targets, now_utc):
            if staged_version is not None:
                active_session.add(staged_version)
            gp.current_config_version = version_number
            gp.published_revision = draft_revision
            for target_obj in targets:
                target_obj.first_published_at = now_utc  # type: ignore[attr-defined]
                stamped_targets.append(target_obj)
            record_audit_event(PUBLICATION_AUDIT_ACTION, **audit_kwargs)
            active_session.flush()
    else:
        if staged_version is not None:
            active_session.add(staged_version)
        gp.current_config_version = version_number
        gp.published_revision = draft_revision
        record_audit_event(PUBLICATION_AUDIT_ACTION, **audit_kwargs)
        active_session.flush()


def _format_validation_failure_message(issues: tuple[SchemaValidationIssue, ...]) -> str:
    error_messages = [issue.message for issue in issues if issue.severity == 'error']
    if not error_messages:
        return "Listing schema failed publication validation."
    if len(error_messages) == 1:
        return f"Listing schema cannot be published: {error_messages[0]}"
    return (
        f"Listing schema cannot be published ({len(error_messages)} errors; "
        f"first: {error_messages[0]})"
    )


def publish_game_platform_config(
    game_platform_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    expected_draft_revision: int | None = None,
    session: Session | None = None,
) -> PublishGamePlatformConfigResult:
    """
    Atomically validate and publish (or synchronize) a `GamePlatform`'s effective
    draft listing schema into an immutable `GamePlatformConfigVersion`.

    Args:
        game_platform_id: Target `GamePlatform` UUID or string UUID.
        actor_user_id: Optional `User` UUID recorded on `created_by` and the audit event.
        expected_draft_revision: Optional positive integer optimistic lock on `draft_revision`.
        session: Optional caller-owned SQLAlchemy `Session`. Callers must flush pending
            target-related draft edits prior to invoking publication and roll back
            their outer transaction if a flush error occurs.

    Returns:
        Frozen `PublishGamePlatformConfigResult` describing the published outcome.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_pub_uuid(game_platform_id, label='game_platform_id')
    coerced_actor_id = coerce_optional_actor_uuid(
        actor_user_id,
        error_cls=PublicationValidationError,
    )
    validated_expected_revision: int | None = None
    if expected_draft_revision is not None:
        validated_expected_revision = validate_positive_int(
            expected_draft_revision,
            field_name='expected_draft_revision',
            minimum=1,
            error_cls=PublicationValidationError,
        )

    def _publish(active_session: Session) -> PublishGamePlatformConfigResult:
        # Step 2 (pre-lock): detect pending target GamePlatform or other target-related
        # unflushed mutations in caller-owned Sessions before acquiring locks/refreshing.
        if session is not None:
            _detect_unflushed_target_gp_in_new(active_session, coerced_gp_id)

        with active_session.no_autoflush:
            gp_keys = active_session.execute(
                select(GamePlatform.game_id, GamePlatform.platform_id).where(
                    GamePlatform.id == coerced_gp_id
                )
            ).one_or_none()
        if gp_keys is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        if session is not None:
            _assert_no_unflushed_target_changes(
                active_session,
                target_gp_id=coerced_gp_id,
                target_game_id=gp_keys[0],
                target_platform_id=gp_keys[1],
            )

        # Step 2b: validate actor existence before locking/persisting snapshots.
        if coerced_actor_id is not None:
            _verify_actor_user_exists(active_session, coerced_actor_id)

        # Step 3: lock Game -> Platform -> GamePlatform in global order.
        game, platform, gp = _lock_parent_hierarchy(
            active_session,
            game_platform_id=coerced_gp_id,
            game_id=gp_keys[0],
            platform_id=gp_keys[1],
        )

        # Step 4: verify all three parent/association entities are active.
        if not bool(game.is_active):
            raise PublicationConflictError(
                f"Cannot publish configuration because game '{game.slug}' is inactive."
            )
        if not bool(platform.is_active):
            raise PublicationConflictError(
                f"Cannot publish configuration because platform '{platform.slug}' is inactive."
            )
        if not bool(gp.is_active):
            raise PublicationConflictError(
                "Cannot publish configuration because the game-platform association is inactive."
            )

        # Step 5: verify expected_draft_revision under held GamePlatform lock.
        actual_draft_revision = int(gp.draft_revision)
        if (
            validated_expected_revision is not None
            and actual_draft_revision != validated_expected_revision
        ):
            raise PublicationRevisionMismatchError(
                f"Expected draft_revision {validated_expected_revision}, "
                f"but current draft_revision is {actual_draft_revision}.",
                expected_draft_revision=validated_expected_revision,
                actual_draft_revision=actual_draft_revision,
            )

        # Step 6: lock all applicable catalogue configuration rows in deterministic order.
        (
            fields_by_id,
            field_overrides_by_id,
            options_by_id,
            option_overrides_by_id,
        ) = _lock_child_configuration(
            active_session,
            game_id=game.id,
            game_platform_id=gp.id,
        )

        # Step 7 & 8: resolve and validate effective schema via single source of truth.
        try:
            validation_result = validate_listing_schema_for_publication(
                gp.id,
                session=active_session,
            )
        except SchemaResolverPersistenceError as exc:
            raise PublicationPersistenceError(
                "Could not validate listing schema for publication due to a database error."
            ) from exc
        except SchemaResolverServiceError as exc:
            raise PublicationValidationError(str(exc)) from exc

        if (
            not validation_result.is_valid
            or validation_result.canonical_snapshot_dict is None
            or validation_result.schema_hash is None
        ):
            raise PublicationValidationError(
                _format_validation_failure_message(validation_result.issues),
                issues=validation_result.issues,
            )

        # Step 9: retrieve latest persisted configuration version and verify version consistency.
        with active_session.no_autoflush:
            latest_cfg = active_session.execute(
                select(GamePlatformConfigVersion)
                .where(GamePlatformConfigVersion.game_platform_id == gp.id)
                .order_by(GamePlatformConfigVersion.version_number.desc())
                .limit(1)
            ).scalar_one_or_none()

        prev_version = int(gp.current_config_version)
        if latest_cfg is None:
            if prev_version != 0:
                logger.error(
                    "Persisted publication metadata inconsistency (game_platform_id=%s, "
                    "current_config_version=%s, latest_config_version=None).",
                    gp.id,
                    prev_version,
                )
                raise PublicationPersistenceError(
                    f"Persisted publication metadata is inconsistent for game-platform "
                    f"'{gp.id}': current_config_version is {prev_version} but no "
                    "configuration version history exists."
                )
        elif int(latest_cfg.version_number) != prev_version:
            logger.error(
                "Persisted publication metadata inconsistency (game_platform_id=%s, "
                "current_config_version=%s, latest_config_version=%s).",
                gp.id,
                prev_version,
                int(latest_cfg.version_number),
            )
            raise PublicationPersistenceError(
                f"Persisted publication metadata is inconsistent for game-platform "
                f"'{gp.id}': current_config_version is {prev_version} but latest "
                f"configuration version is {int(latest_cfg.version_number)}."
            )

        prev_published_revision = (
            int(gp.published_revision) if gp.published_revision is not None else None
        )

        # Step 10 & 11a: unchanged schema hash comparison.
        if (
            latest_cfg is not None
            and latest_cfg.schema_hash == validation_result.schema_hash
        ):
            if prev_published_revision == actual_draft_revision:
                # Idempotent no-op: already published at the exact draft revision.
                return PublishGamePlatformConfigResult(
                    game_platform_id=gp.id,
                    game_id=gp.game_id,
                    platform_id=gp.platform_id,
                    published=True,
                    version_created=False,
                    unchanged=True,
                    config_version_id=latest_cfg.id,
                    version_number=int(latest_cfg.version_number),
                    draft_revision=actual_draft_revision,
                    published_revision=actual_draft_revision,
                    has_unpublished_changes=False,
                    schema_hash=latest_cfg.schema_hash,
                    created_at=ensure_utc(latest_cfg.created_at),
                    created_by=latest_cfg.created_by,
                    first_published_entities_stamped=0,
                    published_schema=_build_published_schema_dto(latest_cfg),
                )

            # Unchanged hash, but draft_revision > published_revision:
            # synchronize published_revision without creating a redundant version.
            now_utc = ensure_utc(datetime.now(timezone.utc))
            targets = _collect_unpublished_snapshot_targets(
                validation_result.effective_schema,
                fields_by_id=fields_by_id,
                field_overrides_by_id=field_overrides_by_id,
                options_by_id=options_by_id,
                option_overrides_by_id=option_overrides_by_id,
            )
            preexisting_new = set(active_session.new)
            stamped_targets: list[object] = []

            try:
                _flush_publication_and_audit(
                    active_session,
                    gp=gp,
                    actor_user_id=coerced_actor_id,
                    config_version=latest_cfg,
                    version_number=int(latest_cfg.version_number),
                    draft_revision=actual_draft_revision,
                    prev_version=prev_version,
                    prev_published_revision=prev_published_revision,
                    prev_schema_hash=latest_cfg.schema_hash,
                    schema_hash=latest_cfg.schema_hash,
                    version_created=False,
                    targets=targets,
                    stamped_targets=stamped_targets,
                    now_utc=now_utc,
                    staged_version=None,
                )
            except Exception as exc:
                _restore_in_memory_publication_state(
                    active_session,
                    gp=gp,
                    prev_version=prev_version,
                    prev_published_revision=prev_published_revision,
                    stamped_targets=stamped_targets,
                    preexisting_new=preexisting_new,
                    staged_version=None,
                )
                _translate_and_raise_flush_error(exc, game_platform_id=gp.id)

            return PublishGamePlatformConfigResult(
                game_platform_id=gp.id,
                game_id=gp.game_id,
                platform_id=gp.platform_id,
                published=True,
                version_created=False,
                unchanged=True,
                config_version_id=latest_cfg.id,
                version_number=int(latest_cfg.version_number),
                draft_revision=actual_draft_revision,
                published_revision=actual_draft_revision,
                has_unpublished_changes=False,
                schema_hash=latest_cfg.schema_hash,
                created_at=ensure_utc(latest_cfg.created_at),
                created_by=latest_cfg.created_by,
                first_published_entities_stamped=len(targets),
                published_schema=_build_published_schema_dto(latest_cfg),
            )

        # Step 11b - 16: First publication or changed schema -> allocate next version.
        next_version = prev_version + 1
        now_utc = ensure_utc(datetime.now(timezone.utc))
        targets = _collect_unpublished_snapshot_targets(
            validation_result.effective_schema,
            fields_by_id=fields_by_id,
            field_overrides_by_id=field_overrides_by_id,
            options_by_id=options_by_id,
            option_overrides_by_id=option_overrides_by_id,
        )

        new_version_id = uuid.uuid4()
        new_version = GamePlatformConfigVersion(
            id=new_version_id,
            game_platform_id=gp.id,
            version_number=next_version,
            draft_revision_at_publish=actual_draft_revision,
            schema_snapshot=validation_result.canonical_snapshot_dict,
            schema_hash=validation_result.schema_hash,
            created_by=coerced_actor_id,
            created_at=now_utc,
        )

        preexisting_new = set(active_session.new)
        stamped_targets = []

        try:
            _flush_publication_and_audit(
                active_session,
                gp=gp,
                actor_user_id=coerced_actor_id,
                config_version=new_version,
                version_number=next_version,
                draft_revision=actual_draft_revision,
                prev_version=prev_version,
                prev_published_revision=prev_published_revision,
                prev_schema_hash=latest_cfg.schema_hash if latest_cfg is not None else None,
                schema_hash=validation_result.schema_hash,
                version_created=True,
                targets=targets,
                stamped_targets=stamped_targets,
                now_utc=now_utc,
                staged_version=new_version,
            )
        except Exception as exc:
            _restore_in_memory_publication_state(
                active_session,
                gp=gp,
                prev_version=prev_version,
                prev_published_revision=prev_published_revision,
                stamped_targets=stamped_targets,
                preexisting_new=preexisting_new,
                staged_version=new_version,
            )
            _translate_and_raise_flush_error(exc, game_platform_id=gp.id)

        return PublishGamePlatformConfigResult(
            game_platform_id=gp.id,
            game_id=gp.game_id,
            platform_id=gp.platform_id,
            published=True,
            version_created=True,
            unchanged=False,
            config_version_id=new_version.id,
            version_number=next_version,
            draft_revision=actual_draft_revision,
            published_revision=actual_draft_revision,
            has_unpublished_changes=False,
            schema_hash=new_version.schema_hash,
            created_at=ensure_utc(new_version.created_at),
            created_by=new_version.created_by,
            first_published_entities_stamped=len(targets),
            published_schema=_build_published_schema_dto(new_version),
        )

    try:
        return run_write(session, _publish)
    except Exception as exc:
        _translate_and_raise_flush_error(exc, game_platform_id=coerced_gp_id)
        raise  # pragma: no cover


def _translate_and_raise_flush_error(
    exc: BaseException,
    *,
    game_platform_id: uuid.UUID,
) -> None:
    if isinstance(exc, (PublicationServiceError, GamePlatformNotFoundError)):
        raise exc
    if isinstance(exc, AuditLoggingPersistenceError):
        logger.error(
            "Publication audit persistence failed (game_platform_id=%s, error=%s).",
            game_platform_id,
            type(exc).__name__,
        )
        raise PublicationPersistenceError(
            "Could not persist published listing schema due to an audit database error."
        ) from exc
    if isinstance(exc, AuditLoggingServiceError):
        raise exc
    if isinstance(exc, CatalogueImmutabilityError):
        raise PublicationConflictError(str(exc)) from exc
    if isinstance(exc, IntegrityError):
        if _is_version_conflict_integrity_error(exc):
            raise PublicationConflictError(
                "Could not publish configuration because a competing version number already exists."
            ) from exc
        if _is_actor_fk_integrity_error(exc):
            raise PublicationConflictError(
                "Could not publish configuration because the referenced actor user no longer exists."
            ) from exc
        logger.error(
            "Publication integrity failure (game_platform_id=%s, constraint=%s, error=%s).",
            game_platform_id,
            extract_constraint_name(exc),
            type(exc).__name__,
        )
        raise PublicationPersistenceError(
            "Could not persist published listing schema due to a database integrity error."
        ) from exc
    if isinstance(exc, SQLAlchemyError):
        logger.error(
            "Publication database error (game_platform_id=%s, error=%s).",
            game_platform_id,
            type(exc).__name__,
        )
        raise PublicationPersistenceError(
            "Could not persist published listing schema due to a database error."
        ) from exc
    raise exc
