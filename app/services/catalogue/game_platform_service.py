"""
GamePlatform catalogue association management service for GGX Backend (Phase 3A).

Implements validated CRUD, parent-aware activation transitions, safe
dependency/published-history deletion guards, audit logging integration,
deterministic `Game` -> (`Platform` ->) `GamePlatform` lock ordering, and
caller-owned vs standalone transaction ownership semantics.
"""
from dataclasses import dataclass
from datetime import datetime
import logging
import uuid
from sqlalchemy import func, inspect, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    validate_non_negative_int,
)
from app.models.game import Game
from app.models.game_listing_field import GameListingField
from app.models.game_platform import GamePlatform, is_game_platform_published
from app.models.game_platform_config_version import GamePlatformConfigVersion
from app.models.game_platform_field_option_override import (
    GamePlatformFieldOptionOverride,
)
from app.models.game_platform_field_override import GamePlatformFieldOverride
from app.models.platform import Platform
from app.services.audit_logging import (
    AuditLoggingServiceError,
    record_audit_event,
)
from app.services.authentication.db_errors import matches_unique_constraint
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
from app.services.catalogue.game_service import GameNotFoundError
from app.services.catalogue.platform_service import PlatformNotFoundError
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

_GAME_PLATFORM_DEPENDENCY_MODELS = (
    GamePlatformConfigVersion,
    GameListingField,
    GamePlatformFieldOverride,
    GamePlatformFieldOptionOverride,
)


class GamePlatformServiceError(RuntimeError):
    """Base exception for GamePlatform catalogue service failures."""


class GamePlatformValidationError(GamePlatformServiceError, ValueError):
    """Raised when GamePlatform service arguments fail validation."""


class GamePlatformNotFoundError(GamePlatformServiceError):
    """Raised when the requested GamePlatform does not exist."""


class GamePlatformConflictError(GamePlatformServiceError):
    """Raised when a GamePlatform operation violates uniqueness or parent-status rules."""


class GamePlatformDependencyError(GamePlatformServiceError):
    """Raised when a GamePlatform cannot be deleted due to dependent or published records."""


class GamePlatformPersistenceError(GamePlatformServiceError):
    """Raised when a GamePlatform database or audit persistence operation fails unexpectedly."""


@dataclass(frozen=True, slots=True)
class GamePlatformSnapshot:
    """Immutable primitive snapshot of a persisted GamePlatform record."""

    id: uuid.UUID
    game_id: uuid.UUID
    platform_id: uuid.UUID
    is_active: bool
    display_order: int
    current_config_version: int
    draft_revision: int
    published_revision: int | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GamePlatformListResult:
    """Paginated immutable query result containing GamePlatform snapshots."""

    items: tuple[GamePlatformSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_game_platform_uuid(
    value: uuid.UUID | str,
    *,
    label: str = 'game_platform_id',
) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=GamePlatformValidationError,
    )


def _coerce_optional_gp_actor_uuid(
    actor_user_id: uuid.UUID | str | None,
) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(
        actor_user_id,
        error_cls=GamePlatformValidationError,
    )


def _validate_gp_display_order(value: object) -> int:
    try:
        validated = validate_non_negative_int(value, 'display_order', required=True)
    except (TypeError, ValueError) as exc:
        raise GamePlatformValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _build_game_platform_snapshot(gp: GamePlatform) -> GamePlatformSnapshot:
    return GamePlatformSnapshot(
        id=gp.id,
        game_id=gp.game_id,
        platform_id=gp.platform_id,
        is_active=bool(gp.is_active),
        display_order=int(gp.display_order),
        current_config_version=int(gp.current_config_version),
        draft_revision=int(gp.draft_revision),
        published_revision=(
            int(gp.published_revision)
            if gp.published_revision is not None
            else None
        ),
        created_at=ensure_utc(gp.created_at),
        updated_at=ensure_utc(gp.updated_at),
    )


def _game_platform_audit_state(gp: GamePlatform) -> dict[str, object]:
    return {
        'game_id': str(gp.game_id),
        'platform_id': str(gp.platform_id),
        'is_active': bool(gp.is_active),
        'display_order': int(gp.display_order),
        'current_config_version': int(gp.current_config_version),
        'draft_revision': int(gp.draft_revision),
        'published_revision': (
            int(gp.published_revision)
            if gp.published_revision is not None
            else None
        ),
    }


def _translate_gp_unique_integrity_error(
    exc: IntegrityError,
) -> GamePlatformConflictError | None:
    if matches_unique_constraint(
        exc,
        'uq_game_platforms_game_id_platform_id',
        sqlite_target='game_platforms.game_id, game_platforms.platform_id',
    ):
        return GamePlatformConflictError(
            "This platform is already associated with this game."
        )
    return None


def _lock_game_then_game_platform(
    active_session: Session,
    coerced_gp_id: uuid.UUID,
) -> GamePlatform:
    """
    Acquire row-level `FOR UPDATE` locks in deterministic parent-before-child
    (`Game` -> `GamePlatform`) order inside a `no_autoflush` block.
    """
    gp_game_id = active_session.execute(
        select(GamePlatform.game_id).where(GamePlatform.id == coerced_gp_id)
    ).scalar_one_or_none()
    if gp_game_id is None:
        raise GamePlatformNotFoundError("GamePlatform was not found.")

    active_session.execute(
        select(Game.id).where(Game.id == gp_game_id).with_for_update()
    ).scalar_one_or_none()
    gp = active_session.execute(
        select(GamePlatform)
        .where(GamePlatform.id == coerced_gp_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if gp is None:
        raise GamePlatformNotFoundError("GamePlatform was not found.")
    return gp


def _lock_parents_then_game_platform(
    active_session: Session,
    coerced_gp_id: uuid.UUID,
) -> tuple[Game, Platform, GamePlatform]:
    """
    Acquire row-level `FOR UPDATE` locks in topological `Game` -> `Platform` ->
    `GamePlatform` order inside a `no_autoflush` block so parent activation
    checks are serialized against concurrent parent deactivations.
    """
    parent_ids = active_session.execute(
        select(GamePlatform.game_id, GamePlatform.platform_id).where(
            GamePlatform.id == coerced_gp_id
        )
    ).first()
    if parent_ids is None:
        raise GamePlatformNotFoundError("GamePlatform was not found.")

    gp_game_id, gp_platform_id = parent_ids
    game = active_session.execute(
        select(Game)
        .where(Game.id == gp_game_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    platform = active_session.execute(
        select(Platform)
        .where(Platform.id == gp_platform_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    gp = active_session.execute(
        select(GamePlatform)
        .where(GamePlatform.id == coerced_gp_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if gp is None or game is None or platform is None:
        raise GamePlatformNotFoundError("GamePlatform was not found.")
    return game, platform, gp


def _has_game_platform_dependencies(
    active_session: Session,
    gp: GamePlatform,
) -> bool:
    """
    Check all in-session (`new`, `dirty`, `deleted`) and persisted dependency
    sources for `gp` without triggering SQLAlchemy autoflush.
    """
    if is_game_platform_published(active_session, gp.id, target=gp):
        return True

    for model_cls in _GAME_PLATFORM_DEPENDENCY_MODELS:
        has_pending_or_dirty = any(
            isinstance(obj, model_cls)
            and obj not in active_session.deleted
            and obj_references_target(
                obj,
                target=gp,
                target_cls=GamePlatform,
                fk_attr_name='game_platform_id',
                rel_attr_name='game_platform',
            )
            for obj in (*active_session.new, *active_session.dirty)
        )
        if has_pending_or_dirty:
            return True

        deleted_ids = collect_deleted_ids(active_session, model_cls)
        db_stmt = select(model_cls.id).where(model_cls.game_platform_id == gp.id)
        if deleted_ids:
            db_stmt = db_stmt.where(model_cls.id.notin_(deleted_ids))
        if active_session.execute(db_stmt.limit(1)).scalar_one_or_none() is not None:
            return True

    return False


def create_game_platform(
    game_id: uuid.UUID | str,
    platform_id: uuid.UUID | str,
    *,
    display_order: int = 0,
    is_active: bool = True,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformSnapshot:
    """
    Associate an active catalogue Game with an active Platform and atomically log
    `catalogue.game_platform_created` in the same transaction.
    """
    validate_session_arg(session)
    coerced_game_id = _coerce_game_platform_uuid(game_id, label='game_id')
    coerced_platform_id = _coerce_game_platform_uuid(platform_id, label='platform_id')
    coerced_actor_id = _coerce_optional_gp_actor_uuid(actor_user_id)
    validated_display_order = _validate_gp_display_order(display_order)
    validate_required_bool(
        is_active,
        field_name='is_active',
        error_cls=GamePlatformValidationError,
    )

    def _create(active_session: Session) -> GamePlatformSnapshot:
        with active_session.no_autoflush:
            # Deterministic lock order: Game -> Platform.
            game = active_session.execute(
                select(Game).where(Game.id == coerced_game_id).with_for_update()
            ).scalar_one_or_none()
            if game is None:
                raise GameNotFoundError("Game was not found.")

            platform = active_session.execute(
                select(Platform).where(Platform.id == coerced_platform_id).with_for_update()
            ).scalar_one_or_none()
            if platform is None:
                raise PlatformNotFoundError("Platform was not found.")

            if not bool(game.is_active):
                raise GamePlatformConflictError(
                    f"Cannot associate inactive game '{game.slug}' with a platform."
                )
            if not bool(platform.is_active):
                raise GamePlatformConflictError(
                    f"Cannot associate inactive platform '{platform.slug}' with a game."
                )

            has_pending_or_dirty_gp = any(
                isinstance(obj, GamePlatform)
                and obj not in active_session.deleted
                and obj_references_target(
                    obj,
                    target=game,
                    target_cls=Game,
                    fk_attr_name='game_id',
                    rel_attr_name='game',
                )
                and obj_references_target(
                    obj,
                    target=platform,
                    target_cls=Platform,
                    fk_attr_name='platform_id',
                    rel_attr_name='platform',
                )
                for obj in (*active_session.new, *active_session.dirty)
            )
            deleted_gp_ids = collect_deleted_ids(active_session, GamePlatform)
            db_dup_stmt = select(GamePlatform.id).where(
                GamePlatform.game_id == game.id,
                GamePlatform.platform_id == platform.id,
            )
            if deleted_gp_ids:
                db_dup_stmt = db_dup_stmt.where(GamePlatform.id.notin_(deleted_gp_ids))
            has_db_gp = (
                active_session.execute(db_dup_stmt.limit(1)).scalar_one_or_none()
                is not None
            )
            if has_pending_or_dirty_gp or has_db_gp:
                raise GamePlatformConflictError(
                    f"Platform '{platform.slug}' is already associated with game '{game.slug}'."
                )

        gp = GamePlatform(
            id=uuid.uuid4(),
            game_id=game.id,
            platform_id=platform.id,
            is_active=is_active,
            display_order=validated_display_order,
            current_config_version=0,
            draft_revision=1,
            published_revision=None,
        )
        new_audit_values = _game_platform_audit_state(gp)
        active_session.add(gp)
        try:
            # record_audit_event flushes both the new GamePlatform and AuditLog together.
            record_audit_event(
                'catalogue.game_platform_created',
                actor_user_id=coerced_actor_id,
                resource_type='game_platform',
                resource_id=gp.id,
                description=(
                    f"Associated platform '{platform.slug}' with game '{game.slug}'."
                ),
                new_values=new_audit_values,
                metadata={
                    'game_id': str(game.id),
                    'platform_id': str(platform.id),
                },
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and gp in active_session.new:
                active_session.expunge(gp)
            raise
        active_session.refresh(gp)
        return _build_game_platform_snapshot(gp)

    try:
        return run_write(session, _create)
    except (GamePlatformServiceError, GameNotFoundError, PlatformNotFoundError):
        raise
    except IntegrityError as exc:
        conflict_error = _translate_gp_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "GamePlatform creation failed due to a database constraint "
            "(game_id=%s, platform_id=%s, error=%s).",
            coerced_game_id,
            coerced_platform_id,
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not create game-platform association due to a database constraint."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "GamePlatform creation failed due to a database error "
            "(game_id=%s, platform_id=%s, error=%s).",
            coerced_game_id,
            coerced_platform_id,
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not create game-platform association due to a database error."
        ) from exc


def get_game_platform(
    game_platform_id: uuid.UUID | str,
    *,
    public_only: bool = False,
    session: Session | None = None,
) -> GamePlatformSnapshot:
    """
    Retrieve a single catalogue GamePlatform snapshot by UUID.

    When `public_only=True`, requires the association to be active and published
    with active parent `Game` and `Platform` records, raising
    `GamePlatformNotFoundError` otherwise.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_game_platform_uuid(game_platform_id)
    validated_public_only = validate_required_bool(
        public_only,
        field_name='public_only',
        error_cls=GamePlatformValidationError,
    )

    def _get(active_session: Session) -> GamePlatformSnapshot:
        stmt = select(GamePlatform).where(GamePlatform.id == coerced_gp_id)
        if validated_public_only:
            stmt = (
                stmt.join(Game, GamePlatform.game_id == Game.id)
                .join(Platform, GamePlatform.platform_id == Platform.id)
                .where(
                    GamePlatform.is_active.is_(True),
                    Game.is_active.is_(True),
                    Platform.is_active.is_(True),
                    GamePlatform.current_config_version > 0,
                )
            )
        gp = active_session.execute(stmt).scalar_one_or_none()
        if gp is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")
        return _build_game_platform_snapshot(gp)

    try:
        return run_read(session, _get)
    except GamePlatformServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "GamePlatform lookup failed due to a database error (game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not load game-platform association due to a database error."
        ) from exc


def list_game_platforms(
    *,
    page: int = 1,
    per_page: int = 20,
    game_id: uuid.UUID | str | None = None,
    platform_id: uuid.UUID | str | None = None,
    is_active: bool | None = None,
    has_published: bool | None = None,
    search: str | None = None,
    require_active_parents: bool = False,
    session: Session | None = None,
) -> GamePlatformListResult:
    """
    List catalogue GamePlatform associations with strict pagination, optional
    game/platform/active/published filters, wildcard-escaped search across Game
    and Platform names/slugs, optional SQL parent-activity enforcement
    (`require_active_parents`), and deterministic ordering.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=GamePlatformValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=GamePlatformValidationError,
    )

    coerced_game_id = (
        _coerce_game_platform_uuid(game_id, label='game_id')
        if game_id is not None
        else None
    )
    coerced_platform_id = (
        _coerce_game_platform_uuid(platform_id, label='platform_id')
        if platform_id is not None
        else None
    )
    validate_optional_bool(
        is_active,
        field_name='is_active',
        error_cls=GamePlatformValidationError,
    )
    validate_optional_bool(
        has_published,
        field_name='has_published',
        error_cls=GamePlatformValidationError,
    )
    validated_require_active_parents = validate_required_bool(
        require_active_parents,
        field_name='require_active_parents',
        error_cls=GamePlatformValidationError,
    )
    normalized_search = normalize_search_query(
        search,
        error_cls=GamePlatformValidationError,
    )

    filters = []
    if coerced_game_id is not None:
        filters.append(GamePlatform.game_id == coerced_game_id)
    if coerced_platform_id is not None:
        filters.append(GamePlatform.platform_id == coerced_platform_id)
    if is_active is not None:
        filters.append(GamePlatform.is_active == is_active)
    if validated_require_active_parents:
        filters.append(GamePlatform.is_active.is_(True))
        filters.append(Game.is_active.is_(True))
        filters.append(Platform.is_active.is_(True))
    if has_published is True:
        filters.append(GamePlatform.current_config_version > 0)
    elif has_published is False:
        filters.append(GamePlatform.current_config_version == 0)

    if normalized_search is not None:
        pattern = f"%{escape_like_pattern(normalized_search)}%"
        filters.append(
            or_(
                Game.name.ilike(pattern, escape='\\'),
                Game.slug.ilike(pattern, escape='\\'),
                Platform.name.ilike(pattern, escape='\\'),
                Platform.slug.ilike(pattern, escape='\\'),
            )
        )

    def _list(active_session: Session) -> GamePlatformListResult:
        count_stmt = select(func.count(GamePlatform.id))
        query_stmt = select(GamePlatform)
        if normalized_search is not None or validated_require_active_parents:
            count_stmt = count_stmt.join(Game, GamePlatform.game_id == Game.id).join(
                Platform, GamePlatform.platform_id == Platform.id
            )
            query_stmt = query_stmt.join(Game, GamePlatform.game_id == Game.id).join(
                Platform, GamePlatform.platform_id == Platform.id
            )

        total = int(
            active_session.execute(count_stmt.where(*filters)).scalar_one()
        )
        records = active_session.execute(
            query_stmt.where(*filters)
            .order_by(
                GamePlatform.display_order.asc(),
                GamePlatform.created_at.asc(),
                GamePlatform.id.asc(),
            )
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        ).scalars().all()

        return GamePlatformListResult(
            items=tuple(_build_game_platform_snapshot(gp) for gp in records),
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except SQLAlchemyError as exc:
        logger.error(
            "GamePlatform listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not list game-platform associations due to a database error."
        ) from exc


def update_game_platform(
    game_platform_id: uuid.UUID | str,
    *,
    display_order: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformSnapshot:
    """
    Update permitted GamePlatform attributes (`display_order`) under `Game` ->
    `GamePlatform` `FOR UPDATE` row locks. Suppresses audit logging on no-op updates.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_game_platform_uuid(game_platform_id)
    coerced_actor_id = _coerce_optional_gp_actor_uuid(actor_user_id)

    if display_order is UNSET:
        raise GamePlatformValidationError(
            "At least one game-platform field must be provided for update."
        )
    validated_display_order = _validate_gp_display_order(display_order)

    def _update(active_session: Session) -> GamePlatformSnapshot:
        with active_session.no_autoflush:
            gp = _lock_game_then_game_platform(active_session, coerced_gp_id)
            previous_display_order = int(gp.display_order)
            if previous_display_order == validated_display_order:
                return _build_game_platform_snapshot(gp)

        gp.display_order = validated_display_order
        try:
            # record_audit_event flushes both GamePlatform updates and AuditLog together.
            record_audit_event(
                'catalogue.game_platform_updated',
                actor_user_id=coerced_actor_id,
                resource_type='game_platform',
                resource_id=gp.id,
                description=f"Updated game-platform association '{gp.id}'.",
                old_values={'display_order': previous_display_order},
                new_values={'display_order': validated_display_order},
                metadata={
                    'game_id': str(gp.game_id),
                    'platform_id': str(gp.platform_id),
                    'changed_fields': ['display_order'],
                },
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and not inspect(gp).expired:
                gp.display_order = previous_display_order
            raise
        active_session.refresh(gp)
        return _build_game_platform_snapshot(gp)

    try:
        return run_write(session, _update)
    except GamePlatformServiceError:
        raise
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "GamePlatform update failed due to a database error "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not update game-platform association due to a database error."
        ) from exc


def set_game_platform_active(
    game_platform_id: uuid.UUID | str,
    is_active: bool,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GamePlatformSnapshot:
    """
    Activate or deactivate a GamePlatform under `FOR UPDATE` row locks without
    deleting or mutating fields, overrides, or config versions.

    Activation requires both parent `Game` and parent `Platform` to be active.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_game_platform_uuid(game_platform_id)
    coerced_actor_id = _coerce_optional_gp_actor_uuid(actor_user_id)
    validate_required_bool(
        is_active,
        field_name='is_active',
        error_cls=GamePlatformValidationError,
    )

    def _set_active(active_session: Session) -> GamePlatformSnapshot:
        with active_session.no_autoflush:
            if is_active:
                game, platform, gp = _lock_parents_then_game_platform(
                    active_session,
                    coerced_gp_id,
                )
                if not bool(game.is_active):
                    raise GamePlatformConflictError(
                        f"Cannot activate game-platform association because game '{game.slug}' is inactive."
                    )
                if not bool(platform.is_active):
                    raise GamePlatformConflictError(
                        f"Cannot activate game-platform association because platform '{platform.slug}' is inactive."
                    )
            else:
                gp = _lock_game_then_game_platform(active_session, coerced_gp_id)

            previous_active = bool(gp.is_active)
            if previous_active == is_active:
                return _build_game_platform_snapshot(gp)

        gp.is_active = is_active
        event_type = (
            'catalogue.game_platform_activated'
            if is_active
            else 'catalogue.game_platform_deactivated'
        )
        action_verb = "Activated" if is_active else "Deactivated"
        try:
            # record_audit_event flushes both GamePlatform status change and AuditLog together.
            record_audit_event(
                event_type,
                actor_user_id=coerced_actor_id,
                resource_type='game_platform',
                resource_id=gp.id,
                description=f"{action_verb} game-platform association '{gp.id}'.",
                old_values={'is_active': previous_active},
                new_values={'is_active': is_active},
                metadata={
                    'game_id': str(gp.game_id),
                    'platform_id': str(gp.platform_id),
                },
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and not inspect(gp).expired:
                gp.is_active = previous_active
            raise
        active_session.refresh(gp)
        return _build_game_platform_snapshot(gp)

    try:
        return run_write(session, _set_active)
    except GamePlatformServiceError:
        raise
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "GamePlatform status update failed due to a database error "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not update game-platform status due to a database error."
        ) from exc


def delete_game_platform(
    game_platform_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unused unpublished draft GamePlatform after verifying
    no published history or dependent fields, overrides, or config versions exist,
    and recording `catalogue.game_platform_deleted` in the same transaction.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_game_platform_uuid(game_platform_id)
    coerced_actor_id = _coerce_optional_gp_actor_uuid(actor_user_id)

    def _delete(active_session: Session) -> None:
        with active_session.no_autoflush:
            gp = _lock_game_then_game_platform(active_session, coerced_gp_id)
            if _has_game_platform_dependencies(active_session, gp):
                raise GamePlatformDependencyError(
                    "Cannot delete game-platform association because dependent "
                    "configuration records or published history exist; deactivate it instead."
                )

        record_audit_event(
            'catalogue.game_platform_deleted',
            actor_user_id=coerced_actor_id,
            resource_type='game_platform',
            resource_id=gp.id,
            description=f"Deleted game-platform association '{gp.id}'.",
            old_values=_game_platform_audit_state(gp),
            metadata={
                'game_id': str(gp.game_id),
                'platform_id': str(gp.platform_id),
            },
            session=active_session,
        )
        active_session.delete(gp)
        active_session.flush()

    try:
        run_write(session, _delete)
    except GamePlatformServiceError:
        raise
    except (IntegrityError, CatalogueImmutabilityError) as exc:
        logger.error(
            "GamePlatform deletion blocked by database or immutability constraint "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise GamePlatformDependencyError(
            "Cannot delete game-platform association because dependent configuration "
            "records or published history exist; deactivate it instead."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "GamePlatform deletion failed due to a database error "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise GamePlatformPersistenceError(
            "Could not delete game-platform association due to a database error."
        ) from exc
