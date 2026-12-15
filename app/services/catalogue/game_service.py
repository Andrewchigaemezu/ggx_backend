"""
Game catalogue management service for GGX Backend (Phase 3A).

Implements validated CRUD, status transitions, safe dependency-checked deletion,
audit logging integration, and explicit caller-owned vs standalone transaction
ownership semantics for `Game` records.
"""
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import logging
import re
from urllib.parse import urlsplit
import uuid
from sqlalchemy import func, inspect, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.models._catalogue_utils import (
    validate_bounded_string,
    validate_non_negative_int,
    validate_slug_value,
)
from app.models.game import Game
from app.models.game_listing_field import GameListingField
from app.models.game_platform import GamePlatform
from app.services.audit_logging import (
    AuditLoggingServiceError,
    record_audit_event,
)
from app.services.authentication.db_errors import matches_unique_constraint
from app.services.catalogue.common import (
    MAX_DESCRIPTION_LENGTH,
    MAX_NAME_LENGTH,
    MAX_PER_PAGE,
    UNSET,
    coerce_domain_uuid,
    coerce_optional_actor_uuid,
    compute_total_pages,
    ensure_utc,
    normalize_search_query,
    run_read,
    run_write,
    session_tx_is_active,
    validate_optional_bool,
    validate_positive_int,
    validate_required_bool,
    validate_session_arg,
)
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

_MAX_SLUG_LENGTH = 100
_MAX_ICON_URL_LENGTH = 2048
_HOSTNAME_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.IGNORECASE)

_GAME_UPDATABLE_FIELDS = (
    'name',
    'slug',
    'description',
    'icon_url',
    'display_order',
)


class GameServiceError(RuntimeError):
    """Base exception for Game catalogue service failures."""


class GameValidationError(GameServiceError, ValueError):
    """Raised when Game service arguments fail validation."""


class GameNotFoundError(GameServiceError):
    """Raised when the requested Game does not exist."""


class GameConflictError(GameServiceError):
    """Raised when a Game operation violates uniqueness constraints."""


class GameDependencyError(GameServiceError):
    """Raised when a Game cannot be deleted due to dependent catalogue records."""


class GamePersistenceError(GameServiceError):
    """Raised when a Game database or audit persistence operation fails unexpectedly."""


@dataclass(frozen=True, slots=True)
class GameSnapshot:
    """Immutable primitive snapshot of a persisted Game record."""

    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    icon_url: str | None
    is_active: bool
    display_order: int
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class GameListResult:
    """Paginated immutable query result containing Game snapshots."""

    items: tuple[GameSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_game_uuid(value: uuid.UUID | str, *, label: str = 'game_id') -> uuid.UUID:
    return coerce_domain_uuid(value, label=label, error_cls=GameValidationError)


def _coerce_optional_game_actor_uuid(
    actor_user_id: uuid.UUID | str | None,
) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(actor_user_id, error_cls=GameValidationError)


def _validate_game_name(value: object) -> str:
    try:
        validated = validate_bounded_string(
            value,
            'name',
            MAX_NAME_LENGTH,
            required=True,
        )
    except (TypeError, ValueError) as exc:
        raise GameValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _validate_game_slug(value: object) -> str:
    try:
        return validate_slug_value(
            value,
            field_name='slug',
            max_length=_MAX_SLUG_LENGTH,
        )
    except (TypeError, ValueError) as exc:
        raise GameValidationError(str(exc)) from exc


def _validate_description(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'description',
            MAX_DESCRIPTION_LENGTH,
            required=False,
            allow_blank_to_none=True,
        )
    except (TypeError, ValueError) as exc:
        raise GameValidationError(str(exc)) from exc


def _is_valid_hostname(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    if hostname.startswith('.') or hostname.endswith('.'):
        return False
    return all(_HOSTNAME_LABEL_RE.fullmatch(label) is not None for label in hostname.split('.'))


def _validate_icon_url(value: object) -> str | None:
    """Validate an optional HTTP(S) icon URL, accepting None to clear."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise GameValidationError("icon_url must be a string or None.")
    normalized = value.strip()
    if not normalized:
        raise GameValidationError("icon_url cannot be blank; pass None to clear it.")
    if len(normalized) > _MAX_ICON_URL_LENGTH:
        raise GameValidationError(
            f"icon_url exceeds maximum length of {_MAX_ICON_URL_LENGTH} characters."
        )
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in normalized):
        raise GameValidationError(
            "icon_url must not contain whitespace or control characters."
        )

    try:
        parsed = urlsplit(normalized)
        port = parsed.port
    except ValueError as exc:
        raise GameValidationError("icon_url must be a valid HTTP or HTTPS URL.") from exc

    if parsed.scheme.lower() not in ('http', 'https') or not parsed.netloc:
        raise GameValidationError("icon_url must be a valid HTTP or HTTPS URL.")
    if parsed.username is not None or parsed.password is not None or '@' in parsed.netloc:
        raise GameValidationError("icon_url must not contain embedded credentials.")
    if not isinstance(parsed.hostname, str) or not _is_valid_hostname(parsed.hostname):
        raise GameValidationError("icon_url must include a valid hostname.")
    if port is None:
        has_empty_port = (
            ']:' in parsed.netloc
            or (not parsed.netloc.startswith('[') and ':' in parsed.netloc)
        )
        if has_empty_port:
            raise GameValidationError("icon_url contains an invalid port.")
    elif not (1 <= port <= 65535):
        raise GameValidationError("icon_url port must be between 1 and 65535.")

    return normalized


def _validate_display_order(value: object) -> int:
    try:
        validated = validate_non_negative_int(value, 'display_order', required=True)
    except (TypeError, ValueError) as exc:
        raise GameValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _build_game_snapshot(game: Game) -> GameSnapshot:
    return GameSnapshot(
        id=game.id,
        name=game.name,
        slug=game.slug,
        description=game.description,
        icon_url=game.icon_url,
        is_active=bool(game.is_active),
        display_order=int(game.display_order),
        created_at=ensure_utc(game.created_at),
        updated_at=ensure_utc(game.updated_at),
    )


def _game_audit_state(game: Game) -> dict[str, object]:
    return {
        'name': game.name,
        'slug': game.slug,
        'description': game.description,
        'icon_url': game.icon_url,
        'is_active': bool(game.is_active),
        'display_order': int(game.display_order),
    }


def _check_game_uniqueness(
    active_session: Session,
    *,
    name: str | None = None,
    slug: str | None = None,
    exclude_game_id: uuid.UUID | None = None,
) -> None:
    if name is not None:
        name_stmt = select(Game.id).where(func.lower(Game.name) == name.lower())
        if exclude_game_id is not None:
            name_stmt = name_stmt.where(Game.id != exclude_game_id)
        if active_session.execute(name_stmt.limit(1)).scalar_one_or_none() is not None:
            raise GameConflictError("A game with this name already exists.")

    if slug is not None:
        slug_stmt = select(Game.id).where(func.lower(Game.slug) == slug.lower())
        if exclude_game_id is not None:
            slug_stmt = slug_stmt.where(Game.id != exclude_game_id)
        if active_session.execute(slug_stmt.limit(1)).scalar_one_or_none() is not None:
            raise GameConflictError("A game with this slug already exists.")


def _translate_unique_integrity_error(exc: IntegrityError) -> GameConflictError | None:
    if matches_unique_constraint(exc, 'uq_games_name_lower', sqlite_target='name'):
        return GameConflictError("A game with this name already exists.")
    if matches_unique_constraint(exc, 'uq_games_slug_lower', sqlite_target='slug'):
        return GameConflictError("A game with this slug already exists.")
    return None


def create_game(
    name: str,
    slug: str,
    *,
    description: str | None = None,
    icon_url: str | None = None,
    display_order: int = 0,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameSnapshot:
    """
    Create a new active catalogue Game record and atomically log `catalogue.game_created`.
    """
    validate_session_arg(session)
    coerced_actor_id = _coerce_optional_game_actor_uuid(actor_user_id)
    normalized_name = _validate_game_name(name)
    normalized_slug = _validate_game_slug(slug)
    normalized_description = _validate_description(description)
    normalized_icon_url = _validate_icon_url(icon_url)
    validated_display_order = _validate_display_order(display_order)

    def _create(active_session: Session) -> GameSnapshot:
        with active_session.no_autoflush:
            _check_game_uniqueness(
                active_session,
                name=normalized_name,
                slug=normalized_slug,
            )

        game = Game(
            id=uuid.uuid4(),
            name=normalized_name,
            slug=normalized_slug,
            description=normalized_description,
            icon_url=normalized_icon_url,
            display_order=validated_display_order,
            is_active=True,
        )
        new_audit_values = {
            'name': normalized_name,
            'slug': normalized_slug,
            'description': normalized_description,
            'icon_url': normalized_icon_url,
            'is_active': True,
            'display_order': validated_display_order,
        }
        active_session.add(game)
        try:
            # record_audit_event flushes both the new Game and AuditLog together.
            record_audit_event(
                'catalogue.game_created',
                actor_user_id=coerced_actor_id,
                resource_type='game',
                resource_id=game.id,
                description=f"Created catalogue game '{normalized_slug}'.",
                new_values=new_audit_values,
                metadata={'slug': normalized_slug, 'name': normalized_name},
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and game in active_session.new:
                active_session.expunge(game)
            raise
        active_session.refresh(game)
        return _build_game_snapshot(game)

    try:
        return run_write(session, _create)
    except GameServiceError:
        raise
    except IntegrityError as exc:
        conflict_error = _translate_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "Game creation failed due to a database constraint (slug=%s, error=%s).",
            normalized_slug,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not create game due to a database constraint."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Game creation failed due to a database error (slug=%s, error=%s).",
            normalized_slug,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not create game due to a database error."
        ) from exc


def get_game(
    game_id: uuid.UUID | str,
    *,
    active_only: bool = False,
    session: Session | None = None,
) -> GameSnapshot:
    """
    Retrieve a single catalogue Game snapshot by UUID.

    When `active_only=True`, inactive (`is_active=False`) games raise
    `GameNotFoundError`.
    """
    validate_session_arg(session)
    coerced_game_id = _coerce_game_uuid(game_id)
    validated_active_only = validate_required_bool(
        active_only,
        field_name='active_only',
        error_cls=GameValidationError,
    )

    def _get(active_session: Session) -> GameSnapshot:
        filters = [Game.id == coerced_game_id]
        if validated_active_only:
            filters.append(Game.is_active.is_(True))
        game = active_session.execute(
            select(Game).where(*filters)
        ).scalar_one_or_none()
        if game is None:
            raise GameNotFoundError("Game was not found.")
        return _build_game_snapshot(game)

    try:
        return run_read(session, _get)
    except GameServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Game lookup failed due to a database error (game_id=%s, error=%s).",
            coerced_game_id,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not load game due to a database error."
        ) from exc


def list_games(
    *,
    page: int = 1,
    per_page: int = 20,
    search: str | None = None,
    is_active: bool | None = None,
    session: Session | None = None,
) -> GameListResult:
    """
    List catalogue games with strict pagination, optional active-status filter,
    wildcard-escaped search across name/slug, and deterministic ordering.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=GameValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=GameValidationError,
    )
    validate_optional_bool(
        is_active,
        field_name='is_active',
        error_cls=GameValidationError,
    )
    normalized_search = normalize_search_query(
        search,
        error_cls=GameValidationError,
    )

    filters = []
    if is_active is not None:
        filters.append(Game.is_active == is_active)
    if normalized_search is not None:
        pattern = f"%{escape_like_pattern(normalized_search)}%"
        filters.append(
            or_(
                Game.name.ilike(pattern, escape='\\'),
                Game.slug.ilike(pattern, escape='\\'),
            )
        )

    def _list(active_session: Session) -> GameListResult:
        total = int(
            active_session.execute(
                select(func.count(Game.id)).where(*filters)
            ).scalar_one()
        )
        games = active_session.execute(
            select(Game)
            .where(*filters)
            .order_by(Game.display_order.asc(), func.lower(Game.name).asc(), Game.id.asc())
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        ).scalars().all()

        return GameListResult(
            items=tuple(_build_game_snapshot(game) for game in games),
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except SQLAlchemyError as exc:
        logger.error(
            "Game listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not list games due to a database error."
        ) from exc


def update_game(
    game_id: uuid.UUID | str,
    *,
    name: object = UNSET,
    slug: object = UNSET,
    description: object = UNSET,
    icon_url: object = UNSET,
    display_order: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameSnapshot:
    """
    Partially update editable Game properties under row-level `FOR UPDATE` lock.

    Distinguishes omitted arguments (`UNSET`) from explicit `None` for nullable
    fields and avoids emitting `catalogue.game_updated` on no-op updates.
    """
    validate_session_arg(session)
    coerced_game_id = _coerce_game_uuid(game_id)
    coerced_actor_id = _coerce_optional_game_actor_uuid(actor_user_id)

    if (
        name is UNSET
        and slug is UNSET
        and description is UNSET
        and icon_url is UNSET
        and display_order is UNSET
    ):
        raise GameValidationError("At least one game field must be provided for update.")

    validated_updates: dict[str, object] = {}
    if name is not UNSET:
        validated_updates['name'] = _validate_game_name(name)
    if slug is not UNSET:
        validated_updates['slug'] = _validate_game_slug(slug)
    if description is not UNSET:
        validated_updates['description'] = _validate_description(description)
    if icon_url is not UNSET:
        validated_updates['icon_url'] = _validate_icon_url(icon_url)
    if display_order is not UNSET:
        validated_updates['display_order'] = _validate_display_order(display_order)

    def _update(active_session: Session) -> GameSnapshot:
        with active_session.no_autoflush:
            game = active_session.execute(
                select(Game)
                .where(Game.id == coerced_game_id)
                .with_for_update()
            ).scalar_one_or_none()
            if game is None:
                raise GameNotFoundError("Game was not found.")

            previous_values = {
                field: getattr(game, field)
                for field in _GAME_UPDATABLE_FIELDS
            }

            changed_fields = [
                field
                for field, new_val in validated_updates.items()
                if previous_values[field] != new_val
            ]
            if not changed_fields:
                return _build_game_snapshot(game)

            _check_game_uniqueness(
                active_session,
                name=validated_updates['name'] if 'name' in changed_fields else None,  # type: ignore[arg-type]
                slug=validated_updates['slug'] if 'slug' in changed_fields else None,  # type: ignore[arg-type]
                exclude_game_id=game.id,
            )

        for field in changed_fields:
            setattr(game, field, validated_updates[field])

        old_changed = {field: previous_values[field] for field in changed_fields}
        new_changed = {field: validated_updates[field] for field in changed_fields}
        try:
            # record_audit_event flushes both Game updates and AuditLog together.
            record_audit_event(
                'catalogue.game_updated',
                actor_user_id=coerced_actor_id,
                resource_type='game',
                resource_id=game.id,
                description=f"Updated catalogue game '{game.slug}'.",
                old_values=old_changed,
                new_values=new_changed,
                metadata={'changed_fields': sorted(changed_fields)},
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and not inspect(game).expired:
                for field in changed_fields:
                    setattr(game, field, previous_values[field])
            raise
        active_session.refresh(game)
        return _build_game_snapshot(game)

    try:
        return run_write(session, _update)
    except GameServiceError:
        raise
    except IntegrityError as exc:
        conflict_error = _translate_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "Game update failed due to a database constraint (game_id=%s, error=%s).",
            coerced_game_id,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not update game due to a database constraint."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Game update failed due to a database error (game_id=%s, error=%s).",
            coerced_game_id,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not update game due to a database error."
        ) from exc


def set_game_active(
    game_id: uuid.UUID | str,
    is_active: bool,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> GameSnapshot:
    """
    Activate or deactivate a Game under `FOR UPDATE` row lock without deleting
    associated GamePlatform records, listing fields, or published snapshots.
    """
    validate_session_arg(session)
    coerced_game_id = _coerce_game_uuid(game_id)
    coerced_actor_id = _coerce_optional_game_actor_uuid(actor_user_id)
    validate_required_bool(
        is_active,
        field_name='is_active',
        error_cls=GameValidationError,
    )

    def _set_active(active_session: Session) -> GameSnapshot:
        with active_session.no_autoflush:
            game = active_session.execute(
                select(Game)
                .where(Game.id == coerced_game_id)
                .with_for_update()
            ).scalar_one_or_none()
            if game is None:
                raise GameNotFoundError("Game was not found.")

            previous_active = bool(game.is_active)
            if previous_active == is_active:
                return _build_game_snapshot(game)

        game.is_active = is_active
        action_verb = "Activated" if is_active else "Deactivated"
        try:
            # record_audit_event flushes both Game status change and AuditLog together.
            record_audit_event(
                'catalogue.game_status_changed',
                actor_user_id=coerced_actor_id,
                resource_type='game',
                resource_id=game.id,
                description=f"{action_verb} catalogue game '{game.slug}'.",
                old_values={'is_active': previous_active},
                new_values={'is_active': is_active},
                metadata={'slug': game.slug},
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and not inspect(game).expired:
                game.is_active = previous_active
            raise
        active_session.refresh(game)
        return _build_game_snapshot(game)

    try:
        return run_write(session, _set_active)
    except GameServiceError:
        raise
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Game status update failed due to a database error (game_id=%s, error=%s).",
            coerced_game_id,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not update game status due to a database error."
        ) from exc


def delete_game(
    game_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unused Game (no dependent GamePlatform or GameListingField
    rows) after recording `catalogue.game_deleted` in the same transaction.
    """
    validate_session_arg(session)
    coerced_game_id = _coerce_game_uuid(game_id)
    coerced_actor_id = _coerce_optional_game_actor_uuid(actor_user_id)

    def _delete(active_session: Session) -> None:
        with active_session.no_autoflush:
            game = active_session.execute(
                select(Game)
                .where(Game.id == coerced_game_id)
                .with_for_update()
            ).scalar_one_or_none()
            if game is None:
                raise GameNotFoundError("Game was not found.")

            has_pending_gp = any(
                isinstance(obj, GamePlatform)
                and obj.game_id == game.id
                and obj not in active_session.deleted
                for obj in active_session.new
            )
            has_game_platforms = has_pending_gp or (
                active_session.execute(
                    select(GamePlatform.id)
                    .where(GamePlatform.game_id == game.id)
                    .limit(1)
                ).scalar_one_or_none()
                is not None
            )
            has_pending_fields = any(
                isinstance(obj, GameListingField)
                and obj.game_id == game.id
                and obj not in active_session.deleted
                for obj in active_session.new
            )
            has_listing_fields = has_pending_fields or (
                active_session.execute(
                    select(GameListingField.id)
                    .where(GameListingField.game_id == game.id)
                    .limit(1)
                ).scalar_one_or_none()
                is not None
            )

            blockers: list[str] = []
            if has_game_platforms:
                blockers.append("GamePlatform associations")
            if has_listing_fields:
                blockers.append("GameListingField records")
            if blockers:
                raise GameDependencyError(
                    f"Cannot delete game '{game.slug}' because dependent "
                    f"{' and '.join(blockers)} exist; deactivate it instead."
                )

        record_audit_event(
            'catalogue.game_deleted',
            actor_user_id=coerced_actor_id,
            resource_type='game',
            resource_id=game.id,
            description=f"Deleted catalogue game '{game.slug}'.",
            old_values=_game_audit_state(game),
            metadata={'slug': game.slug, 'name': game.name},
            session=active_session,
        )
        active_session.delete(game)
        active_session.flush()

    try:
        run_write(session, _delete)
    except GameServiceError:
        raise
    except IntegrityError as exc:
        logger.error(
            "Game deletion blocked by database integrity constraint (game_id=%s, error=%s).",
            coerced_game_id,
            type(exc).__name__,
        )
        raise GameDependencyError(
            "Cannot delete game because dependent catalogue records exist."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Game deletion failed due to a database error (game_id=%s, error=%s).",
            coerced_game_id,
            type(exc).__name__,
        )
        raise GamePersistenceError(
            "Could not delete game due to a database error."
        ) from exc
