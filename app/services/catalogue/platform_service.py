"""
Platform catalogue management service for GGX Backend (Phase 3A).

Implements validated CRUD, status transitions, safe pending/dirty/DB
dependency-checked deletion, audit logging integration, and caller-owned vs
standalone transaction ownership semantics for `Platform` records.
"""
from dataclasses import dataclass
from datetime import datetime
import logging
import uuid
from sqlalchemy import func, inspect, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.models._catalogue_utils import (
    validate_bounded_string,
    validate_non_negative_int,
    validate_slug_value,
)
from app.models.game_platform import GamePlatform
from app.models.platform import Platform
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
from app.services.query_utils import escape_like_pattern

logger = logging.getLogger(__name__)

_MAX_PLATFORM_SLUG_LENGTH = 64

_PLATFORM_UPDATABLE_FIELDS = (
    'name',
    'slug',
    'description',
    'display_order',
)


class PlatformServiceError(RuntimeError):
    """Base exception for Platform catalogue service failures."""


class PlatformValidationError(PlatformServiceError, ValueError):
    """Raised when Platform service arguments fail validation."""


class PlatformNotFoundError(PlatformServiceError):
    """Raised when the requested Platform does not exist."""


class PlatformConflictError(PlatformServiceError):
    """Raised when a Platform operation violates uniqueness constraints."""


class PlatformDependencyError(PlatformServiceError):
    """Raised when a Platform cannot be deleted due to dependent catalogue records."""


class PlatformPersistenceError(PlatformServiceError):
    """Raised when a Platform database or audit persistence operation fails unexpectedly."""


@dataclass(frozen=True, slots=True)
class PlatformSnapshot:
    """Immutable primitive snapshot of a persisted Platform record."""

    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    is_active: bool
    display_order: int
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class PlatformListResult:
    """Paginated immutable query result containing Platform snapshots."""

    items: tuple[PlatformSnapshot, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _coerce_platform_uuid(
    value: uuid.UUID | str,
    *,
    label: str = 'platform_id',
) -> uuid.UUID:
    return coerce_domain_uuid(value, label=label, error_cls=PlatformValidationError)


def _coerce_optional_platform_actor_uuid(
    actor_user_id: uuid.UUID | str | None,
) -> uuid.UUID | None:
    return coerce_optional_actor_uuid(actor_user_id, error_cls=PlatformValidationError)


def _validate_platform_name(value: object) -> str:
    try:
        validated = validate_bounded_string(
            value,
            'name',
            MAX_NAME_LENGTH,
            required=True,
        )
    except (TypeError, ValueError) as exc:
        raise PlatformValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _validate_platform_slug(value: object) -> str:
    try:
        return validate_slug_value(
            value,
            field_name='slug',
            max_length=_MAX_PLATFORM_SLUG_LENGTH,
        )
    except (TypeError, ValueError) as exc:
        raise PlatformValidationError(str(exc)) from exc


def _validate_platform_description(value: object) -> str | None:
    try:
        return validate_bounded_string(
            value,
            'description',
            MAX_DESCRIPTION_LENGTH,
            required=False,
            allow_blank_to_none=True,
        )
    except (TypeError, ValueError) as exc:
        raise PlatformValidationError(str(exc)) from exc


def _validate_platform_display_order(value: object) -> int:
    try:
        validated = validate_non_negative_int(value, 'display_order', required=True)
    except (TypeError, ValueError) as exc:
        raise PlatformValidationError(str(exc)) from exc
    return validated  # type: ignore[return-value]


def _build_platform_snapshot(platform: Platform) -> PlatformSnapshot:
    return PlatformSnapshot(
        id=platform.id,
        name=platform.name,
        slug=platform.slug,
        description=platform.description,
        is_active=bool(platform.is_active),
        display_order=int(platform.display_order),
        created_at=ensure_utc(platform.created_at),
        updated_at=ensure_utc(platform.updated_at),
    )


def _platform_audit_state(platform: Platform) -> dict[str, object]:
    return {
        'name': platform.name,
        'slug': platform.slug,
        'description': platform.description,
        'is_active': bool(platform.is_active),
        'display_order': int(platform.display_order),
    }


def _check_platform_uniqueness(
    active_session: Session,
    *,
    name: str | None = None,
    slug: str | None = None,
    exclude_platform_id: uuid.UUID | None = None,
) -> None:
    if name is not None:
        name_stmt = select(Platform.id).where(func.lower(Platform.name) == name.lower())
        if exclude_platform_id is not None:
            name_stmt = name_stmt.where(Platform.id != exclude_platform_id)
        if active_session.execute(name_stmt.limit(1)).scalar_one_or_none() is not None:
            raise PlatformConflictError("A platform with this name already exists.")

    if slug is not None:
        slug_stmt = select(Platform.id).where(func.lower(Platform.slug) == slug.lower())
        if exclude_platform_id is not None:
            slug_stmt = slug_stmt.where(Platform.id != exclude_platform_id)
        if active_session.execute(slug_stmt.limit(1)).scalar_one_or_none() is not None:
            raise PlatformConflictError("A platform with this slug already exists.")


def _translate_platform_unique_integrity_error(
    exc: IntegrityError,
) -> PlatformConflictError | None:
    if matches_unique_constraint(exc, 'uq_platforms_name_lower', sqlite_target='name'):
        return PlatformConflictError("A platform with this name already exists.")
    if matches_unique_constraint(exc, 'uq_platforms_slug_lower', sqlite_target='slug'):
        return PlatformConflictError("A platform with this slug already exists.")
    return None


def _gp_references_platform(obj: GamePlatform, target_platform: Platform) -> bool:
    """
    Determine whether an in-session GamePlatform currently references
    `target_platform` without triggering lazy loads or unintended autoflush.
    """
    return obj_references_target(
        obj,
        target=target_platform,
        target_cls=Platform,
        fk_attr_name='platform_id',
        rel_attr_name='platform',
    )


def create_platform(
    name: str,
    slug: str,
    *,
    description: str | None = None,
    display_order: int = 0,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> PlatformSnapshot:
    """
    Create a new active catalogue Platform record and atomically log `catalogue.platform_created`.
    """
    validate_session_arg(session)
    coerced_actor_id = _coerce_optional_platform_actor_uuid(actor_user_id)
    normalized_name = _validate_platform_name(name)
    normalized_slug = _validate_platform_slug(slug)
    normalized_description = _validate_platform_description(description)
    validated_display_order = _validate_platform_display_order(display_order)

    def _create(active_session: Session) -> PlatformSnapshot:
        with active_session.no_autoflush:
            _check_platform_uniqueness(
                active_session,
                name=normalized_name,
                slug=normalized_slug,
            )

        platform = Platform(
            id=uuid.uuid4(),
            name=normalized_name,
            slug=normalized_slug,
            description=normalized_description,
            display_order=validated_display_order,
            is_active=True,
        )
        new_audit_values = {
            'name': normalized_name,
            'slug': normalized_slug,
            'description': normalized_description,
            'is_active': True,
            'display_order': validated_display_order,
        }
        active_session.add(platform)
        try:
            # record_audit_event flushes both the new Platform and AuditLog together.
            record_audit_event(
                'catalogue.platform_created',
                actor_user_id=coerced_actor_id,
                resource_type='platform',
                resource_id=platform.id,
                description=f"Created catalogue platform '{normalized_slug}'.",
                new_values=new_audit_values,
                metadata={'slug': normalized_slug, 'name': normalized_name},
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and platform in active_session.new:
                active_session.expunge(platform)
            raise
        active_session.refresh(platform)
        return _build_platform_snapshot(platform)

    try:
        return run_write(session, _create)
    except PlatformServiceError:
        raise
    except IntegrityError as exc:
        conflict_error = _translate_platform_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "Platform creation failed due to a database constraint (slug=%s, error=%s).",
            normalized_slug,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not create platform due to a database constraint."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Platform creation failed due to a database error (slug=%s, error=%s).",
            normalized_slug,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not create platform due to a database error."
        ) from exc


def get_platform(
    platform_id: uuid.UUID | str,
    *,
    active_only: bool = False,
    session: Session | None = None,
) -> PlatformSnapshot:
    """
    Retrieve a single catalogue Platform snapshot by UUID.

    When `active_only=True`, inactive (`is_active=False`) platforms raise
    `PlatformNotFoundError`.
    """
    validate_session_arg(session)
    coerced_platform_id = _coerce_platform_uuid(platform_id)
    validated_active_only = validate_required_bool(
        active_only,
        field_name='active_only',
        error_cls=PlatformValidationError,
    )

    def _get(active_session: Session) -> PlatformSnapshot:
        filters = [Platform.id == coerced_platform_id]
        if validated_active_only:
            filters.append(Platform.is_active.is_(True))
        platform = active_session.execute(
            select(Platform).where(*filters)
        ).scalar_one_or_none()
        if platform is None:
            raise PlatformNotFoundError("Platform was not found.")
        return _build_platform_snapshot(platform)

    try:
        return run_read(session, _get)
    except PlatformServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Platform lookup failed due to a database error (platform_id=%s, error=%s).",
            coerced_platform_id,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not load platform due to a database error."
        ) from exc


def list_platforms(
    *,
    page: int = 1,
    per_page: int = 20,
    search: str | None = None,
    is_active: bool | None = None,
    session: Session | None = None,
) -> PlatformListResult:
    """
    List catalogue platforms with strict pagination, optional active-status filter,
    wildcard-escaped search across name/slug, and deterministic ordering.
    """
    validate_session_arg(session)
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=PlatformValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=PlatformValidationError,
    )
    validate_optional_bool(
        is_active,
        field_name='is_active',
        error_cls=PlatformValidationError,
    )
    normalized_search = normalize_search_query(
        search,
        error_cls=PlatformValidationError,
    )

    filters = []
    if is_active is not None:
        filters.append(Platform.is_active == is_active)
    if normalized_search is not None:
        pattern = f"%{escape_like_pattern(normalized_search)}%"
        filters.append(
            or_(
                Platform.name.ilike(pattern, escape='\\'),
                Platform.slug.ilike(pattern, escape='\\'),
            )
        )

    def _list(active_session: Session) -> PlatformListResult:
        total = int(
            active_session.execute(
                select(func.count(Platform.id)).where(*filters)
            ).scalar_one()
        )
        platforms = active_session.execute(
            select(Platform)
            .where(*filters)
            .order_by(Platform.display_order.asc(), func.lower(Platform.name).asc(), Platform.id.asc())
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        ).scalars().all()

        return PlatformListResult(
            items=tuple(_build_platform_snapshot(platform) for platform in platforms),
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except SQLAlchemyError as exc:
        logger.error(
            "Platform listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not list platforms due to a database error."
        ) from exc


def update_platform(
    platform_id: uuid.UUID | str,
    *,
    name: object = UNSET,
    slug: object = UNSET,
    description: object = UNSET,
    display_order: object = UNSET,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> PlatformSnapshot:
    """
    Partially update editable Platform properties under row-level `FOR UPDATE` lock.

    Distinguishes omitted arguments (`UNSET`) from explicit `None` for nullable
    `description` and avoids emitting `catalogue.platform_updated` on no-op updates.
    """
    validate_session_arg(session)
    coerced_platform_id = _coerce_platform_uuid(platform_id)
    coerced_actor_id = _coerce_optional_platform_actor_uuid(actor_user_id)

    if (
        name is UNSET
        and slug is UNSET
        and description is UNSET
        and display_order is UNSET
    ):
        raise PlatformValidationError("At least one platform field must be provided for update.")

    validated_updates: dict[str, object] = {}
    if name is not UNSET:
        validated_updates['name'] = _validate_platform_name(name)
    if slug is not UNSET:
        validated_updates['slug'] = _validate_platform_slug(slug)
    if description is not UNSET:
        validated_updates['description'] = _validate_platform_description(description)
    if display_order is not UNSET:
        validated_updates['display_order'] = _validate_platform_display_order(display_order)

    def _update(active_session: Session) -> PlatformSnapshot:
        with active_session.no_autoflush:
            platform = active_session.execute(
                select(Platform)
                .where(Platform.id == coerced_platform_id)
                .with_for_update()
            ).scalar_one_or_none()
            if platform is None:
                raise PlatformNotFoundError("Platform was not found.")

            previous_values = {
                field: getattr(platform, field)
                for field in _PLATFORM_UPDATABLE_FIELDS
            }

            changed_fields = [
                field
                for field, new_val in validated_updates.items()
                if previous_values[field] != new_val
            ]
            if not changed_fields:
                return _build_platform_snapshot(platform)

            _check_platform_uniqueness(
                active_session,
                name=validated_updates['name'] if 'name' in changed_fields else None,  # type: ignore[arg-type]
                slug=validated_updates['slug'] if 'slug' in changed_fields else None,  # type: ignore[arg-type]
                exclude_platform_id=platform.id,
            )

        for field in changed_fields:
            setattr(platform, field, validated_updates[field])

        old_changed = {field: previous_values[field] for field in changed_fields}
        new_changed = {field: validated_updates[field] for field in changed_fields}
        try:
            # record_audit_event flushes both Platform updates and AuditLog together.
            record_audit_event(
                'catalogue.platform_updated',
                actor_user_id=coerced_actor_id,
                resource_type='platform',
                resource_id=platform.id,
                description=f"Updated catalogue platform '{platform.slug}'.",
                old_values=old_changed,
                new_values=new_changed,
                metadata={'changed_fields': sorted(changed_fields)},
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and not inspect(platform).expired:
                for field in changed_fields:
                    setattr(platform, field, previous_values[field])
            raise
        active_session.refresh(platform)
        return _build_platform_snapshot(platform)

    try:
        return run_write(session, _update)
    except PlatformServiceError:
        raise
    except IntegrityError as exc:
        conflict_error = _translate_platform_unique_integrity_error(exc)
        if conflict_error is not None:
            raise conflict_error from exc
        logger.error(
            "Platform update failed due to a database constraint (platform_id=%s, error=%s).",
            coerced_platform_id,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not update platform due to a database constraint."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Platform update failed due to a database error (platform_id=%s, error=%s).",
            coerced_platform_id,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not update platform due to a database error."
        ) from exc


def set_platform_active(
    platform_id: uuid.UUID | str,
    is_active: bool,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> PlatformSnapshot:
    """
    Activate or deactivate a Platform under `FOR UPDATE` row lock without deleting
    or mutating associated GamePlatform records or published configuration snapshots.
    """
    validate_session_arg(session)
    coerced_platform_id = _coerce_platform_uuid(platform_id)
    coerced_actor_id = _coerce_optional_platform_actor_uuid(actor_user_id)
    validate_required_bool(
        is_active,
        field_name='is_active',
        error_cls=PlatformValidationError,
    )

    def _set_active(active_session: Session) -> PlatformSnapshot:
        with active_session.no_autoflush:
            platform = active_session.execute(
                select(Platform)
                .where(Platform.id == coerced_platform_id)
                .with_for_update()
            ).scalar_one_or_none()
            if platform is None:
                raise PlatformNotFoundError("Platform was not found.")

            previous_active = bool(platform.is_active)
            if previous_active == is_active:
                return _build_platform_snapshot(platform)

        platform.is_active = is_active
        action_verb = "Activated" if is_active else "Deactivated"
        try:
            # record_audit_event flushes both Platform status change and AuditLog together.
            record_audit_event(
                'catalogue.platform_status_changed',
                actor_user_id=coerced_actor_id,
                resource_type='platform',
                resource_id=platform.id,
                description=f"{action_verb} catalogue platform '{platform.slug}'.",
                old_values={'is_active': previous_active},
                new_values={'is_active': is_active},
                metadata={'slug': platform.slug},
                session=active_session,
            )
        except Exception:
            if session_tx_is_active(active_session) and not inspect(platform).expired:
                platform.is_active = previous_active
            raise
        active_session.refresh(platform)
        return _build_platform_snapshot(platform)

    try:
        return run_write(session, _set_active)
    except PlatformServiceError:
        raise
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Platform status update failed due to a database error (platform_id=%s, error=%s).",
            coerced_platform_id,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not update platform status due to a database error."
        ) from exc


def delete_platform(
    platform_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> None:
    """
    Permanently delete an unused Platform (no dependent GamePlatform associations,
    including inactive/pending/dirty ones) after recording `catalogue.platform_deleted`
    in the same transaction.
    """
    validate_session_arg(session)
    coerced_platform_id = _coerce_platform_uuid(platform_id)
    coerced_actor_id = _coerce_optional_platform_actor_uuid(actor_user_id)

    def _delete(active_session: Session) -> None:
        with active_session.no_autoflush:
            platform = active_session.execute(
                select(Platform)
                .where(Platform.id == coerced_platform_id)
                .with_for_update()
            ).scalar_one_or_none()
            if platform is None:
                raise PlatformNotFoundError("Platform was not found.")

            has_pending_or_dirty_gp = any(
                isinstance(obj, GamePlatform)
                and obj not in active_session.deleted
                and _gp_references_platform(obj, platform)
                for obj in (*active_session.new, *active_session.dirty)
            )

            deleted_gp_ids = collect_deleted_ids(active_session, GamePlatform)
            db_stmt = select(GamePlatform.id).where(GamePlatform.platform_id == platform.id)
            if deleted_gp_ids:
                db_stmt = db_stmt.where(GamePlatform.id.notin_(deleted_gp_ids))

            has_game_platforms = has_pending_or_dirty_gp or (
                active_session.execute(db_stmt.limit(1)).scalar_one_or_none()
                is not None
            )
            if has_game_platforms:
                raise PlatformDependencyError(
                    f"Cannot delete platform '{platform.slug}' because dependent "
                    "GamePlatform associations exist; deactivate it instead."
                )

        record_audit_event(
            'catalogue.platform_deleted',
            actor_user_id=coerced_actor_id,
            resource_type='platform',
            resource_id=platform.id,
            description=f"Deleted catalogue platform '{platform.slug}'.",
            old_values=_platform_audit_state(platform),
            metadata={'slug': platform.slug, 'name': platform.name},
            session=active_session,
        )
        active_session.delete(platform)
        active_session.flush()

    try:
        run_write(session, _delete)
    except PlatformServiceError:
        raise
    except IntegrityError as exc:
        logger.error(
            "Platform deletion blocked by database integrity constraint (platform_id=%s, error=%s).",
            coerced_platform_id,
            type(exc).__name__,
        )
        raise PlatformDependencyError(
            "Cannot delete platform because dependent GamePlatform associations exist; deactivate it instead."
        ) from exc
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error(
            "Platform deletion failed due to a database error (platform_id=%s, error=%s).",
            coerced_platform_id,
            type(exc).__name__,
        )
        raise PlatformPersistenceError(
            "Could not delete platform due to a database error."
        ) from exc
