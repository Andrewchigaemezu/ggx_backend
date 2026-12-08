"""
User Management service for GGX Backend (Phase 2D).

Implements self-service profile retrieval/updates, administrative user search
and pagination, and atomic account-status transitions integrated with token
session invalidation (`revoke_user_tokens`) and RBAC role resolution.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import logging
import re
from urllib.parse import urlsplit
import uuid
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.extensions import db
from app.models.role import Role
from app.models.user import AccountStatus, User
from app.models.user_role import UserRole
from app.services.authentication.db_errors import matches_unique_constraint
from app.services.authentication.token_service import (
    TokenServiceError,
    TokenUserNotFoundError,
    coerce_uuid,
    revoke_user_tokens,
)
from app.services.authorization import (
    AuthorizationServiceError,
    get_user_roles,
)
from app.services.audit_logging import (
    AuditLoggingServiceError,
    record_audit_event,
)

logger = logging.getLogger(__name__)

_MAX_USERNAME_LENGTH = 50
_MAX_PROFILE_NAME_LENGTH = 100
_MAX_AVATAR_URL_LENGTH = 2048
_MAX_SEARCH_LENGTH = 255
_MAX_PER_PAGE = 100
_HOSTNAME_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.IGNORECASE)

_UNSET = object()

_ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    AccountStatus.ACTIVE: frozenset({
        AccountStatus.SUSPENDED,
        AccountStatus.DEACTIVATED,
    }),
    AccountStatus.SUSPENDED: frozenset({
        AccountStatus.ACTIVE,
        AccountStatus.DEACTIVATED,
    }),
    AccountStatus.DEACTIVATED: frozenset({
        AccountStatus.ACTIVE,
    }),
}


class UserManagementServiceError(RuntimeError):
    """Base exception for user management service errors."""


class UserManagementValidationError(UserManagementServiceError, ValueError):
    """Raised when user management inputs fail validation."""


class UserManagementPersistenceError(UserManagementServiceError):
    """Raised when a user management database operation fails unexpectedly."""


class UserNotFoundError(UserManagementServiceError):
    """Raised when a requested user account does not exist."""


class DuplicateUsernameError(UserManagementServiceError):
    """Raised when updating a username collides with an existing account."""


class InvalidStatusTransitionError(UserManagementServiceError):
    """Raised when a requested account-status transition is invalid or redundant."""


@dataclass(frozen=True, slots=True)
class UserProfileSnapshot:
    """Safe profile snapshot returned for self-service profile operations."""

    user_id: uuid.UUID
    email: str
    username: str
    first_name: str
    last_name: str
    avatar_url: str | None
    email_verified: bool
    email_verified_at: datetime | None
    account_status: str
    roles: tuple[str, ...]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class AdminUserRecord:
    """Safe administrative user snapshot excluding all authentication secrets."""

    user_id: uuid.UUID
    email: str
    username: str
    first_name: str
    last_name: str
    avatar_url: str | None
    account_status: str
    email_verified: bool
    email_verified_at: datetime | None
    last_login_at: datetime | None
    created_at: datetime
    updated_at: datetime
    roles: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UserListResult:
    """Paginated administrative user search/filter result."""

    items: tuple[AdminUserRecord, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


@dataclass(frozen=True, slots=True)
class AccountStatusUpdateResult:
    """Safe snapshot returned after an administrative account-status transition."""

    user_id: uuid.UUID
    previous_status: str
    account_status: str
    sessions_invalidated: bool
    updated_at: datetime


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _ensure_optional_utc(value: datetime | None) -> datetime | None:
    return _ensure_utc(value) if value is not None else None


def _coerce_user_uuid(user_id: uuid.UUID | str) -> uuid.UUID:
    try:
        return coerce_uuid(user_id)
    except (TypeError, ValueError) as exc:
        raise UserManagementValidationError("Invalid user identifier.") from exc


def _validate_username(username: str) -> str:
    """Trim surrounding whitespace, preserve case, and enforce User length limits."""
    if not isinstance(username, str):
        raise UserManagementValidationError("username must be a string.")
    normalized = username.strip()
    if not normalized or len(normalized) > _MAX_USERNAME_LENGTH:
        raise UserManagementValidationError(
            f"username must be a non-empty string of at most {_MAX_USERNAME_LENGTH} characters."
        )
    return normalized


def _validate_profile_name(value: str, field_name: str) -> str:
    """Trim surrounding whitespace and enforce profile name length limits."""
    if not isinstance(value, str):
        raise UserManagementValidationError(f"{field_name} must be a string.")
    normalized = value.strip()
    if not normalized or len(normalized) > _MAX_PROFILE_NAME_LENGTH:
        raise UserManagementValidationError(
            f"{field_name} must be a non-empty string of at most {_MAX_PROFILE_NAME_LENGTH} characters."
        )
    return normalized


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


def _validate_avatar_url(value: str | None) -> str | None:
    """Validate an optional HTTP(S) avatar URL, allowing None to clear the avatar."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise UserManagementValidationError("avatar_url must be a string or null.")
    normalized = value.strip()
    if not normalized:
        raise UserManagementValidationError(
            "avatar_url cannot be blank; pass null to clear it."
        )
    if len(normalized) > _MAX_AVATAR_URL_LENGTH:
        raise UserManagementValidationError(
            f"avatar_url exceeds maximum length of {_MAX_AVATAR_URL_LENGTH} characters."
        )
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in normalized):
        raise UserManagementValidationError(
            "avatar_url must not contain whitespace or control characters."
        )

    try:
        parsed = urlsplit(normalized)
        port = parsed.port
    except ValueError as exc:
        raise UserManagementValidationError("avatar_url must be a valid HTTP or HTTPS URL.") from exc

    if parsed.scheme.lower() not in ('http', 'https') or not parsed.netloc:
        raise UserManagementValidationError("avatar_url must be a valid HTTP or HTTPS URL.")
    if parsed.username is not None or parsed.password is not None or '@' in parsed.netloc:
        raise UserManagementValidationError("avatar_url must not contain embedded credentials.")
    if not isinstance(parsed.hostname, str) or not _is_valid_hostname(parsed.hostname):
        raise UserManagementValidationError("avatar_url must include a valid hostname.")
    if port is None:
        has_empty_port = (
            ']:' in parsed.netloc
            or (not parsed.netloc.startswith('[') and ':' in parsed.netloc)
        )
        if has_empty_port:
            raise UserManagementValidationError("avatar_url contains an invalid port.")
    elif not (1 <= port <= 65535):
        raise UserManagementValidationError("avatar_url port must be between 1 and 65535.")

    return normalized


def _normalize_account_status(status: str) -> str:
    if not isinstance(status, str):
        raise UserManagementValidationError("account_status must be a string.")
    normalized = status.strip().lower()
    if normalized not in AccountStatus.ALL:
        raise UserManagementValidationError(
            f"Invalid account_status '{status}'. Allowed values: {', '.join(AccountStatus.ALL)}."
        )
    return normalized


def _validate_positive_int(value: int, *, field_name: str, minimum: int = 1, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise UserManagementValidationError(f"{field_name} must be an integer.")
    if value < minimum:
        raise UserManagementValidationError(f"{field_name} must be at least {minimum}.")
    if maximum is not None and value > maximum:
        raise UserManagementValidationError(f"{field_name} cannot exceed {maximum}.")
    return value


def _escape_like_pattern(value: str) -> str:
    return value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def _build_profile_snapshot(user: User, roles: tuple[str, ...]) -> UserProfileSnapshot:
    return UserProfileSnapshot(
        user_id=user.id,
        email=user.email,
        username=user.username,
        first_name=user.first_name,
        last_name=user.last_name,
        avatar_url=user.avatar_url,
        email_verified=user.email_verified_at is not None,
        email_verified_at=_ensure_optional_utc(user.email_verified_at),
        account_status=user.account_status,
        roles=roles,
        created_at=_ensure_utc(user.created_at),
        updated_at=_ensure_utc(user.updated_at),
    )


def _build_admin_record(user: User, roles: tuple[str, ...]) -> AdminUserRecord:
    return AdminUserRecord(
        user_id=user.id,
        email=user.email,
        username=user.username,
        first_name=user.first_name,
        last_name=user.last_name,
        avatar_url=user.avatar_url,
        account_status=user.account_status,
        email_verified=user.email_verified_at is not None,
        email_verified_at=_ensure_optional_utc(user.email_verified_at),
        last_login_at=_ensure_optional_utc(user.last_login_at),
        created_at=_ensure_utc(user.created_at),
        updated_at=_ensure_utc(user.updated_at),
        roles=roles,
    )


def get_own_profile(user_id: uuid.UUID | str) -> UserProfileSnapshot:
    """Retrieve the authenticated user's profile snapshot and assigned roles."""
    coerced_user_id = _coerce_user_uuid(user_id)

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            user = read_session.execute(
                select(User).where(User.id == coerced_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise UserNotFoundError("User account was not found.")
            roles = get_user_roles(user.id, session=read_session)
    except UserManagementServiceError:
        raise
    except (SQLAlchemyError, AuthorizationServiceError) as exc:
        logger.error(
            "Own profile lookup failed (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise UserManagementPersistenceError(
            "Could not load user profile due to a database error."
        ) from exc

    return _build_profile_snapshot(user, roles)


def update_own_profile(
    user_id: uuid.UUID | str,
    *,
    first_name: object = _UNSET,
    last_name: object = _UNSET,
    username: object = _UNSET,
    avatar_url: object = _UNSET,
) -> UserProfileSnapshot:
    """
    Update permitted self-service profile fields (`first_name`, `last_name`,
    `username`, `avatar_url`) inside an atomic dedicated transaction.
    """
    coerced_user_id = _coerce_user_uuid(user_id)

    if (
        first_name is _UNSET
        and last_name is _UNSET
        and username is _UNSET
        and avatar_url is _UNSET
    ):
        raise UserManagementValidationError(
            "At least one profile field must be provided for update."
        )

    validated_first_name = (
        _validate_profile_name(first_name, 'first_name')
        if first_name is not _UNSET
        else _UNSET
    )
    validated_last_name = (
        _validate_profile_name(last_name, 'last_name')
        if last_name is not _UNSET
        else _UNSET
    )
    validated_username = (
        _validate_username(username)
        if username is not _UNSET
        else _UNSET
    )
    validated_avatar_url = (
        _validate_avatar_url(avatar_url)
        if avatar_url is not _UNSET
        else _UNSET
    )

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.execute(
                    select(User)
                    .where(User.id == coerced_user_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError("User account was not found.")

                previous_values = {
                    'first_name': user.first_name,
                    'last_name': user.last_name,
                    'username': user.username,
                    'avatar_url': user.avatar_url,
                }

                if validated_first_name is not _UNSET:
                    user.first_name = validated_first_name
                if validated_last_name is not _UNSET:
                    user.last_name = validated_last_name
                if validated_username is not _UNSET:
                    user.username = validated_username
                if validated_avatar_url is not _UNSET:
                    user.avatar_url = validated_avatar_url

                session.flush()
                session.refresh(user)
                roles = get_user_roles(user.id, session=session)

                current_values = {
                    'first_name': user.first_name,
                    'last_name': user.last_name,
                    'username': user.username,
                    'avatar_url': user.avatar_url,
                }
                old_changed = {
                    field: previous_values[field]
                    for field in ('first_name', 'last_name', 'username', 'avatar_url')
                    if previous_values[field] != current_values[field]
                }
                new_changed = {
                    field: current_values[field]
                    for field in old_changed
                }
                if old_changed:
                    record_audit_event(
                        'user.profile_updated',
                        actor_user_id=user.id,
                        resource_type='user',
                        resource_id=str(user.id),
                        description="User updated personal profile fields.",
                        old_values=old_changed,
                        new_values=new_changed,
                        metadata={'changed_fields': sorted(old_changed.keys())},
                        session=session,
                    )
    except UserManagementServiceError:
        raise
    except IntegrityError as exc:
        if matches_unique_constraint(
            exc,
            'uq_users_username_lower',
            sqlite_target='username',
        ):
            raise DuplicateUsernameError(
                "An account with this username already exists."
            ) from exc
        logger.error(
            "Profile update failed due to a database constraint (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise UserManagementPersistenceError(
            "Could not update profile due to a database constraint."
        ) from exc
    except (SQLAlchemyError, AuthorizationServiceError, AuditLoggingServiceError) as exc:
        logger.error(
            "Profile update failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise UserManagementPersistenceError(
            "Could not update user profile due to a database error."
        ) from exc

    return _build_profile_snapshot(user, roles)


def list_users(
    *,
    search: str | None = None,
    account_status: str | None = None,
    page: int = 1,
    per_page: int = 20,
) -> UserListResult:
    """
    List users for administrative management with optional search across
    identity fields, account_status filtering, and pagination.
    """
    validated_page = _validate_positive_int(page, field_name='page', minimum=1)
    validated_per_page = _validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=_MAX_PER_PAGE,
    )

    normalized_status: str | None = None
    if account_status is not None:
        if not isinstance(account_status, str):
            raise UserManagementValidationError("account_status must be a string.")
        if account_status.strip():
            normalized_status = _normalize_account_status(account_status)

    normalized_search: str | None = None
    if search is not None:
        if not isinstance(search, str):
            raise UserManagementValidationError("search must be a string.")
        stripped_search = search.strip()
        if len(stripped_search) > _MAX_SEARCH_LENGTH:
            raise UserManagementValidationError(
                f"search query cannot exceed {_MAX_SEARCH_LENGTH} characters."
            )
        if stripped_search:
            normalized_search = stripped_search

    filters = []
    if normalized_status is not None:
        filters.append(User.account_status == normalized_status)
    if normalized_search is not None:
        pattern = f"%{_escape_like_pattern(normalized_search)}%"
        filters.append(
            or_(
                User.email.ilike(pattern, escape='\\'),
                User.username.ilike(pattern, escape='\\'),
                User.first_name.ilike(pattern, escape='\\'),
                User.last_name.ilike(pattern, escape='\\'),
            )
        )

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            total = int(
                read_session.execute(
                    select(func.count(User.id)).where(*filters)
                ).scalar_one()
            )
            users = read_session.execute(
                select(User)
                .where(*filters)
                .order_by(User.created_at.desc(), User.id.asc())
                .offset((validated_page - 1) * validated_per_page)
                .limit(validated_per_page)
            ).scalars().all()

            roles_by_user: dict[uuid.UUID, list[str]] = {}
            if users:
                user_ids = [user.id for user in users]
                role_rows = read_session.execute(
                    select(UserRole.user_id, Role.name)
                    .join(Role, Role.id == UserRole.role_id)
                    .where(UserRole.user_id.in_(user_ids))
                ).all()
                for uid, role_name in role_rows:
                    roles_by_user.setdefault(uid, []).append(role_name)
    except SQLAlchemyError as exc:
        logger.error(
            "Administrative user listing failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise UserManagementPersistenceError(
            "Could not list users due to a database error."
        ) from exc

    total_pages = (total + validated_per_page - 1) // validated_per_page if total > 0 else 0
    items = tuple(
        _build_admin_record(user, tuple(sorted(roles_by_user.get(user.id, ()))))
        for user in users
    )

    return UserListResult(
        items=items,
        total=total,
        page=validated_page,
        per_page=validated_per_page,
        total_pages=total_pages,
    )


def get_user_detail(user_id: uuid.UUID | str) -> AdminUserRecord:
    """Retrieve safe administrative user details for a single user by UUID."""
    coerced_user_id = _coerce_user_uuid(user_id)

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            user = read_session.execute(
                select(User).where(User.id == coerced_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise UserNotFoundError("User account was not found.")
            roles = get_user_roles(user.id, session=read_session)
    except UserManagementServiceError:
        raise
    except (SQLAlchemyError, AuthorizationServiceError) as exc:
        logger.error(
            "Administrative user detail lookup failed (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise UserManagementPersistenceError(
            "Could not load user details due to a database error."
        ) from exc

    return _build_admin_record(user, roles)


_STATUS_AUDIT_CONFIG: dict[str, tuple[str, str]] = {
    AccountStatus.SUSPENDED: (
        'user.account_suspended',
        'Administrator suspended user account.',
    ),
    AccountStatus.DEACTIVATED: (
        'user.account_deactivated',
        'Administrator deactivated user account.',
    ),
    AccountStatus.ACTIVE: (
        'user.account_reactivated',
        'Administrator reactivated user account.',
    ),
}


def update_user_account_status(
    user_id: uuid.UUID | str,
    new_status: str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
) -> AccountStatusUpdateResult:
    """
    Transition a user's `account_status` atomically.

    Locks the `User` row `FOR UPDATE`, validates the status transition, updates
    `account_status`, and—when transitioning away from `active`—invalidates all
    existing sessions via `revoke_user_tokens(..., session=session)` inside the
    same database transaction, then records an atomic audit event. Reactivation
    does not revoke sessions.
    """
    coerced_user_id = _coerce_user_uuid(user_id)
    coerced_actor_id = (
        _coerce_user_uuid(actor_user_id)
        if actor_user_id is not None
        else None
    )
    target_status = _normalize_account_status(new_status)

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.execute(
                    select(User)
                    .where(User.id == coerced_user_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError("User account was not found.")

                previous_status = user.account_status
                if previous_status == target_status:
                    raise InvalidStatusTransitionError(
                        f"User account is already '{target_status}'."
                    )

                allowed_targets = _ALLOWED_STATUS_TRANSITIONS.get(previous_status, frozenset())
                if target_status not in allowed_targets:
                    raise InvalidStatusTransitionError(
                        f"Cannot transition user account from '{previous_status}' to '{target_status}'."
                    )

                user.account_status = target_status
                sessions_invalidated = False

                if (
                    previous_status == AccountStatus.ACTIVE
                    and target_status in (AccountStatus.SUSPENDED, AccountStatus.DEACTIVATED)
                ):
                    revoke_user_tokens(
                        user.id,
                        reason='account_status_change',
                        session=session,
                    )
                    sessions_invalidated = True

                session.flush()
                session.refresh(user)

                audit_action, audit_description = _STATUS_AUDIT_CONFIG[target_status]
                record_audit_event(
                    audit_action,
                    actor_user_id=coerced_actor_id,
                    resource_type='user',
                    resource_id=str(user.id),
                    description=audit_description,
                    old_values={'account_status': previous_status},
                    new_values={'account_status': user.account_status},
                    metadata={'sessions_invalidated': sessions_invalidated},
                    session=session,
                )
    except UserManagementServiceError:
        raise
    except TokenUserNotFoundError as exc:
        raise UserNotFoundError("User account was not found.") from exc
    except (SQLAlchemyError, TokenServiceError, AuditLoggingServiceError) as exc:
        logger.error(
            "Account status transition failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise UserManagementPersistenceError(
            "Could not update user account status due to a database error."
        ) from exc

    return AccountStatusUpdateResult(
        user_id=user.id,
        previous_status=previous_status,
        account_status=user.account_status,
        sessions_invalidated=sessions_invalidated,
        updated_at=_ensure_utc(user.updated_at),
    )


def suspend_user_account(
    user_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
) -> AccountStatusUpdateResult:
    """Suspend an active user account and invalidate its active sessions."""
    return update_user_account_status(
        user_id,
        AccountStatus.SUSPENDED,
        actor_user_id=actor_user_id,
    )


def deactivate_user_account(
    user_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
) -> AccountStatusUpdateResult:
    """Deactivate a user account and invalidate active sessions if transitioning from active."""
    return update_user_account_status(
        user_id,
        AccountStatus.DEACTIVATED,
        actor_user_id=actor_user_id,
    )


def reactivate_user_account(
    user_id: uuid.UUID | str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
) -> AccountStatusUpdateResult:
    """Reactivate a suspended or deactivated user account without revoking sessions."""
    return update_user_account_status(
        user_id,
        AccountStatus.ACTIVE,
        actor_user_id=actor_user_id,
    )
