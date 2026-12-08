"""
Authorization service for GGX Backend (Phase 2C).

Provides database-authoritative RBAC role and permission resolution, role
membership checks, and session-aware role assignment and revocation over the
existing User, Role, Permission, UserRole, and RolePermission models.

Roles and permissions are always resolved from PostgreSQL (never JWT claims).
Role assignment and revocation preserve concurrent buyer/seller capabilities
and never invalidate active user sessions (`User.token_version`).
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import uuid
from sqlalchemy import distinct, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.extensions import db
from app.models.permission import Permission
from app.models.role import SNAKE_CASE_PATTERN, Role
from app.models.role_permission import RolePermission
from app.models.user import User
from app.models.user_role import UserRole
from app.services.authentication.db_errors import matches_unique_constraint
from app.services.authentication.token_service import coerce_uuid

logger = logging.getLogger(__name__)

_MAX_ROLE_NAME_LENGTH = 50


class AuthorizationServiceError(RuntimeError):
    """Base exception for authorization service errors."""


class AuthorizationValidationError(AuthorizationServiceError, ValueError):
    """Raised when authorization inputs (UUIDs or role names) are invalid."""


class AuthorizationPersistenceError(AuthorizationServiceError):
    """Raised when an authorization database operation fails unexpectedly."""


class AuthorizationUserNotFoundError(AuthorizationServiceError):
    """Raised when a target or assigning user record does not exist."""


class RoleNotFoundError(AuthorizationServiceError):
    """Raised when the requested role record does not exist."""


class RoleAlreadyAssignedError(AuthorizationServiceError):
    """Raised when assigning a role that the user already holds."""


class RoleNotAssignedError(AuthorizationServiceError):
    """Raised when revoking a role that the user does not hold."""


@dataclass(frozen=True, slots=True)
class RoleAssignmentResult:
    """Safe snapshot returned after assigning a role to a user."""

    user_id: uuid.UUID
    role_id: uuid.UUID
    role_name: str
    assigned_by: uuid.UUID | None
    assigned_at: datetime


@dataclass(frozen=True, slots=True)
class RoleRevocationResult:
    """Safe snapshot returned after revoking a role from a user."""

    user_id: uuid.UUID
    role_id: uuid.UUID
    role_name: str
    revoked: bool


def _validate_session_arg(session: Session | None) -> None:
    if session is not None and not isinstance(session, Session):
        raise TypeError("session must be a SQLAlchemy Session or None.")


def _coerce_user_uuid(value: uuid.UUID | str, *, label: str = "user_id") -> uuid.UUID:
    try:
        return coerce_uuid(value)
    except (TypeError, ValueError) as exc:
        raise AuthorizationValidationError(f"Invalid {label}.") from exc


def _normalize_role_name(role_name: str) -> str:
    """Validate and normalize a role name using Role naming conventions."""
    if not isinstance(role_name, str):
        raise AuthorizationValidationError("Role name must be a string.")
    normalized = role_name.strip().lower()
    if not normalized:
        raise AuthorizationValidationError("Role name cannot be empty.")
    if len(normalized) > _MAX_ROLE_NAME_LENGTH:
        raise AuthorizationValidationError(
            f"Role name exceeds maximum length of {_MAX_ROLE_NAME_LENGTH} characters."
        )
    if not SNAKE_CASE_PATTERN.fullmatch(normalized):
        raise AuthorizationValidationError(
            "Role name must follow lowercase snake_case conventions."
        )
    return normalized


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def get_user_roles(
    user_id: uuid.UUID | str,
    *,
    session: Session | None = None,
) -> tuple[str, ...]:
    """
    Resolve all assigned role names for `user_id` directly from PostgreSQL.

    Uses an explicit JOIN across `Role` and `UserRole`, returning a sorted tuple
    of role names (or an empty tuple when the user has no roles or does not exist).
    """
    _validate_session_arg(session)
    coerced_user_id = _coerce_user_uuid(user_id)

    def _query(active_session: Session) -> tuple[str, ...]:
        role_names = active_session.execute(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == coerced_user_id)
        ).scalars().all()
        return tuple(sorted(role_names))

    try:
        if session is not None:
            return _query(session)
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            return _query(read_session)
    except SQLAlchemyError as exc:
        logger.error(
            "Role resolution failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthorizationPersistenceError(
            "Could not resolve user roles due to a database error."
        ) from exc


def get_user_permissions(
    user_id: uuid.UUID | str,
    *,
    session: Session | None = None,
) -> frozenset[str]:
    """
    Resolve effective permissions for `user_id` as the union across all
    assigned roles via one explicit SQL JOIN (`UserRole -> Role -> RolePermission -> Permission`).
    """
    _validate_session_arg(session)
    coerced_user_id = _coerce_user_uuid(user_id)

    def _query(active_session: Session) -> frozenset[str]:
        perm_names = active_session.execute(
            select(distinct(Permission.name))
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(Role, Role.id == RolePermission.role_id)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == coerced_user_id)
        ).scalars().all()
        return frozenset(perm_names)

    try:
        if session is not None:
            return _query(session)
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            return _query(read_session)
    except SQLAlchemyError as exc:
        logger.error(
            "Permission resolution failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthorizationPersistenceError(
            "Could not resolve user permissions due to a database error."
        ) from exc


def user_has_role(
    user_id: uuid.UUID | str,
    role_name: str,
    *,
    session: Session | None = None,
) -> bool:
    """Return True if `user_id` is currently assigned `role_name` in PostgreSQL."""
    _validate_session_arg(session)
    coerced_user_id = _coerce_user_uuid(user_id)
    normalized_role = _normalize_role_name(role_name)

    def _query(active_session: Session) -> bool:
        existing_id = active_session.execute(
            select(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                UserRole.user_id == coerced_user_id,
                func.lower(Role.name) == normalized_role,
            )
            .limit(1)
        ).scalar_one_or_none()
        return existing_id is not None

    try:
        if session is not None:
            return _query(session)
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            return _query(read_session)
    except SQLAlchemyError as exc:
        logger.error(
            "Role membership check failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthorizationPersistenceError(
            "Could not verify user role due to a database error."
        ) from exc


def assign_role_to_user(
    user_id: uuid.UUID | str,
    role_name: str,
    *,
    assigned_by: uuid.UUID | str | None = None,
    session: Session | None = None,
) -> RoleAssignmentResult:
    """
    Assign `role_name` to `user_id` without removing other existing roles.

    Follows strict lock order `User -> Role -> UserRole`, prevents duplicate
    assignments (`RoleAlreadyAssignedError`), and preserves caller-owned
    sessions without committing or closing them. Does not invalidate active
    JWT sessions.
    """
    _validate_session_arg(session)
    coerced_user_id = _coerce_user_uuid(user_id)
    normalized_role = _normalize_role_name(role_name)
    coerced_assigned_by = (
        _coerce_user_uuid(assigned_by, label="assigned_by")
        if assigned_by is not None
        else None
    )

    def _assign(active_session: Session) -> RoleAssignmentResult:
        user = active_session.execute(
            select(User).where(User.id == coerced_user_id).with_for_update()
        ).scalar_one_or_none()
        if user is None:
            raise AuthorizationUserNotFoundError("Target user account was not found.")

        if coerced_assigned_by is not None and coerced_assigned_by != user.id:
            assigner_id = active_session.execute(
                select(User.id).where(User.id == coerced_assigned_by)
            ).scalar_one_or_none()
            if assigner_id is None:
                raise AuthorizationUserNotFoundError("Assigning user account was not found.")

        role = active_session.execute(
            select(Role).where(func.lower(Role.name) == normalized_role)
        ).scalar_one_or_none()
        if role is None:
            raise RoleNotFoundError(f"Role '{normalized_role}' does not exist.")

        existing_assignment_id = active_session.execute(
            select(UserRole.id)
            .where(UserRole.user_id == user.id, UserRole.role_id == role.id)
            .with_for_update()
        ).scalar_one_or_none()
        if existing_assignment_id is not None:
            raise RoleAlreadyAssignedError(
                f"User already has role '{role.name}' assigned."
            )

        assignment = UserRole(
            user_id=user.id,
            role_id=role.id,
            assigned_by=coerced_assigned_by,
        )
        active_session.add(assignment)
        active_session.flush()
        active_session.refresh(assignment)

        return RoleAssignmentResult(
            user_id=user.id,
            role_id=role.id,
            role_name=role.name,
            assigned_by=coerced_assigned_by,
            assigned_at=_ensure_utc(assignment.assigned_at),
        )

    try:
        if session is not None:
            return _assign(session)
        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                return _assign(standalone_session)
    except AuthorizationServiceError:
        raise
    except IntegrityError as exc:
        if matches_unique_constraint(
            exc,
            'uq_user_roles_user_id_role_id',
            sqlite_target='user_roles.user_id, user_roles.role_id',
        ):
            raise RoleAlreadyAssignedError(
                f"User already has role '{normalized_role}' assigned."
            ) from exc
        logger.error(
            "Role assignment failed due to a database constraint (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthorizationPersistenceError(
            "Could not assign role due to a database constraint."
        ) from exc
    except SQLAlchemyError as exc:
        logger.error(
            "Role assignment failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthorizationPersistenceError(
            "Could not assign role due to a database error."
        ) from exc


def revoke_role_from_user(
    user_id: uuid.UUID | str,
    role_name: str,
    *,
    session: Session | None = None,
) -> RoleRevocationResult:
    """
    Revoke `role_name` from `user_id` without modifying other roles or sessions.

    Follows strict lock order `User -> Role -> UserRole`, raises
    `RoleNotAssignedError` if the assignment does not exist, deletes the
    `UserRole` row, and preserves caller-owned sessions without committing or
    closing them.
    """
    _validate_session_arg(session)
    coerced_user_id = _coerce_user_uuid(user_id)
    normalized_role = _normalize_role_name(role_name)

    def _revoke(active_session: Session) -> RoleRevocationResult:
        user = active_session.execute(
            select(User).where(User.id == coerced_user_id).with_for_update()
        ).scalar_one_or_none()
        if user is None:
            raise AuthorizationUserNotFoundError("Target user account was not found.")

        role = active_session.execute(
            select(Role).where(func.lower(Role.name) == normalized_role)
        ).scalar_one_or_none()
        if role is None:
            raise RoleNotFoundError(f"Role '{normalized_role}' does not exist.")

        assignment = active_session.execute(
            select(UserRole)
            .where(UserRole.user_id == user.id, UserRole.role_id == role.id)
            .with_for_update()
        ).scalar_one_or_none()
        if assignment is None:
            raise RoleNotAssignedError(
                f"User does not have role '{role.name}' assigned."
            )

        active_session.delete(assignment)
        active_session.flush()

        return RoleRevocationResult(
            user_id=user.id,
            role_id=role.id,
            role_name=role.name,
            revoked=True,
        )

    try:
        if session is not None:
            return _revoke(session)
        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                return _revoke(standalone_session)
    except AuthorizationServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Role revocation failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthorizationPersistenceError(
            "Could not revoke role due to a database error."
        ) from exc
