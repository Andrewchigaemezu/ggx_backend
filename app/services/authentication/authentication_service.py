"""
Authentication service orchestration for GGX Backend.

Implements the complete GGX authentication lifecycle using dedicated SQLAlchemy
sessions, Werkzeug scrypt password hashing, hashed single-use action tokens,
PostgreSQL-backed JWT session rotation/revocation, and post-commit email
dispatch:
- `register_user`
- `login_user`
- `logout_user`
- `logout_all_sessions`
- `refresh_user_tokens`
- `request_email_verification`
- `verify_email`
- `request_password_reset`
- `confirm_password_reset`
- `change_password`
- `get_authenticated_user_profile`
"""
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hmac
import logging
import uuid
from flask import current_app
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.extensions import db
from app.models.role import Role, SystemRole
from app.models.token_blocklist import TokenType
from app.models.user import AccountStatus, User
from app.models.user_action_token import UserActionTokenPurpose
from app.models.user_role import UserRole
from app.services.authentication.action_token_service import (
    ActionTokenError,
    ActionTokenPersistenceError,
    ActionTokenValidationError,
    ConsumedActionTokenError,
    ExpiredActionTokenError,
    InvalidActionTokenError,
    consume_action_token,
    get_latest_action_token_created_at,
    issue_action_token,
    lookup_action_token_user_id,
)
from app.services.authentication.db_errors import matches_unique_constraint
from app.services.authentication.password_service import hash_password, verify_password
from app.services.authentication.token_service import (
    InactiveUserTokenError,
    SessionInvalidatedError,
    TokenAlreadyRevokedError,
    TokenExpiredError,
    TokenRevocationError,
    TokenServiceError,
    TokenUserNotFoundError,
    coerce_utc_datetime,
    coerce_uuid,
    issue_token_pair,
    normalize_jti,
    normalize_token_type,
    revoke_token,
    revoke_user_tokens,
    rotate_refresh_token,
    validate_token_version,
)
from app.services.audit_logging import (
    AuditLoggingServiceError,
    record_audit_event,
)
from app.services.email.email_service import (
    EmailMessage,
    EmailServiceError,
    InvalidEmailMessageError,
)
from app.services.email.password_reset_email import (
    PasswordResetEmailConfigError,
    build_password_reset_email,
)
from app.services.email.verification_email import (
    VerificationEmailConfigError,
    build_verification_email,
)

logger = logging.getLogger(__name__)

_MAX_EMAIL_DB_LENGTH = 255
_MAX_USERNAME_LENGTH = 50
_MAX_PROFILE_NAME_LENGTH = 100
_MIN_PASSWORD_LENGTH = 8
_EMAIL_VERIFICATION_RESEND_COOLDOWN = timedelta(seconds=60)


class VerificationEmailStatus:
    """Possible post-commit email dispatch outcomes."""
    ACCEPTED = 'accepted'
    NOT_CONFIGURED = 'not_configured'
    FAILED = 'failed'
    SKIPPED = 'skipped'


class AuthenticationServiceError(RuntimeError):
    """Base exception for authentication service errors."""


class AuthenticationPersistenceError(AuthenticationServiceError):
    """Raised when an authentication database operation fails unexpectedly."""


class AuthenticationUserNotFoundError(AuthenticationServiceError):
    """Raised when a target authenticated user record does not exist."""


class RegistrationValidationError(AuthenticationServiceError, ValueError):
    """Raised when registration input validation fails."""


class DuplicateEmailError(AuthenticationServiceError):
    """Raised when an account already exists with the supplied email address."""


class DuplicateUsernameError(AuthenticationServiceError):
    """Raised when an account already exists with the supplied username."""


class MissingSystemRoleError(AuthenticationServiceError):
    """Raised when a required seeded RBAC system role is missing in the database."""


class LoginValidationError(AuthenticationServiceError, ValueError):
    """Raised when login input validation fails."""


class InvalidCredentialsError(AuthenticationServiceError):
    """Raised when email or password authentication fails."""


class EmailNotVerifiedError(AuthenticationServiceError):
    """Raised when an unverified account attempts to log in."""


class InactiveAccountError(AuthenticationServiceError):
    """Raised when a suspended or deactivated account attempts an active-only workflow."""

    def __init__(self, message: str, *, account_status: str | None = None) -> None:
        super().__init__(message)
        self.account_status = account_status


class LoginTokenIssuanceError(AuthenticationServiceError):
    """Raised when login verification succeeds but session JWTs fail to issue."""


class LogoutValidationError(AuthenticationServiceError, ValueError):
    """Raised when logout token parameters are invalid."""


class SessionAlreadyRevokedError(AuthenticationServiceError):
    """Raised when attempting to use or revoke a token that is already revoked."""


class LogoutTokenRevocationError(AuthenticationServiceError):
    """Raised when persisting a logout or session-invalidation revocation fails."""


class RefreshValidationError(AuthenticationServiceError, ValueError):
    """Raised when refresh-token input parameters are invalid."""


class ExpiredRefreshTokenError(AuthenticationServiceError):
    """Raised when the presented refresh token has expired."""


class RefreshSessionInvalidatedError(AuthenticationServiceError):
    """Raised when the presented refresh session is no longer valid."""


class RefreshTokenRotationError(AuthenticationServiceError):
    """Raised when refresh-token rotation fails unexpectedly."""


class EmailVerificationValidationError(AuthenticationServiceError, ValueError):
    """Raised when email verification inputs are invalid."""


class InvalidVerificationTokenError(AuthenticationServiceError):
    """Raised when an email verification token is unrecognized or invalid."""


class ExpiredVerificationTokenError(AuthenticationServiceError):
    """Raised when an email verification token has expired."""


class ConsumedVerificationTokenError(AuthenticationServiceError):
    """Raised when an email verification token has already been used or superseded."""


class EmailAlreadyVerifiedError(AuthenticationServiceError):
    """Raised when attempting to verify an already-verified email address."""


class PasswordResetValidationError(AuthenticationServiceError, ValueError):
    """Raised when password reset input parameters are invalid."""


class InvalidPasswordResetTokenError(AuthenticationServiceError):
    """Raised when a password reset token is unrecognized or invalid."""


class ExpiredPasswordResetTokenError(AuthenticationServiceError):
    """Raised when a password reset token has expired."""


class ConsumedPasswordResetTokenError(AuthenticationServiceError):
    """Raised when a password reset token has already been used or superseded."""


class PasswordChangeValidationError(AuthenticationServiceError, ValueError):
    """Raised when password change input parameters fail validation."""


@dataclass(frozen=True, slots=True)
class RegistrationResult:
    """Safe snapshot returned after successful user registration (never contains JWTs)."""
    user_id: uuid.UUID
    email: str
    username: str
    first_name: str
    last_name: str
    role: str
    email_verified: bool
    verification_email_status: str


@dataclass(frozen=True, slots=True)
class LoginResult:
    """Safe snapshot returned after successful user login."""
    user_id: uuid.UUID
    email: str
    username: str
    first_name: str
    last_name: str
    roles: tuple[str, ...]
    email_verified: bool
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class LogoutResult:
    """Safe snapshot returned after revoking a single presented JWT."""
    user_id: uuid.UUID
    token_type: str
    revoked_at: datetime


@dataclass(frozen=True, slots=True)
class LogoutAllResult:
    """Safe snapshot returned after invalidating all sessions for a user."""
    user_id: uuid.UUID
    sessions_invalidated: bool
    invalidated_at: datetime


@dataclass(frozen=True, slots=True)
class RefreshResult:
    """Safe snapshot returned after rotating a refresh JWT."""
    user_id: uuid.UUID
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class EmailVerificationRequestResult:
    """Non-enumerating outcome returned for a verification email resend request."""
    accepted: bool
    delivery_status: str


@dataclass(frozen=True, slots=True)
class VerifyEmailResult:
    """Safe snapshot returned after confirming a user's email address."""
    user_id: uuid.UUID
    email: str
    email_verified: bool
    email_verified_at: datetime


@dataclass(frozen=True, slots=True)
class PasswordResetRequestResult:
    """Non-enumerating outcome returned for a password reset request."""
    accepted: bool
    delivery_status: str


@dataclass(frozen=True, slots=True)
class PasswordResetResult:
    """Safe snapshot returned after completing a password reset."""
    user_id: uuid.UUID
    password_reset: bool
    sessions_invalidated: bool


@dataclass(frozen=True, slots=True)
class PasswordChangeResult:
    """Safe snapshot returned after changing an authenticated user's password."""
    user_id: uuid.UUID
    password_changed: bool
    sessions_invalidated: bool
    reauthentication_required: bool


@dataclass(frozen=True, slots=True)
class UserProfileResult:
    """Safe authenticated profile snapshot returned for /api/auth/me."""
    user_id: uuid.UUID
    email: str
    username: str
    first_name: str
    last_name: str
    email_verified: bool
    account_status: str
    roles: tuple[str, ...]


def _validate_email(
    email: str,
    exc_cls: type[AuthenticationServiceError] = RegistrationValidationError,
) -> str:
    """Normalize and validate email according to User and EmailMessage rules."""
    if not isinstance(email, str):
        raise exc_cls("Email must be a string.")
    normalized = email.strip().lower()
    if not normalized or len(normalized) > _MAX_EMAIL_DB_LENGTH:
        raise exc_cls(
            f"Email must be a non-empty string of at most {_MAX_EMAIL_DB_LENGTH} characters."
        )
    try:
        EmailMessage(to=normalized, subject="Email validation", text_body="placeholder")
    except InvalidEmailMessageError as exc:
        raise exc_cls("Email address is invalid.") from exc
    return normalized


def _validate_username(username: str) -> str:
    """Trim whitespace, preserve capitalization, and enforce length constraints."""
    if not isinstance(username, str):
        raise RegistrationValidationError("Username must be a string.")
    normalized = username.strip()
    if not normalized or len(normalized) > _MAX_USERNAME_LENGTH:
        raise RegistrationValidationError(
            f"Username must be a non-empty string of at most {_MAX_USERNAME_LENGTH} characters."
        )
    return normalized


def _validate_profile_name(value: str, field_name: str) -> str:
    """Trim and enforce length constraints on user profile name fields."""
    if not isinstance(value, str):
        raise RegistrationValidationError(f"{field_name} must be a string.")
    normalized = value.strip()
    if not normalized or len(normalized) > _MAX_PROFILE_NAME_LENGTH:
        raise RegistrationValidationError(
            f"{field_name} must be a non-empty string of at most {_MAX_PROFILE_NAME_LENGTH} characters."
        )
    return normalized


def _validate_new_password(
    password: str,
    exc_cls: type[AuthenticationServiceError],
    *,
    field_label: str = "Password",
) -> str:
    """Enforce GGX password policy: >= 8 chars, non-whitespace-only, allowing long passphrases."""
    if not isinstance(password, str):
        raise exc_cls(f"{field_label} must be a string.")
    if not password or not password.strip():
        raise exc_cls(f"{field_label} cannot be empty or whitespace-only.")
    if len(password) < _MIN_PASSWORD_LENGTH:
        raise exc_cls(
            f"{field_label} must be at least {_MIN_PASSWORD_LENGTH} characters long."
        )
    return password


def _validate_raw_action_token_input(
    raw_token: str,
    exc_cls: type[AuthenticationServiceError],
) -> str:
    """Validate an incoming raw action token before hashing and DB lookup."""
    if not isinstance(raw_token, str):
        raise exc_cls("Token must be a string.")
    if not raw_token or not raw_token.strip() or raw_token != raw_token.strip():
        raise exc_cls("Token must be a non-empty string without surrounding whitespace.")
    return raw_token


def _read_positive_ttl(config_key: str) -> timedelta:
    """Read and validate a positive timedelta configuration value."""
    ttl = current_app.config.get(config_key)
    if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
        raise AuthenticationServiceError(
            f"{config_key} configuration is missing or invalid."
        )
    return ttl


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _raise_translated_integrity_error(exc: IntegrityError) -> None:
    """Translate user uniqueness constraint violations into domain exceptions."""
    if matches_unique_constraint(exc, 'uq_users_email_lower', sqlite_target='email'):
        raise DuplicateEmailError(
            "An account with this email address already exists."
        ) from exc
    if matches_unique_constraint(exc, 'uq_users_username_lower', sqlite_target='username'):
        raise DuplicateUsernameError(
            "An account with this username already exists."
        ) from exc
    raise AuthenticationPersistenceError(
        "Registration failed due to a database constraint."
    ) from exc


def _dispatch_auth_email(
    *,
    recipient_email: str,
    raw_token: str,
    user_id: uuid.UUID,
    email_label: str,
    message_builder: Callable[[str, str], EmailMessage],
    config_error_cls: type[EmailServiceError],
) -> str:
    """
    Build and submit a transactional authentication email after commit.
    Never rolls back database mutations or raises email-delivery errors outward.
    """
    email_service = current_app.extensions.get('ggx_email_service')
    if email_service is None:
        logger.warning(
            "%s email not sent because ggx_email_service is not configured (user_id=%s).",
            email_label,
            user_id,
        )
        return VerificationEmailStatus.NOT_CONFIGURED

    try:
        message = message_builder(recipient_email, raw_token)
        email_service.send_email(message)
        return VerificationEmailStatus.ACCEPTED
    except config_error_cls as exc:
        logger.warning(
            "%s email skipped due to missing configuration (user_id=%s, error=%s).",
            email_label,
            user_id,
            type(exc).__name__,
        )
        return VerificationEmailStatus.NOT_CONFIGURED
    except EmailServiceError as exc:
        logger.error(
            "%s email submission failed after commit (user_id=%s, error=%s, retryable=%s).",
            email_label,
            user_id,
            type(exc).__name__,
            getattr(exc, 'retryable', False),
        )
        return VerificationEmailStatus.FAILED
    except Exception as exc:
        logger.error(
            "Unexpected failure sending %s email after commit (user_id=%s, error=%s).",
            email_label.lower(),
            user_id,
            type(exc).__name__,
        )
        return VerificationEmailStatus.FAILED


def _record_failed_login_audit(failure_reason: str) -> None:
    """
    Persist a privacy-preserving failed login audit event in an isolated
    transaction without letting audit persistence failures mask auth errors.
    """
    try:
        record_audit_event(
            'auth.login_failed',
            actor_user_id=None,
            resource_type='user',
            resource_id=None,
            description="Authentication attempt failed.",
            metadata={'reason': failure_reason},
        )
    except Exception as exc:
        logger.warning(
            "Failed to record auth.login_failed audit event (reason=%s, error=%s).",
            failure_reason,
            type(exc).__name__,
        )


def _record_password_recovery_requested_audit() -> None:
    """
    Persist a non-enumerating password recovery request audit event after the
    recovery workflow completes without altering generic response behavior.
    """
    try:
        record_audit_event(
            'auth.password_recovery_requested',
            actor_user_id=None,
            resource_type='user',
            resource_id=None,
            description="Password recovery request processed.",
        )
    except Exception as exc:
        logger.warning(
            "Failed to record auth.password_recovery_requested audit event (error=%s).",
            type(exc).__name__,
        )


def register_user(
    email: str,
    username: str,
    password: str,
    first_name: str,
    last_name: str,
) -> RegistrationResult:
    """
    Register a new active, email-unverified Buyer account.

    Validates inputs against the GGX password policy, hashes the password, and
    persists the User, Buyer UserRole, and hashed email-verification action token
    atomically. Dispatches the verification email post-commit without issuing
    session JWTs.
    """
    normalized_email = _validate_email(email)
    normalized_username = _validate_username(username)
    normalized_first_name = _validate_profile_name(first_name, 'first_name')
    normalized_last_name = _validate_profile_name(last_name, 'last_name')
    validated_password = _validate_new_password(password, RegistrationValidationError)

    try:
        password_hash = hash_password(validated_password)
    except (TypeError, ValueError) as exc:
        raise RegistrationValidationError(str(exc)) from exc

    ttl = _read_positive_ttl('EMAIL_VERIFICATION_TOKEN_TTL')

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                buyer_role = session.execute(
                    select(Role).where(func.lower(Role.name) == SystemRole.BUYER)
                ).scalar_one_or_none()
                if buyer_role is None:
                    raise MissingSystemRoleError(
                        f"Required system role '{SystemRole.BUYER}' is not seeded in the database."
                    )

                user = User(
                    email=normalized_email,
                    username=normalized_username,
                    password_hash=password_hash,
                    first_name=normalized_first_name,
                    last_name=normalized_last_name,
                    account_status=AccountStatus.ACTIVE,
                    email_verified_at=None,
                    token_version=0,
                )
                session.add(user)
                session.flush()

                user_role = UserRole(
                    user_id=user.id,
                    role_id=buyer_role.id,
                    assigned_by=None,
                )
                session.add(user_role)

                action_token = issue_action_token(
                    user.id,
                    UserActionTokenPurpose.EMAIL_VERIFICATION,
                    ttl,
                    session=session,
                    invalidate_existing=False,
                )
    except IntegrityError as exc:
        _raise_translated_integrity_error(exc)
    except AuthenticationServiceError:
        raise
    except (SQLAlchemyError, ActionTokenError) as exc:
        logger.error("User registration failed due to a database error (error=%s).", type(exc).__name__)
        raise AuthenticationPersistenceError(
            "Could not register user account due to a database error."
        ) from exc

    verification_email_status = _dispatch_auth_email(
        recipient_email=user.email,
        raw_token=action_token.raw_token,
        user_id=user.id,
        email_label="Verification",
        message_builder=build_verification_email,
        config_error_cls=VerificationEmailConfigError,
    )

    return RegistrationResult(
        user_id=user.id,
        email=user.email,
        username=user.username,
        first_name=user.first_name,
        last_name=user.last_name,
        role=SystemRole.BUYER,
        email_verified=False,
        verification_email_status=verification_email_status,
    )


def login_user(identifier: str, password: str) -> LoginResult:
    """
    Authenticate an active, email-verified user by email address and password.

    Verifies credentials in an isolated read session outside database write
    locks, then acquires a FOR UPDATE row lock in a dedicated write transaction
    to confirm account status, verified-email state, and password-hash currency,
    load assigned roles, and update `last_login_at` before issuing JWTs.
    """
    normalized_email = _validate_email(identifier, exc_cls=LoginValidationError)

    if not isinstance(password, str):
        raise LoginValidationError("Password must be a string.")
    if not password or not password.strip():
        raise LoginValidationError("Password cannot be empty or whitespace-only.")

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            candidate = read_session.execute(
                select(User).where(func.lower(User.email) == normalized_email)
            ).scalar_one_or_none()
    except SQLAlchemyError as exc:
        logger.error("Login lookup failed due to a database error (error=%s).", type(exc).__name__)
        raise AuthenticationPersistenceError(
            "Could not process sign-in due to a database error."
        ) from exc

    if candidate is None or not verify_password(password, candidate.password_hash):
        _record_failed_login_audit('invalid_credentials')
        raise InvalidCredentialsError("Invalid email or password.")

    user_id = candidate.id
    verified_password_hash = candidate.password_hash

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.execute(
                    select(User).where(User.id == user_id).with_for_update()
                ).scalar_one_or_none()
                if user is None:
                    _record_failed_login_audit('invalid_credentials')
                    raise InvalidCredentialsError("Invalid email or password.")

                if not hmac.compare_digest(user.password_hash, verified_password_hash):
                    _record_failed_login_audit('invalid_credentials')
                    raise InvalidCredentialsError("Invalid email or password.")

                if user.account_status != AccountStatus.ACTIVE:
                    failure_reason = {
                        AccountStatus.SUSPENDED: 'account_suspended',
                        AccountStatus.DEACTIVATED: 'account_deactivated',
                    }.get(user.account_status, 'account_inactive')
                    _record_failed_login_audit(failure_reason)
                    raise InactiveAccountError(
                        "Account is not active and cannot sign in.",
                        account_status=user.account_status,
                    )

                if user.email_verified_at is None:
                    _record_failed_login_audit('email_not_verified')
                    raise EmailNotVerifiedError(
                        "Email address must be verified before signing in."
                    )

                role_names = session.execute(
                    select(Role.name)
                    .join(UserRole, UserRole.role_id == Role.id)
                    .where(UserRole.user_id == user.id)
                ).scalars().all()
                sorted_roles = tuple(sorted(role_names))

                try:
                    authoritative_token_version = validate_token_version(
                        user.token_version, user.id
                    )
                    user.last_login_at = datetime.now(timezone.utc)
                    session.flush()
                    tokens = issue_token_pair(user.id, authoritative_token_version)
                except Exception as exc:
                    logger.error(
                        "Session token issuance failed during login transaction (user_id=%s, error=%s).",
                        user.id,
                        type(exc).__name__,
                    )
                    raise LoginTokenIssuanceError(
                        "Authentication succeeded, but session tokens could not be issued."
                    ) from exc

                record_audit_event(
                    'auth.login_succeeded',
                    actor_user_id=user.id,
                    resource_type='user',
                    resource_id=str(user.id),
                    description="User signed in successfully.",
                    metadata={'roles': list(sorted_roles)},
                    session=session,
                )
    except AuthenticationServiceError:
        raise
    except (SQLAlchemyError, AuditLoggingServiceError) as exc:
        logger.error("Login transaction failed due to a database error (user_id=%s, error=%s).", user_id, type(exc).__name__)
        raise AuthenticationPersistenceError(
            "Could not complete sign-in due to a database error."
        ) from exc

    return LoginResult(
        user_id=user.id,
        email=user.email,
        username=user.username,
        first_name=user.first_name,
        last_name=user.last_name,
        roles=sorted_roles,
        email_verified=True,
        access_token=tokens['access_token'],
        refresh_token=tokens['refresh_token'],
    )


def logout_user(
    user_id: uuid.UUID | str,
    jti: str,
    token_type: str,
    expires_at: datetime | int | float,
) -> LogoutResult:
    """
    Revoke a single presented access or refresh JWT for logout and record the
    audit event inside the same atomic database transaction.
    """
    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                entry = revoke_token(
                    jti=jti,
                    token_type=token_type,
                    user_id=user_id,
                    expires_at=expires_at,
                    reason="logout",
                    session=session,
                )
                record_audit_event(
                    'auth.logout',
                    actor_user_id=entry.user_id,
                    resource_type='user',
                    resource_id=str(entry.user_id),
                    description="User logged out of current session.",
                    metadata={
                        'token_type': entry.token_type,
                        'scope': 'single_token',
                    },
                    session=session,
                )
    except (TypeError, ValueError) as exc:
        raise LogoutValidationError("Invalid logout token parameters.") from exc
    except TokenAlreadyRevokedError as exc:
        raise SessionAlreadyRevokedError(
            "Session token has already been revoked."
        ) from exc
    except (TokenRevocationError, AuditLoggingServiceError, SQLAlchemyError) as exc:
        logger.error(
            "Logout token revocation failed (error=%s).",
            type(exc).__name__,
        )
        raise LogoutTokenRevocationError(
            "Could not revoke session token."
        ) from exc

    return LogoutResult(
        user_id=entry.user_id,
        token_type=entry.token_type,
        revoked_at=entry.revoked_at,
    )


def logout_all_sessions(user_id: uuid.UUID | str) -> LogoutAllResult:
    """Invalidate every active access and refresh session for a user."""
    try:
        coerced_user_id = coerce_uuid(user_id)
    except (TypeError, ValueError) as exc:
        raise LogoutValidationError("Invalid user identifier for logout.") from exc

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                revoke_user_tokens(coerced_user_id, reason="logout_all", session=session)
                record_audit_event(
                    'auth.logout',
                    actor_user_id=coerced_user_id,
                    resource_type='user',
                    resource_id=str(coerced_user_id),
                    description="User invalidated all active sessions.",
                    metadata={'scope': 'all_sessions'},
                    session=session,
                )
    except TokenUserNotFoundError as exc:
        raise AuthenticationUserNotFoundError(
            "User account was not found."
        ) from exc
    except (TokenRevocationError, TokenServiceError, AuditLoggingServiceError, SQLAlchemyError) as exc:
        logger.error(
            "Logout-all session invalidation failed (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise LogoutTokenRevocationError(
            "Could not invalidate active sessions."
        ) from exc

    return LogoutAllResult(
        user_id=coerced_user_id,
        sessions_invalidated=True,
        invalidated_at=datetime.now(timezone.utc),
    )


def refresh_user_tokens(
    user_id: uuid.UUID | str,
    jti: str,
    token_type: str,
    expires_at: datetime | int | float,
    token_version: int,
) -> RefreshResult:
    """
    Validate refresh-token claims and rotate a user's refresh session atomically.
    """
    try:
        coerced_user_id = coerce_uuid(user_id)
        normalized_jti = normalize_jti(jti)
        normalized_token_type = normalize_token_type(token_type)
        normalized_expires_at = coerce_utc_datetime(expires_at)
        normalized_token_version = validate_token_version(
            token_version, coerced_user_id
        )
    except (TypeError, ValueError, OverflowError, OSError, TokenServiceError) as exc:
        raise RefreshValidationError("Invalid refresh token parameters.") from exc

    if normalized_token_type != TokenType.REFRESH:
        raise RefreshValidationError("Token must be a refresh token.")

    if normalized_expires_at <= datetime.now(timezone.utc):
        raise ExpiredRefreshTokenError("Refresh token has expired.")

    user_reference = User(id=coerced_user_id)

    try:
        tokens = rotate_refresh_token(
            current_user=user_reference,
            old_jti=normalized_jti,
            old_expires_at=normalized_expires_at,
            token_version=normalized_token_version,
            reason="refresh_rotation",
        )
    except TokenExpiredError as exc:
        raise ExpiredRefreshTokenError("Refresh token has expired.") from exc
    except InactiveUserTokenError as exc:
        logger.warning(
            "Refresh blocked because account is not active (user_id=%s).",
            coerced_user_id,
        )
        raise InactiveAccountError(
            "Account is not active and cannot refresh session."
        ) from exc
    except TokenAlreadyRevokedError as exc:
        logger.warning(
            "Refresh rejected because refresh token has already been revoked (user_id=%s).",
            coerced_user_id,
        )
        raise SessionAlreadyRevokedError(
            "Refresh token has already been revoked."
        ) from exc
    except (SessionInvalidatedError, TokenUserNotFoundError) as exc:
        logger.warning(
            "Refresh rejected because user session is no longer valid (user_id=%s).",
            coerced_user_id,
        )
        raise RefreshSessionInvalidatedError(
            "Refresh session has been invalidated."
        ) from exc
    except TokenRevocationError as exc:
        logger.error(
            "Refresh token rotation failed during revocation (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise RefreshTokenRotationError(
            "Could not rotate refresh token."
        ) from exc
    except TokenServiceError as exc:
        logger.error(
            "Refresh token rotation failed in token service (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise RefreshTokenRotationError(
            "Could not rotate refresh token."
        ) from exc
    except Exception as exc:
        logger.error(
            "Unexpected failure rotating refresh token (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise RefreshTokenRotationError(
            "Could not rotate refresh token."
        ) from exc

    return RefreshResult(
        user_id=coerced_user_id,
        access_token=tokens["access_token"],
        refresh_token=tokens["refresh_token"],
    )


def request_email_verification(email: str) -> EmailVerificationRequestResult:
    """
    Request a new email verification link for an unverified, active account.

    Enforces a 60-second resend cooldown, supersedes prior unused verification
    tokens inside the transaction, commits before sending email, and returns a
    generic non-enumerating result for unknown, verified, or ineligible emails.
    """
    normalized_email = _validate_email(email, exc_cls=EmailVerificationValidationError)
    ttl = _read_positive_ttl('EMAIL_VERIFICATION_TOKEN_TTL')

    target_user_id: uuid.UUID | None = None
    target_email: str | None = None
    generated_token = None

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.execute(
                    select(User)
                    .where(func.lower(User.email) == normalized_email)
                    .with_for_update()
                ).scalar_one_or_none()

                if (
                    user is not None
                    and user.account_status == AccountStatus.ACTIVE
                    and user.email_verified_at is None
                ):
                    latest_created_at = get_latest_action_token_created_at(
                        user.id,
                        UserActionTokenPurpose.EMAIL_VERIFICATION,
                        session=session,
                    )
                    now = datetime.now(timezone.utc)
                    if (
                        latest_created_at is not None
                        and (now - latest_created_at) < _EMAIL_VERIFICATION_RESEND_COOLDOWN
                    ):
                        return EmailVerificationRequestResult(
                            accepted=True,
                            delivery_status=VerificationEmailStatus.SKIPPED,
                        )

                    generated_token = issue_action_token(
                        user.id,
                        UserActionTokenPurpose.EMAIL_VERIFICATION,
                        ttl,
                        session=session,
                        invalidate_existing=True,
                    )
                    target_user_id = user.id
                    target_email = user.email
    except AuthenticationServiceError:
        raise
    except (SQLAlchemyError, ActionTokenError) as exc:
        logger.error(
            "Verification resend failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not process verification request due to a database error."
        ) from exc

    if generated_token is None or target_user_id is None or target_email is None:
        return EmailVerificationRequestResult(
            accepted=True,
            delivery_status=VerificationEmailStatus.SKIPPED,
        )

    delivery_status = _dispatch_auth_email(
        recipient_email=target_email,
        raw_token=generated_token.raw_token,
        user_id=target_user_id,
        email_label="Verification",
        message_builder=build_verification_email,
        config_error_cls=VerificationEmailConfigError,
    )
    return EmailVerificationRequestResult(
        accepted=True,
        delivery_status=delivery_status,
    )


def verify_email(raw_token: str) -> VerifyEmailResult:
    """
    Validate and atomically consume an email verification token, marking the
    user's email as verified without issuing session JWTs.
    """
    validated_token = _validate_raw_action_token_input(
        raw_token, EmailVerificationValidationError
    )

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                owner_user_id = lookup_action_token_user_id(
                    validated_token,
                    UserActionTokenPurpose.EMAIL_VERIFICATION,
                    session=session,
                )
                if owner_user_id is None:
                    raise InvalidVerificationTokenError(
                        "Email verification token is invalid."
                    )

                user = session.execute(
                    select(User)
                    .where(User.id == owner_user_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if user is None:
                    raise InvalidVerificationTokenError(
                        "Email verification token is invalid."
                    )

                consumed = consume_action_token(
                    validated_token,
                    UserActionTokenPurpose.EMAIL_VERIFICATION,
                    session=session,
                    expected_user_id=user.id,
                )
                if consumed.user_id != user.id:
                    raise InvalidVerificationTokenError(
                        "Email verification token is invalid."
                    )

                if user.account_status != AccountStatus.ACTIVE:
                    raise InactiveAccountError(
                        "Account is not active and cannot verify email.",
                        account_status=user.account_status,
                    )

                if user.email_verified_at is not None:
                    raise EmailAlreadyVerifiedError(
                        "Email address has already been verified."
                    )

                user.email_verified_at = consumed.consumed_at
                session.flush()
    except ActionTokenValidationError as exc:
        raise EmailVerificationValidationError("Invalid verification token.") from exc
    except InvalidActionTokenError as exc:
        raise InvalidVerificationTokenError("Email verification token is invalid.") from exc
    except ExpiredActionTokenError as exc:
        raise ExpiredVerificationTokenError("Email verification token has expired.") from exc
    except ConsumedActionTokenError as exc:
        raise ConsumedVerificationTokenError(
            "Email verification token has already been used."
        ) from exc
    except AuthenticationServiceError:
        raise
    except (SQLAlchemyError, ActionTokenPersistenceError) as exc:
        logger.error(
            "Email verification failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not verify email address due to a database error."
        ) from exc

    return VerifyEmailResult(
        user_id=user.id,
        email=user.email,
        email_verified=True,
        email_verified_at=_ensure_utc(user.email_verified_at),
    )


def request_password_reset(email: str) -> PasswordResetRequestResult:
    """
    Issue a password reset token and send a reset email for an active account.

    Supersedes prior unused password-reset tokens in the transaction, commits
    before email delivery, and returns the same generic outcome regardless of
    account existence or eligibility.
    """
    normalized_email = _validate_email(email, exc_cls=PasswordResetValidationError)
    ttl = _read_positive_ttl('PASSWORD_RESET_TOKEN_TTL')

    target_user_id: uuid.UUID | None = None
    target_email: str | None = None
    generated_token = None

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.execute(
                    select(User)
                    .where(func.lower(User.email) == normalized_email)
                    .with_for_update()
                ).scalar_one_or_none()

                if user is not None and user.account_status == AccountStatus.ACTIVE:
                    generated_token = issue_action_token(
                        user.id,
                        UserActionTokenPurpose.PASSWORD_RESET,
                        ttl,
                        session=session,
                        invalidate_existing=True,
                    )
                    target_user_id = user.id
                    target_email = user.email
    except AuthenticationServiceError:
        raise
    except (SQLAlchemyError, ActionTokenError) as exc:
        logger.error(
            "Password reset request failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not process password reset request due to a database error."
        ) from exc

    if generated_token is None or target_user_id is None or target_email is None:
        _record_password_recovery_requested_audit()
        return PasswordResetRequestResult(
            accepted=True,
            delivery_status=VerificationEmailStatus.SKIPPED,
        )

    delivery_status = _dispatch_auth_email(
        recipient_email=target_email,
        raw_token=generated_token.raw_token,
        user_id=target_user_id,
        email_label="Password reset",
        message_builder=build_password_reset_email,
        config_error_cls=PasswordResetEmailConfigError,
    )
    _record_password_recovery_requested_audit()
    return PasswordResetRequestResult(
        accepted=True,
        delivery_status=delivery_status,
    )


def confirm_password_reset(raw_token: str, new_password: str) -> PasswordResetResult:
    """
    Validate password policy, atomically consume the password-reset token,
    update the password hash, and invalidate all active user sessions in one
    transaction.
    """
    validated_token = _validate_raw_action_token_input(
        raw_token, PasswordResetValidationError
    )
    validated_password = _validate_new_password(
        new_password,
        PasswordResetValidationError,
        field_label="New password",
    )

    try:
        new_password_hash = hash_password(validated_password)
    except (TypeError, ValueError) as exc:
        raise PasswordResetValidationError(str(exc)) from exc

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                owner_user_id = lookup_action_token_user_id(
                    validated_token,
                    UserActionTokenPurpose.PASSWORD_RESET,
                    session=session,
                )
                if owner_user_id is None:
                    raise InvalidPasswordResetTokenError(
                        "Password reset token is invalid."
                    )

                user = session.execute(
                    select(User)
                    .where(User.id == owner_user_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if user is None:
                    raise InvalidPasswordResetTokenError(
                        "Password reset token is invalid."
                    )

                consumed = consume_action_token(
                    validated_token,
                    UserActionTokenPurpose.PASSWORD_RESET,
                    session=session,
                    expected_user_id=user.id,
                )
                if consumed.user_id != user.id:
                    raise InvalidPasswordResetTokenError(
                        "Password reset token is invalid."
                    )

                if user.account_status != AccountStatus.ACTIVE:
                    raise InactiveAccountError(
                        "Account is not active and cannot reset its password.",
                        account_status=user.account_status,
                    )

                user.password_hash = new_password_hash
                revoke_user_tokens(user.id, reason="password_reset", session=session)
                record_audit_event(
                    'auth.password_recovery_completed',
                    actor_user_id=user.id,
                    resource_type='user',
                    resource_id=str(user.id),
                    description="User completed password recovery and invalidated active sessions.",
                    metadata={'sessions_invalidated': True},
                    session=session,
                )
    except ActionTokenValidationError as exc:
        raise PasswordResetValidationError("Invalid password reset token.") from exc
    except InvalidActionTokenError as exc:
        raise InvalidPasswordResetTokenError("Password reset token is invalid.") from exc
    except ExpiredActionTokenError as exc:
        raise ExpiredPasswordResetTokenError("Password reset token has expired.") from exc
    except ConsumedActionTokenError as exc:
        raise ConsumedPasswordResetTokenError(
            "Password reset token has already been used."
        ) from exc
    except AuthenticationServiceError:
        raise
    except (
        SQLAlchemyError,
        ActionTokenPersistenceError,
        TokenServiceError,
        AuditLoggingServiceError,
    ) as exc:
        logger.error(
            "Password reset confirmation failed due to a database error (error=%s).",
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not reset password due to a database error."
        ) from exc

    return PasswordResetResult(
        user_id=user.id,
        password_reset=True,
        sessions_invalidated=True,
    )


def change_password(
    user_id: uuid.UUID | str,
    current_password: str,
    new_password: str,
) -> PasswordChangeResult:
    """
    Change an authenticated active user's password and invalidate all existing
    sessions atomically so the user must re-authenticate.

    Performs expensive scrypt verification and hashing outside database write
    locks, then acquires a `FOR UPDATE` lock to verify account status and
    password-hash currency before applying the update and incrementing
    `token_version` in one transaction.
    """
    try:
        coerced_user_id = coerce_uuid(user_id)
    except (TypeError, ValueError) as exc:
        raise PasswordChangeValidationError("Invalid user identifier.") from exc

    if not isinstance(current_password, str):
        raise PasswordChangeValidationError("Current password must be a string.")
    if not current_password or not current_password.strip():
        raise PasswordChangeValidationError(
            "Current password cannot be empty or whitespace-only."
        )

    validated_new_password = _validate_new_password(
        new_password,
        PasswordChangeValidationError,
        field_label="New password",
    )

    if hmac.compare_digest(current_password, validated_new_password):
        raise PasswordChangeValidationError(
            "New password must be different from your current password."
        )

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            candidate = read_session.execute(
                select(User).where(User.id == coerced_user_id)
            ).scalar_one_or_none()
    except SQLAlchemyError as exc:
        logger.error(
            "Password change lookup failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not process password change due to a database error."
        ) from exc

    if candidate is None:
        raise AuthenticationUserNotFoundError("User account was not found.")

    if candidate.account_status != AccountStatus.ACTIVE:
        raise InactiveAccountError(
            "Account is not active and cannot change password.",
            account_status=candidate.account_status,
        )

    if not verify_password(current_password, candidate.password_hash):
        raise InvalidCredentialsError("Current password is incorrect.")

    if verify_password(validated_new_password, candidate.password_hash):
        raise PasswordChangeValidationError(
            "New password must be different from your current password."
        )

    verified_password_hash = candidate.password_hash
    try:
        new_password_hash = hash_password(validated_new_password)
    except (TypeError, ValueError) as exc:
        raise PasswordChangeValidationError(str(exc)) from exc

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.execute(
                    select(User)
                    .where(User.id == coerced_user_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if user is None:
                    raise AuthenticationUserNotFoundError("User account was not found.")

                if user.account_status != AccountStatus.ACTIVE:
                    raise InactiveAccountError(
                        "Account is not active and cannot change password.",
                        account_status=user.account_status,
                    )

                if not hmac.compare_digest(user.password_hash, verified_password_hash):
                    raise InvalidCredentialsError(
                        "Current password could not be verified; please try again."
                    )

                user.password_hash = new_password_hash
                revoke_user_tokens(user.id, reason="password_change", session=session)
                record_audit_event(
                    'auth.password_changed',
                    actor_user_id=user.id,
                    resource_type='user',
                    resource_id=str(user.id),
                    description="Authenticated user changed account password.",
                    metadata={'sessions_invalidated': True},
                    session=session,
                )
    except AuthenticationServiceError:
        raise
    except (SQLAlchemyError, TokenServiceError, AuditLoggingServiceError) as exc:
        logger.error(
            "Password change transaction failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not change password due to a database error."
        ) from exc

    return PasswordChangeResult(
        user_id=user.id,
        password_changed=True,
        sessions_invalidated=True,
        reauthentication_required=True,
    )


def get_authenticated_user_profile(user_id: uuid.UUID | str) -> UserProfileResult:
    """Load a safe, non-sensitive profile snapshot for the authenticated user."""
    try:
        coerced_user_id = coerce_uuid(user_id)
    except (TypeError, ValueError) as exc:
        raise AuthenticationServiceError("Invalid authenticated user identifier.") from exc

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            user = read_session.execute(
                select(User).where(User.id == coerced_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise AuthenticationUserNotFoundError("User account was not found.")

            role_names = read_session.execute(
                select(Role.name)
                .join(UserRole, UserRole.role_id == Role.id)
                .where(UserRole.user_id == user.id)
            ).scalars().all()
            sorted_roles = tuple(sorted(role_names))
    except AuthenticationServiceError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Profile lookup failed due to a database error (user_id=%s, error=%s).",
            coerced_user_id,
            type(exc).__name__,
        )
        raise AuthenticationPersistenceError(
            "Could not load user profile due to a database error."
        ) from exc

    return UserProfileResult(
        user_id=user.id,
        email=user.email,
        username=user.username,
        first_name=user.first_name,
        last_name=user.last_name,
        email_verified=user.email_verified_at is not None,
        account_status=user.account_status,
        roles=sorted_roles,
    )
