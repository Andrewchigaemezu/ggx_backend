"""
Token lifecycle service for GGX authentication.

Handles access/refresh JWT issuance for active users, PostgreSQL-backed
token revocation via TokenBlocklist, and atomic refresh-token rotation
protected by database-level JTI uniqueness constraints.
"""
from datetime import datetime, timezone
import uuid
from flask_jwt_extended import create_access_token, create_refresh_token
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from app.extensions import db
from app.models.token_blocklist import TokenBlocklist, TokenType
from app.models.user import AccountStatus, User
from app.services.authentication.db_errors import matches_unique_constraint


class TokenServiceError(RuntimeError):
    """Base exception for token lifecycle errors."""


class TokenUserNotFoundError(TokenServiceError):
    """Raised when the target user record for a token operation does not exist."""


class TokenExpiredError(TokenServiceError):
    """Raised when an expired token is presented for rotation."""


class InactiveUserTokenError(TokenServiceError):
    """Raised when attempting to issue or rotate tokens for a non-active user."""


class TokenRevocationError(TokenServiceError):
    """Raised when persisting a token revocation fails."""


class TokenAlreadyRevokedError(TokenRevocationError):
    """Raised when attempting to revoke a JTI that already exists in the blocklist."""


class SessionInvalidatedError(TokenServiceError):
    """Raised when a presented refresh token is invalidated by a newer user token_version."""


class UserWideRevocationUnsupportedError(NotImplementedError, TokenServiceError):
    """
    Legacy exception retained for backward compatibility.

    User-wide token invalidation is now supported via User.token_version
    increments and audit timestamps in revoke_user_tokens().
    """


def validate_user_input(user: User) -> uuid.UUID:
    """Validate that the supplied object is a User instance with a UUID primary key."""
    if not isinstance(user, User):
        raise TypeError("Expected a User model instance.")
    if user.id is None:
        raise ValueError("User must have a persisted UUID primary key.")
    return coerce_uuid(user.id)


def validate_token_version(token_version, user_id: uuid.UUID) -> int:
    """Ensure token_version is a non-negative integer (excluding booleans)."""
    if (
        isinstance(token_version, bool)
        or not isinstance(token_version, int)
        or token_version < 0
    ):
        raise TokenServiceError(
            f"Invalid token_version '{token_version}' for user '{user_id}'."
        )
    return token_version


def _ensure_authoritative_active_user(
    user: User,
    session: Session | None = None,
    for_update: bool = False,
) -> tuple[uuid.UUID, int]:
    """
    Validate against the database that the user exists, currently has
    AccountStatus.ACTIVE, and holds a valid non-negative integer token_version,
    ignoring potentially stale in-memory attributes.

    When for_update=True, acquires a row-level FOR UPDATE lock for the
    duration of the caller's transaction to serialize against concurrent
    password changes, password resets, or user-wide token revocations.
    """
    user_id = validate_user_input(user)

    def _lookup_authoritative_state(query_session: Session):
        stmt = select(User.account_status, User.token_version).where(
            User.id == user_id
        )
        if for_update:
            stmt = stmt.with_for_update()
        return query_session.execute(stmt).one_or_none()

    if session is not None:
        row = _lookup_authoritative_state(session)
    else:
        try:
            with Session(bind=db.engine, expire_on_commit=False) as read_session:
                row = _lookup_authoritative_state(read_session)
        except SQLAlchemyError as exc:
            raise TokenServiceError(
                "Failed to verify user token eligibility due to a database error."
            ) from exc

    if row is None:
        raise TokenUserNotFoundError(
            f"Cannot issue tokens: user '{user_id}' does not exist."
        )

    account_status, token_version = row
    if account_status != AccountStatus.ACTIVE:
        raise InactiveUserTokenError(
            f"Cannot issue tokens for user with account status '{account_status}'."
        )
    validated_version = validate_token_version(token_version, user_id)

    return user_id, validated_version


def coerce_uuid(user_id: uuid.UUID | str) -> uuid.UUID:
    """Validate and normalize a UUID identifier from UUID or string input."""
    if isinstance(user_id, uuid.UUID):
        return user_id
    if isinstance(user_id, str):
        try:
            return uuid.UUID(user_id.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid UUID value '{user_id}'.") from exc
    raise TypeError("user_id must be a UUID or UUID string.")


def coerce_utc_datetime(expires_at: datetime | int | float) -> datetime:
    """
    Convert a JWT Unix expiration timestamp or timezone-aware datetime into
    a timezone-aware UTC datetime.
    """
    if isinstance(expires_at, bool):
        raise TypeError("expires_at cannot be a boolean.")
    if isinstance(expires_at, (int, float)):
        try:
            return datetime.fromtimestamp(expires_at, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("expires_at timestamp is invalid or out of range.") from exc
    if isinstance(expires_at, datetime):
        if expires_at.tzinfo is None or expires_at.tzinfo.utcoffset(expires_at) is None:
            raise ValueError("expires_at datetime must be timezone-aware.")
        return expires_at.astimezone(timezone.utc)
    raise TypeError("expires_at must be a Unix timestamp (int/float) or timezone-aware datetime.")


def normalize_jti(jti: str) -> str:
    """Validate that a JWT identifier is a non-empty string within schema limits."""
    if not isinstance(jti, str):
        raise TypeError("jti must be a string.")
    stripped = jti.strip()
    if not stripped:
        raise ValueError("jti cannot be empty.")
    if len(stripped) > 64:
        raise ValueError("jti exceeds maximum length of 64 characters.")
    return stripped


def normalize_token_type(token_type: str) -> str:
    """Validate and normalize token_type against allowed TokenType values."""
    if not isinstance(token_type, str):
        raise TypeError("token_type must be a string.")
    normalized = token_type.strip().lower()
    if normalized not in TokenType.ALL:
        raise ValueError(
            f"Invalid token type '{token_type}'. Allowed types: {', '.join(TokenType.ALL)}"
        )
    return normalized


def normalize_revocation_reason(reason: str | None) -> str | None:
    """Validate optional revocation reason against column length constraints."""
    if reason is None:
        return None
    if not isinstance(reason, str):
        raise TypeError("Revocation reason must be a string or None.")
    stripped = reason.strip()
    if not stripped:
        return None
    if len(stripped) > 50:
        raise ValueError("Revocation reason exceeds maximum length of 50 characters.")
    return stripped


_validate_user_input = validate_user_input
_validate_token_version = validate_token_version
_coerce_uuid = coerce_uuid
_coerce_utc_datetime = coerce_utc_datetime
_normalize_jti = normalize_jti
_normalize_token_type = normalize_token_type
_normalize_reason = normalize_revocation_reason


def _handle_integrity_error(exc: IntegrityError, jti: str) -> None:
    """Translate database IntegrityError after rollback into an explicit token exception."""
    if matches_unique_constraint(
        exc,
        'uq_token_blocklist_jti',
        sqlite_target='token_blocklist.jti',
    ):
        raise TokenAlreadyRevokedError(
            f"Token JTI '{jti}' has already been revoked or rotated."
        ) from exc
    raise TokenRevocationError(
        "Token revocation failed due to a database integrity constraint."
    ) from exc


def _encode_access_token(user_id: uuid.UUID, token_version: int) -> str:
    """Encode a 15-minute access token with UUID identity and token_version claim."""
    return create_access_token(
        identity=str(user_id),
        additional_claims={'token_version': token_version},
    )


def _encode_refresh_token(user_id: uuid.UUID, token_version: int) -> str:
    """Encode a 30-day refresh token with UUID identity and token_version claim."""
    return create_refresh_token(
        identity=str(user_id),
        additional_claims={'token_version': token_version},
    )


def issue_token_pair(user_id: uuid.UUID | str, token_version: int) -> dict[str, str]:
    """
    Generate a matching access/refresh JWT pair from one already-validated user ID
    and one authoritative `token_version` without performing another DB lookup.
    """
    coerced_user_id = coerce_uuid(user_id)
    validated_version = validate_token_version(token_version, coerced_user_id)
    return {
        'access_token': _encode_access_token(coerced_user_id, validated_version),
        'refresh_token': _encode_refresh_token(coerced_user_id, validated_version),
    }


def create_token_pair_for_user(
    user: User,
    *,
    session: Session | None = None,
) -> dict[str, str]:
    """
    Generate matching 15-minute access and 30-day refresh JWTs using a single
    authoritative database verification of account status and `token_version`.
    """
    active_user_id, current_token_version = _ensure_authoritative_active_user(
        user,
        session=session,
    )
    return issue_token_pair(active_user_id, current_token_version)


def create_access_token_for_user(user: User) -> str:
    """
    Generate a 15-minute JWT access token after verifying the user exists
    in PostgreSQL with AccountStatus.ACTIVE and embedding the authoritative token_version.
    Uses str(user.id) as the JWT identity with no embedded mutable roles/permissions.
    """
    active_user_id, current_token_version = _ensure_authoritative_active_user(user)
    return _encode_access_token(active_user_id, current_token_version)


def create_refresh_token_for_user(user: User) -> str:
    """
    Generate a 30-day JWT refresh token after verifying the user exists
    in PostgreSQL with AccountStatus.ACTIVE and embedding the authoritative token_version.
    Uses str(user.id) as the JWT identity with no embedded mutable roles/permissions.
    """
    active_user_id, current_token_version = _ensure_authoritative_active_user(user)
    return _encode_refresh_token(active_user_id, current_token_version)


def revoke_token(
    jti: str,
    token_type: str,
    user_id: uuid.UUID | str,
    expires_at: datetime | int | float,
    reason: str | None = None,
    *,
    session: Session | None = None,
) -> TokenBlocklist:
    """
    Persist a revoked JWT token in PostgreSQL via TokenBlocklist.

    Uses the database unique JTI constraint as the concurrency safeguard and
    never commits or rolls back the shared request-scoped db.session. When
    `session` is provided, executes within the caller's existing SQLAlchemy
    Session without opening, committing, rolling back, or closing it.
    """
    if session is not None and not isinstance(session, Session):
        raise TypeError("session must be an active SQLAlchemy Session or None.")

    normalized_jti = _normalize_jti(jti)
    normalized_token_type = _normalize_token_type(token_type)
    coerced_user_id = _coerce_uuid(user_id)
    coerced_expires_at = _coerce_utc_datetime(expires_at)
    normalized_reason = _normalize_reason(reason)

    entry = TokenBlocklist(
        jti=normalized_jti,
        token_type=normalized_token_type,
        user_id=coerced_user_id,
        expires_at=coerced_expires_at,
        reason=normalized_reason,
    )

    try:
        if session is not None:
            session.add(entry)
            session.flush()
            session.refresh(entry)
            return entry

        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                standalone_session.add(entry)
                standalone_session.flush()
                standalone_session.refresh(entry)
        return entry
    except IntegrityError as exc:
        _handle_integrity_error(exc, normalized_jti)
    except SQLAlchemyError as exc:
        raise TokenRevocationError(
            "Token revocation failed due to a database error."
        ) from exc


def rotate_refresh_token(
    current_user: User,
    old_jti: str,
    old_expires_at: datetime | int | float,
    token_version: int,
    reason: str = 'refresh_rotation',
) -> dict[str, str]:
    """
    Atomically lock and validate the user record in PostgreSQL, verify the
    presented refresh token's token_version against the authoritative database
    token_version, revoke the presented refresh token inside a dedicated
    transaction, generate replacement access/refresh tokens with the current
    database token_version, and commit before returning them.

    Holding the FOR UPDATE row lock on the User record until commit/rollback
    serializes refresh rotation against concurrent password changes, password
    resets, or user-wide token revocations. Version mismatches abort before any
    TokenBlocklist insert with SessionInvalidatedError. Concurrency on the same
    old_jti is enforced via uq_token_blocklist_jti: concurrent refreshes fail on
    flush, roll back and close the dedicated session cleanly, raise
    TokenAlreadyRevokedError, and never issue or return replacement tokens.
    Shared request-scoped db.session state is never committed or rolled back.
    """
    user_id = validate_user_input(current_user)
    presented_token_version = validate_token_version(token_version, user_id)
    normalized_jti = normalize_jti(old_jti)
    coerced_expires_at = coerce_utc_datetime(old_expires_at)
    if coerced_expires_at <= datetime.now(timezone.utc):
        raise TokenExpiredError("Cannot rotate an expired refresh token.")
    normalized_reason = normalize_revocation_reason(reason)

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                active_user_id, current_token_version = _ensure_authoritative_active_user(
                    current_user,
                    session=session,
                    for_update=True,
                )
                if presented_token_version != current_token_version:
                    raise SessionInvalidatedError(
                        f"Refresh token version {presented_token_version} does not match "
                        f"current user token version {current_token_version}."
                    )

                revoked_entry = TokenBlocklist(
                    jti=normalized_jti,
                    token_type=TokenType.REFRESH,
                    user_id=active_user_id,
                    expires_at=coerced_expires_at,
                    reason=normalized_reason,
                )
                session.add(revoked_entry)
                # Flush acquires PostgreSQL unique index lock on uq_token_blocklist_jti
                # before generating replacement tokens within the transaction.
                session.flush()

                tokens = issue_token_pair(active_user_id, current_token_version)
    except IntegrityError as exc:
        _handle_integrity_error(exc, normalized_jti)
    except SQLAlchemyError as exc:
        raise TokenRevocationError(
            "Refresh token rotation failed due to a database error."
        ) from exc

    return tokens


def revoke_user_tokens(
    user_id: uuid.UUID | str,
    reason: str | None = None,
    *,
    session: Session | None = None,
) -> None:
    """
    Invalidate all active and refresh JWT sessions belonging to a user.

    Locks the User record, increments User.token_version by 1, and records
    User.tokens_valid_after as the current timezone-aware UTC timestamp.

    When `session` is provided, executes within the caller's existing SQLAlchemy
    Session without opening, committing, or rolling back an independent
    transaction. When omitted, opens a dedicated standalone Session transaction
    and never commits or rolls back the shared request-scoped db.session.

    Note: ``reason`` is validated for future audit-log integration and is
    currently reserved (not persisted to the database).
    """
    if session is not None and not isinstance(session, Session):
        raise TypeError("session must be an active SQLAlchemy Session or None.")

    coerced_user_id = coerce_uuid(user_id)
    _ = normalize_revocation_reason(reason)

    def _revoke_in_session(active_session: Session) -> None:
        user = active_session.execute(
            select(User)
            .where(User.id == coerced_user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if user is None:
            raise TokenUserNotFoundError(
                f"Cannot revoke tokens: user '{coerced_user_id}' does not exist."
            )

        current_version = validate_token_version(
            user.token_version, coerced_user_id
        )
        user.token_version = current_version + 1
        user.tokens_valid_after = datetime.now(timezone.utc)
        active_session.flush()

    try:
        if session is not None:
            _revoke_in_session(session)
        else:
            with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
                with standalone_session.begin():
                    _revoke_in_session(standalone_session)
    except TokenServiceError:
        raise
    except SQLAlchemyError as exc:
        raise TokenRevocationError(
            f"Failed to revoke user tokens for user '{coerced_user_id}'."
        ) from exc
