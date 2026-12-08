"""
Cryptographic action token service for GGX authentication workflows.

Generates URL-safe one-time tokens, computes SHA-256 hex digests for storage,
and provides session-aware persistence, replacement invalidation, lookup, and
atomic single-use consumption over `UserActionToken` without storing raw tokens.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import uuid
from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app.extensions import db
from app.models.user_action_token import UserActionToken, UserActionTokenPurpose
from app.services.authentication.token_service import coerce_uuid

_DEFAULT_TOKEN_BYTES = 32
_MAX_TOKEN_HASH_LENGTH = 255


class ActionTokenError(RuntimeError):
    """Base exception for user action token operations."""


class ActionTokenValidationError(ActionTokenError, ValueError):
    """Raised when an action token input or parameter is invalid."""


class InvalidActionTokenError(ActionTokenError):
    """Raised when an action token is unrecognized or wrong for the requested purpose."""


class ExpiredActionTokenError(ActionTokenError):
    """Raised when an action token has passed its expiration timestamp."""


class ConsumedActionTokenError(ActionTokenError):
    """Raised when an action token has already been used or superseded."""


class ActionTokenPersistenceError(ActionTokenError):
    """Raised when persisting, querying, or consuming an action token fails in storage."""


@dataclass(frozen=True, slots=True)
class GeneratedActionToken:
    """
    Immutable bundle representing a newly created one-time user action token.

    Sensitive fields (`raw_token`, `token_hash`) are excluded from repr() so
    tokens cannot accidentally leak through tracebacks or debug output.
    """
    raw_token: str = field(repr=False)
    token_hash: str = field(repr=False)
    expires_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.raw_token, str) or not self.raw_token.strip():
            raise ValueError("raw_token must be a non-empty string.")
        if not isinstance(self.token_hash, str) or not self.token_hash.strip():
            raise ValueError("token_hash must be a non-empty string.")
        if not isinstance(self.expires_at, datetime):
            raise TypeError("expires_at must be a datetime instance.")
        if (
            self.expires_at.tzinfo is None
            or self.expires_at.tzinfo.utcoffset(self.expires_at) is None
        ):
            raise ValueError("expires_at must be timezone-aware.")
        object.__setattr__(self, 'expires_at', self.expires_at.astimezone(timezone.utc))


@dataclass(frozen=True, slots=True)
class ConsumedActionToken:
    """Metadata snapshot returned after atomically consuming a one-time action token."""
    token_id: uuid.UUID
    user_id: uuid.UUID
    purpose: str
    consumed_at: datetime
    expires_at: datetime


def _ensure_utc(value: datetime) -> datetime:
    """Normalize naive (SQLite) or timezone-aware datetimes to UTC-aware datetime."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _normalize_purpose(purpose: str) -> str:
    """Validate and normalize a UserActionTokenPurpose value."""
    if not isinstance(purpose, str):
        raise ActionTokenValidationError("Action token purpose must be a string.")
    normalized = purpose.strip().lower()
    if normalized not in UserActionTokenPurpose.ALL:
        raise ActionTokenValidationError(
            f"Unsupported action token purpose '{purpose}'."
        )
    return normalized


def _validate_token_hash(token_hash: str) -> str:
    """Validate a precomputed token hash before database lookup."""
    if not isinstance(token_hash, str):
        raise ActionTokenValidationError("Token hash must be a string.")
    if not token_hash or not token_hash.strip() or token_hash != token_hash.strip():
        raise ActionTokenValidationError("Token hash is invalid.")
    if len(token_hash) > _MAX_TOKEN_HASH_LENGTH:
        raise ActionTokenValidationError("Token hash exceeds maximum length.")
    return token_hash


def _validate_session_arg(session: Session | None) -> None:
    if session is not None and not isinstance(session, Session):
        raise TypeError("session must be a SQLAlchemy Session or None.")


def generate_raw_action_token() -> str:
    """
    Generate a cryptographically secure random URL-safe one-time action token
    using 32 random bytes from `secrets.token_urlsafe(32)`.
    """
    return secrets.token_urlsafe(_DEFAULT_TOKEN_BYTES)


def hash_action_token(raw_token: str) -> str:
    """
    Compute the deterministic SHA-256 hexadecimal digest of a raw action token
    for safe storage in `UserActionToken.token_hash`.
    """
    if not isinstance(raw_token, str):
        raise TypeError("Action token must be a string.")
    if not raw_token or not raw_token.strip():
        raise ValueError("Action token cannot be empty.")
    if raw_token != raw_token.strip():
        raise ValueError("Action token cannot contain surrounding whitespace.")

    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


def create_action_token(expires_in: timedelta) -> GeneratedActionToken:
    """
    Generate a one-time action token, compute its SHA-256 hash, and calculate
    its timezone-aware UTC expiration timestamp from an explicit lifetime.
    """
    if not isinstance(expires_in, timedelta):
        raise TypeError("Token lifetime must be a datetime.timedelta instance.")
    if expires_in <= timedelta(0):
        raise ValueError("Token lifetime must be strictly positive.")

    raw_token = generate_raw_action_token()
    token_hash = hash_action_token(raw_token)
    expires_at = datetime.now(timezone.utc) + expires_in

    return GeneratedActionToken(
        raw_token=raw_token,
        token_hash=token_hash,
        expires_at=expires_at,
    )


def lookup_action_token_user_id(
    raw_token: str,
    purpose: str,
    *,
    session: Session | None = None,
) -> uuid.UUID | None:
    """
    Perform a non-locking lookup to identify the owning `user_id` for a raw
    action token and purpose so callers can acquire locks in `User -> ActionToken`
    order.

    This lookup is NOT authoritative token validation; callers must subsequently
    lock the User row and invoke `consume_action_token()` to revalidate existence,
    purpose, ownership, expiration, and unused state atomically.
    """
    _validate_session_arg(session)
    try:
        token_hash = hash_action_token(raw_token)
    except (TypeError, ValueError) as exc:
        raise ActionTokenValidationError("Invalid action token.") from exc

    normalized_purpose = _normalize_purpose(purpose)

    def _query(active_session: Session) -> uuid.UUID | None:
        return active_session.execute(
            select(UserActionToken.user_id).where(
                UserActionToken.token_hash == token_hash,
                UserActionToken.purpose == normalized_purpose,
            )
        ).scalar_one_or_none()

    try:
        if session is not None:
            return _query(session)
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            return _query(read_session)
    except SQLAlchemyError as exc:
        raise ActionTokenPersistenceError(
            "Failed to identify action token owner."
        ) from exc


def find_action_token_by_hash(
    token_hash: str,
    purpose: str,
    *,
    session: Session | None = None,
    for_update: bool = False,
) -> UserActionToken | None:
    """Look up a `UserActionToken` by exact SHA-256 hash and purpose."""
    _validate_session_arg(session)
    validated_hash = _validate_token_hash(token_hash)
    normalized_purpose = _normalize_purpose(purpose)

    def _query(active_session: Session) -> UserActionToken | None:
        stmt = select(UserActionToken).where(
            UserActionToken.token_hash == validated_hash,
            UserActionToken.purpose == normalized_purpose,
        )
        if for_update:
            stmt = stmt.with_for_update()
        return active_session.execute(stmt).scalar_one_or_none()

    try:
        if session is not None:
            return _query(session)
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            return _query(read_session)
    except SQLAlchemyError as exc:
        raise ActionTokenPersistenceError(
            "Failed to query action token."
        ) from exc


def get_latest_action_token_created_at(
    user_id: uuid.UUID | str,
    purpose: str,
    *,
    session: Session | None = None,
) -> datetime | None:
    """Return the most recent token creation timestamp (UTC) for `(user_id, purpose)`."""
    _validate_session_arg(session)
    try:
        coerced_user_id = coerce_uuid(user_id)
    except (TypeError, ValueError) as exc:
        raise ActionTokenValidationError("Invalid user_id.") from exc
    normalized_purpose = _normalize_purpose(purpose)

    def _query(active_session: Session) -> datetime | None:
        created_at = active_session.execute(
            select(UserActionToken.created_at)
            .where(
                UserActionToken.user_id == coerced_user_id,
                UserActionToken.purpose == normalized_purpose,
            )
            .order_by(UserActionToken.created_at.desc(), UserActionToken.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        return _ensure_utc(created_at) if created_at is not None else None

    try:
        if session is not None:
            return _query(session)
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            return _query(read_session)
    except SQLAlchemyError as exc:
        raise ActionTokenPersistenceError(
            "Failed to inspect previous action tokens."
        ) from exc


def invalidate_unused_action_tokens(
    user_id: uuid.UUID | str,
    purpose: str,
    *,
    session: Session | None = None,
    consumed_at: datetime | None = None,
) -> int:
    """
    Invalidate all unused action tokens for `(user_id, purpose)` by stamping
    `consumed_at`. Uses the caller's Session when supplied or an isolated
    standalone transaction otherwise.
    """
    _validate_session_arg(session)
    try:
        coerced_user_id = coerce_uuid(user_id)
    except (TypeError, ValueError) as exc:
        raise ActionTokenValidationError("Invalid user_id.") from exc
    normalized_purpose = _normalize_purpose(purpose)
    invalidation_time = (
        _ensure_utc(consumed_at) if consumed_at is not None else datetime.now(timezone.utc)
    )

    def _invalidate(active_session: Session) -> int:
        result = active_session.execute(
            update(UserActionToken)
            .where(
                UserActionToken.user_id == coerced_user_id,
                UserActionToken.purpose == normalized_purpose,
                UserActionToken.consumed_at.is_(None),
            )
            .values(consumed_at=invalidation_time)
        )
        active_session.flush()
        return int(result.rowcount or 0)

    try:
        if session is not None:
            return _invalidate(session)
        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                return _invalidate(standalone_session)
    except SQLAlchemyError as exc:
        raise ActionTokenPersistenceError(
            "Failed to invalidate outstanding action tokens."
        ) from exc


def issue_action_token(
    user_id: uuid.UUID | str,
    purpose: str,
    expires_in: timedelta,
    *,
    session: Session | None = None,
    invalidate_existing: bool = True,
) -> GeneratedActionToken:
    """
    Generate and persist a hashed one-time `UserActionToken`, optionally
    invalidating prior unused tokens of the same purpose for the user.

    Never stores the raw token; uses caller's Session without committing when
    supplied, or opens a dedicated transaction otherwise.
    """
    _validate_session_arg(session)
    try:
        coerced_user_id = coerce_uuid(user_id)
        normalized_purpose = _normalize_purpose(purpose)
        generated = create_action_token(expires_in)
    except (TypeError, ValueError) as exc:
        raise ActionTokenValidationError("Invalid action token issuance parameters.") from exc

    now = datetime.now(timezone.utc)

    def _persist(active_session: Session) -> GeneratedActionToken:
        if invalidate_existing:
            invalidate_unused_action_tokens(
                coerced_user_id,
                normalized_purpose,
                session=active_session,
                consumed_at=now,
            )

        record = UserActionToken(
            user_id=coerced_user_id,
            token_hash=generated.token_hash,
            purpose=normalized_purpose,
            expires_at=generated.expires_at,
        )
        active_session.add(record)
        active_session.flush()
        return generated

    try:
        if session is not None:
            return _persist(session)
        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                return _persist(standalone_session)
    except ActionTokenError:
        raise
    except SQLAlchemyError as exc:
        raise ActionTokenPersistenceError(
            "Failed to persist action token."
        ) from exc


def consume_action_token(
    raw_token: str,
    purpose: str,
    *,
    session: Session | None = None,
    expected_user_id: uuid.UUID | str | None = None,
) -> ConsumedActionToken:
    """
    Atomically validate and consume a single-use action token for `purpose`.

    Acquires a `FOR UPDATE` lock on the matching `UserActionToken` row, revalidates
    existence, purpose, optional `expected_user_id` ownership, unused state, and
    expiration, and performs an atomic conditional `UPDATE`
    (`WHERE consumed_at IS NULL AND expires_at > now`) to prevent concurrent
    double-consumption or expired consumption.
    """
    _validate_session_arg(session)
    try:
        token_hash = hash_action_token(raw_token)
    except (TypeError, ValueError) as exc:
        raise ActionTokenValidationError("Invalid action token.") from exc

    normalized_purpose = _normalize_purpose(purpose)
    coerced_expected_user_id: uuid.UUID | None = None
    if expected_user_id is not None:
        try:
            coerced_expected_user_id = coerce_uuid(expected_user_id)
        except (TypeError, ValueError) as exc:
            raise ActionTokenValidationError("Invalid expected user_id.") from exc

    def _consume(active_session: Session) -> ConsumedActionToken:
        record = find_action_token_by_hash(
            token_hash,
            normalized_purpose,
            session=active_session,
            for_update=True,
        )
        if record is None:
            raise InvalidActionTokenError("Action token is invalid.")

        if coerced_expected_user_id is not None and record.user_id != coerced_expected_user_id:
            raise InvalidActionTokenError("Action token is invalid.")

        if record.consumed_at is not None:
            raise ConsumedActionTokenError("Action token has already been used.")

        now = datetime.now(timezone.utc)
        expires_at = _ensure_utc(record.expires_at)
        if expires_at <= now:
            raise ExpiredActionTokenError("Action token has expired.")

        update_result = active_session.execute(
            update(UserActionToken)
            .where(
                UserActionToken.id == record.id,
                UserActionToken.purpose == normalized_purpose,
                UserActionToken.consumed_at.is_(None),
                UserActionToken.expires_at > now,
            )
            .values(consumed_at=now)
        )
        if update_result.rowcount != 1:
            current_row = active_session.execute(
                select(UserActionToken.consumed_at, UserActionToken.expires_at)
                .where(UserActionToken.id == record.id)
            ).one_or_none()
            if current_row is None:
                raise InvalidActionTokenError("Action token is invalid.")
            current_consumed_at, current_expires_at = current_row
            if current_consumed_at is not None:
                raise ConsumedActionTokenError("Action token has already been used.")
            if _ensure_utc(current_expires_at) <= now:
                raise ExpiredActionTokenError("Action token has expired.")
            raise ConsumedActionTokenError("Action token has already been used.")

        active_session.flush()
        active_session.expire(record)

        return ConsumedActionToken(
            token_id=record.id,
            user_id=record.user_id,
            purpose=normalized_purpose,
            consumed_at=now,
            expires_at=expires_at,
        )

    try:
        if session is not None:
            return _consume(session)
        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                return _consume(standalone_session)
    except ActionTokenError:
        raise
    except SQLAlchemyError as exc:
        raise ActionTokenPersistenceError(
            "Failed to consume action token."
        ) from exc
