"""
Shared infrastructure helpers for the GGX catalogue service package.

Contains only genuinely cross-domain utilities: transaction/session lifecycle
management (`run_read`, `run_write`, `session_tx_is_active`), UUID coercion,
common bounded pagination/search/display-order validators, UTC timestamp
normalization, and non-flushing SQLAlchemy session/relationship inspection helpers.
"""
from datetime import datetime, timezone
from typing import Callable, TypeVar
import uuid
from sqlalchemy import inspect
from sqlalchemy.orm import Session
from sqlalchemy.orm.base import NO_VALUE
from app.extensions import db
from app.services.authentication.token_service import coerce_uuid

UNSET = object()
MAX_NAME_LENGTH = 100
MAX_DESCRIPTION_LENGTH = 5000
MAX_SEARCH_LENGTH = 255
MAX_PER_PAGE = 100

_T = TypeVar('_T')


def ensure_utc(value: datetime) -> datetime:
    """Return a timezone-aware UTC datetime."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def validate_session_arg(session: Session | None) -> None:
    """Validate that an explicit session argument is a SQLAlchemy Session or None."""
    if session is not None and not isinstance(session, Session):
        raise TypeError("session must be a SQLAlchemy Session or None.")


def run_read(session: Session | None, fn: Callable[[Session], _T]) -> _T:
    """
    Execute a read operation on a caller-owned Session under `no_autoflush`,
    or on an isolated standalone Session that closes on exit.
    """
    if session is not None:
        # Read-only service queries must not prematurely flush caller pending objects.
        with session.no_autoflush:
            return fn(session)
    with Session(bind=db.engine, expire_on_commit=False) as read_session:
        return fn(read_session)


def run_write(session: Session | None, fn: Callable[[Session], _T]) -> _T:
    """
    Execute a write operation directly inside a caller-owned Session without calling
    `begin_nested()`, `commit()`, `rollback()`, or `close()`, or wrap standalone
    calls (`session=None`) in their own committed/closed transaction.
    """
    if session is not None:
        return fn(session)
    with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
        with standalone_session.begin():
            return fn(standalone_session)


def session_tx_is_active(active_session: Session) -> bool:
    """Return True when the Session transaction has not entered an inactive/failed state."""
    tx = active_session.get_transaction()
    return tx is None or tx.is_active


def safe_coerce_uuid(value: object) -> uuid.UUID | None:
    """Coerce a value to UUID if valid, returning None for empty/unloaded/invalid values."""
    if value is None or value is NO_VALUE:
        return None
    try:
        return coerce_uuid(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def coerce_domain_uuid(
    value: object,
    *,
    label: str,
    error_cls: type[Exception],
) -> uuid.UUID:
    """Coerce an external UUID input or raise a domain-specific validation error."""
    try:
        return coerce_uuid(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise error_cls(f"Invalid {label}.") from exc


def coerce_optional_actor_uuid(
    actor_user_id: object,
    *,
    error_cls: type[Exception],
) -> uuid.UUID | None:
    """Coerce an optional audit actor UUID or return None."""
    if actor_user_id is None:
        return None
    return coerce_domain_uuid(
        actor_user_id,
        label='actor_user_id',
        error_cls=error_cls,
    )


def validate_positive_int(
    value: object,
    *,
    field_name: str,
    minimum: int = 1,
    maximum: int | None = None,
    error_cls: type[Exception],
) -> int:
    """Validate strict integer bounds while rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise error_cls(f"{field_name} must be an integer.")
    if value < minimum:
        raise error_cls(f"{field_name} must be at least {minimum}.")
    if maximum is not None and value > maximum:
        raise error_cls(f"{field_name} cannot exceed {maximum}.")
    return value


def validate_optional_bool(
    value: object,
    *,
    field_name: str,
    error_cls: type[Exception],
) -> None:
    """Validate that an optional filter flag is either bool or None."""
    if value is not None and not isinstance(value, bool):
        raise error_cls(f"{field_name} must be a boolean or None.")


def validate_required_bool(
    value: object,
    *,
    field_name: str,
    error_cls: type[Exception],
) -> bool:
    """Validate that a required boolean argument is strictly a `bool`."""
    if not isinstance(value, bool):
        raise error_cls(f"{field_name} must be a boolean.")
    return value


def normalize_search_query(
    search: object,
    *,
    error_cls: type[Exception],
    max_length: int = MAX_SEARCH_LENGTH,
) -> str | None:
    """Validate and normalize an optional search query string (blank collapses to None)."""
    if search is None:
        return None
    if not isinstance(search, str):
        raise error_cls("search must be a string.")
    stripped_search = search.strip()
    if len(stripped_search) > max_length:
        raise error_cls(
            f"search query cannot exceed {max_length} characters."
        )
    return stripped_search if stripped_search else None


def compute_total_pages(total: int, per_page: int) -> int:
    """Return total page count for positive totals and 0 when empty."""
    return (total + per_page - 1) // per_page if total > 0 else 0


def obj_references_target(
    obj: object,
    *,
    target: object,
    target_cls: type,
    fk_attr_name: str,
    rel_attr_name: str,
) -> bool:
    """
    Determine whether an in-session ORM object currently references `target`
    without triggering lazy loads or unintended autoflush.
    """
    state = inspect(obj)
    rel_attr = state.attrs[rel_attr_name]
    fk_attr = state.attrs[fk_attr_name]
    rel_val = rel_attr.loaded_value
    fk_val = fk_attr.loaded_value

    fk_changed = fk_attr.history.has_changes()
    rel_changed = rel_attr.history.has_changes()
    target_id = getattr(target, 'id', None)

    if fk_changed and not rel_changed:
        return safe_coerce_uuid(fk_val) == target_id

    if rel_changed and not fk_changed:
        if rel_val is NO_VALUE or rel_val is None:
            return False
        if rel_val is target:
            return True
        return (
            isinstance(rel_val, target_cls)
            and safe_coerce_uuid(getattr(rel_val, 'id', None)) == target_id
        )

    if safe_coerce_uuid(fk_val) == target_id:
        return True
    if rel_val is not NO_VALUE and rel_val is not None:
        if rel_val is target:
            return True
        if (
            isinstance(rel_val, target_cls)
            and safe_coerce_uuid(getattr(rel_val, 'id', None)) == target_id
        ):
            return True
    return False


def collect_deleted_ids(active_session: Session, model_cls: type) -> set[uuid.UUID]:
    """Collect primary key UUIDs of pending-deleted objects of `model_cls` in Session."""
    deleted_ids: set[uuid.UUID] = set()
    for obj in active_session.deleted:
        if isinstance(obj, model_cls):
            obj_state = inspect(obj)
            raw_id = (
                obj_state.identity[0]
                if obj_state.identity
                else obj_state.attrs.id.loaded_value
            )
            coerced_id = safe_coerce_uuid(raw_id)
            if coerced_id is not None:
                deleted_ids.add(coerced_id)
    return deleted_ids
