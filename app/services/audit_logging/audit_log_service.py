"""
Centralized Audit Logging service for GGX Backend (Phase 2E).

Provides append-only audit event recording (supporting caller-owned SQLAlchemy
sessions for transaction atomicity as well as standalone transactions),
defensive secret-key rejection, safe HTTP request-context metadata extraction,
and paginated administrative retrieval APIs.
"""
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import math
import re
import uuid
from flask import g, has_request_context, request
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app.extensions import db
from app.models.audit_log import AuditLog

logger = logging.getLogger(__name__)

_MAX_ACTION_LENGTH = 100
_MAX_RESOURCE_TYPE_LENGTH = 64
_MAX_RESOURCE_ID_LENGTH = 64
_MAX_IP_ADDRESS_LENGTH = 45
_MAX_USER_AGENT_LENGTH = 512
_MAX_REQUEST_ID_LENGTH = 64
_MAX_PER_PAGE = 100

_AUDIT_ACTION_RE = re.compile(r'^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$')
_ACRONYM_BOUNDARY_RE = re.compile(r'([A-Z]+)([A-Z][a-z])')
_CAMEL_BOUNDARY_RE = re.compile(r'([a-z0-9])([A-Z])')
_KEY_SEP_RE = re.compile(r'[^a-z0-9]+')

_SENSITIVE_EXACT_KEYS = frozenset({
    'password',
    'passwd',
    'pwd',
    'passphrase',
    'password_hash',
    'current_password',
    'new_password',
    'old_password',
    'confirm_password',
    'access_token',
    'refresh_token',
    'id_token',
    'reset_token',
    'verification_token',
    'bearer_token',
    'auth_token',
    'session_token',
    'csrf_token',
    'xsrf_token',
    'token',
    'raw_token',
    'token_hash',
    'secret',
    'secret_key',
    'client_secret',
    'api_key',
    'private_key',
    'authorization',
    'authorization_header',
    'auth_header',
    'cookie',
    'cookies',
    'set_cookie',
    'jwt',
    'jti',
})

_SENSITIVE_COMPACT_KEYS = frozenset(
    key.replace('_', '') for key in _SENSITIVE_EXACT_KEYS
)

_ALWAYS_SENSITIVE_COMPONENTS = frozenset({
    'password',
    'passwd',
    'passphrase',
    'secret',
    'authorization',
    'cookie',
    'cookies',
    'jwt',
    'jti',
})

_ALWAYS_SENSITIVE_COMPACT_SUBSTRINGS = (
    'password',
    'passphrase',
    'secret',
    'authorization',
)

_SENSITIVE_TOKEN_QUALIFIERS = frozenset({
    'access',
    'refresh',
    'id',
    'reset',
    'verification',
    'verify',
    'bearer',
    'raw',
    'hash',
    'hashed',
    'digest',
    'auth',
    'session',
    'csrf',
    'xsrf',
    'oauth',
    'recovery',
    'action',
    'signed',
    'encrypted',
    'secret',
})

_SENSITIVE_KEY_QUALIFIERS = frozenset({
    'api',
    'private',
    'secret',
    'signing',
    'encryption',
    'master',
    'ssh',
    'pgp',
})


class AuditLoggingServiceError(RuntimeError):
    """Base exception for audit logging service failures."""


class AuditLoggingValidationError(AuditLoggingServiceError, ValueError):
    """Raised when audit event inputs or query filters fail validation."""


class SensitiveAuditDataError(AuditLoggingValidationError):
    """Raised when prohibited secret or credential fields are passed to an audit payload."""


class AuditLoggingPersistenceError(AuditLoggingServiceError):
    """Raised when persisting or querying audit logs fails due to a database error."""


@dataclass(frozen=True, slots=True)
class AuditLogRecord:
    """
    Frozen dataclass snapshot of a persisted AuditLog record containing
    detached copies of JSON payloads.
    """

    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    action: str
    resource_type: str | None
    resource_id: str | None
    description: str | None
    old_values: dict | None
    new_values: dict | None
    metadata: dict | None
    ip_address: str | None
    user_agent: str | None
    request_id: str | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class AuditLogListResult:
    """Paginated administrative audit log query result."""

    items: tuple[AuditLogRecord, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _validate_timezone_aware_datetime(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise AuditLoggingValidationError(f"{field_name} must be a datetime instance.")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise AuditLoggingValidationError(f"{field_name} must be timezone-aware.")
    return value.astimezone(timezone.utc)


def _strip_control_chars(value: str) -> str:
    return ''.join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)


def _sanitize_context_string(
    value: object,
    *,
    max_length: int,
    field_name: str,
    truncate: bool,
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise AuditLoggingValidationError(f"{field_name} must be a string or None.")
    cleaned = _strip_control_chars(value).strip()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        if truncate:
            return cleaned[:max_length]
        raise AuditLoggingValidationError(
            f"{field_name} exceeds maximum length of {max_length} characters."
        )
    return cleaned


def _normalize_audit_action(action: str) -> str:
    if not isinstance(action, str):
        raise AuditLoggingValidationError("action must be a string.")
    normalized = _strip_control_chars(action).strip()
    if not normalized:
        raise AuditLoggingValidationError("action cannot be empty.")
    if len(normalized) > _MAX_ACTION_LENGTH:
        raise AuditLoggingValidationError(
            f"action exceeds maximum length of {_MAX_ACTION_LENGTH} characters."
        )
    if _AUDIT_ACTION_RE.fullmatch(normalized) is None:
        raise AuditLoggingValidationError(
            "action must follow 'module.event' lowercase snake_case format."
        )
    return normalized


def _normalize_resource_id(value: uuid.UUID | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return str(value)
    return _sanitize_context_string(
        value,
        max_length=_MAX_RESOURCE_ID_LENGTH,
        field_name='resource_id',
        truncate=False,
    )


def _coerce_optional_actor_id(actor_user_id: uuid.UUID | str | None) -> uuid.UUID | None:
    if actor_user_id is None:
        return None
    if isinstance(actor_user_id, uuid.UUID):
        return actor_user_id
    if isinstance(actor_user_id, str):
        stripped = actor_user_id.strip()
        if not stripped:
            raise AuditLoggingValidationError("Invalid actor_user_id.")
        try:
            return uuid.UUID(stripped)
        except ValueError as exc:
            raise AuditLoggingValidationError("Invalid actor_user_id.") from exc
    raise AuditLoggingValidationError("Invalid actor_user_id.")


def _normalize_key_for_sensitive_check(key: str) -> str:
    acronym_split = _ACRONYM_BOUNDARY_RE.sub(r'\1_\2', key.strip())
    camel_split = _CAMEL_BOUNDARY_RE.sub(r'\1_\2', acronym_split)
    return _KEY_SEP_RE.sub('_', camel_split.lower()).strip('_')


def _is_sensitive_key(key: str) -> bool:
    normalized = _normalize_key_for_sensitive_check(key)
    if not normalized:
        return False

    if normalized in _SENSITIVE_EXACT_KEYS:
        return True

    compact = normalized.replace('_', '')
    if compact in _SENSITIVE_COMPACT_KEYS:
        return True

    if any(substr in compact for substr in _ALWAYS_SENSITIVE_COMPACT_SUBSTRINGS):
        return True

    parts = frozenset(part for part in normalized.split('_') if part)
    if not parts.isdisjoint(_ALWAYS_SENSITIVE_COMPONENTS):
        return True

    if ('token' in parts or 'tokens' in parts) and not parts.isdisjoint(_SENSITIVE_TOKEN_QUALIFIERS):
        return True

    if ('key' in parts or 'keys' in parts) and not parts.isdisjoint(_SENSITIVE_KEY_QUALIFIERS):
        return True

    return False


def _validate_json_value(value, *, path: str) -> object:
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AuditLoggingValidationError(
                f"Audit field '{path}' cannot contain non-finite floats."
            )
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return _ensure_utc(value).isoformat()
    if isinstance(value, (list, tuple)):
        return [
            _validate_json_value(item, path=f"{path}[{idx}]")
            for idx, item in enumerate(value)
        ]
    if isinstance(value, dict):
        sanitized_dict: dict[str, object] = {}
        for raw_key, nested_val in value.items():
            if not isinstance(raw_key, str):
                raise AuditLoggingValidationError(
                    f"Audit payload keys under '{path}' must be strings."
                )
            if _is_sensitive_key(raw_key):
                raise SensitiveAuditDataError(
                    f"Prohibited sensitive audit key '{raw_key}' detected at '{path}.{raw_key}'."
                )
            sanitized_dict[raw_key] = _validate_json_value(
                nested_val,
                path=f"{path}.{raw_key}",
            )
        return sanitized_dict

    raise AuditLoggingValidationError(
        f"Audit field '{path}' contains unsupported non-JSON value of type {type(value).__name__}."
    )


def _validate_structured_payload(payload: dict | None, field_name: str) -> dict | None:
    if payload is None:
        return None
    if not isinstance(payload, dict):
        raise AuditLoggingValidationError(f"{field_name} must be a dict or None.")
    validated = _validate_json_value(payload, path=field_name)
    # Round-trip sanity check to guarantee JSON-serializable payload
    try:
        json.dumps(validated, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AuditLoggingValidationError(
            f"{field_name} must be strictly JSON-serializable."
        ) from exc
    return validated


def _extract_request_context_defaults(
    *,
    ip_address: str | None,
    user_agent: str | None,
    request_id: str | None,
) -> tuple[str | None, str | None, str | None]:
    resolved_ip = _sanitize_context_string(
        ip_address,
        max_length=_MAX_IP_ADDRESS_LENGTH,
        field_name='ip_address',
        truncate=False,
    )
    resolved_ua = _sanitize_context_string(
        user_agent,
        max_length=_MAX_USER_AGENT_LENGTH,
        field_name='user_agent',
        truncate=True,
    )
    resolved_req_id = _sanitize_context_string(
        request_id,
        max_length=_MAX_REQUEST_ID_LENGTH,
        field_name='request_id',
        truncate=False,
    )

    if has_request_context():
        if resolved_ip is None:
            resolved_ip = _sanitize_context_string(
                request.remote_addr,
                max_length=_MAX_IP_ADDRESS_LENGTH,
                field_name='ip_address',
                truncate=True,
            )
        if resolved_ua is None:
            resolved_ua = _sanitize_context_string(
                request.headers.get('User-Agent'),
                max_length=_MAX_USER_AGENT_LENGTH,
                field_name='user_agent',
                truncate=True,
            )
        if resolved_req_id is None:
            server_request_id = g.get('request_id')
            if isinstance(server_request_id, uuid.UUID):
                server_request_id = str(server_request_id)
            if isinstance(server_request_id, str):
                resolved_req_id = _sanitize_context_string(
                    server_request_id,
                    max_length=_MAX_REQUEST_ID_LENGTH,
                    field_name='request_id',
                    truncate=True,
                )

    return resolved_ip, resolved_ua, resolved_req_id


def _build_audit_record_snapshot(entry: AuditLog) -> AuditLogRecord:
    return AuditLogRecord(
        id=entry.id,
        actor_user_id=entry.actor_user_id,
        action=entry.action,
        resource_type=entry.resource_type,
        resource_id=entry.resource_id,
        description=entry.description,
        old_values=copy.deepcopy(entry.old_values),
        new_values=copy.deepcopy(entry.new_values),
        metadata=copy.deepcopy(entry.event_metadata),
        ip_address=entry.ip_address,
        user_agent=entry.user_agent,
        request_id=entry.request_id,
        created_at=_ensure_utc(entry.created_at),
    )


def _validate_positive_int(
    value: int,
    *,
    field_name: str,
    minimum: int = 1,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AuditLoggingValidationError(f"{field_name} must be an integer.")
    if value < minimum:
        raise AuditLoggingValidationError(f"{field_name} must be at least {minimum}.")
    if maximum is not None and value > maximum:
        raise AuditLoggingValidationError(f"{field_name} cannot exceed {maximum}.")
    return value


def record_audit_event(
    action: str,
    *,
    actor_user_id: uuid.UUID | str | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | str | None = None,
    description: str | None = None,
    old_values: dict | None = None,
    new_values: dict | None = None,
    metadata: dict | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    request_id: str | None = None,
    session: Session | None = None,
    auto_populate_request_context: bool = True,
) -> AuditLogRecord:
    """
    Append an immutable AuditLog record.

    When `session` is provided, adds and flushes the record within the caller's
    existing SQLAlchemy Session without committing, rolling back, closing it,
    or touching Flask-SQLAlchemy's ambient `db.session`.

    When `session` is None, executes inside an isolated Session transaction
    bound to `db.engine`.
    """
    if session is not None and not isinstance(session, Session):
        raise TypeError("session must be an active SQLAlchemy Session or None.")
    if not isinstance(auto_populate_request_context, bool):
        raise TypeError("auto_populate_request_context must be a boolean.")

    normalized_action = _normalize_audit_action(action)
    coerced_actor_id = _coerce_optional_actor_id(actor_user_id)
    normalized_resource_type = _sanitize_context_string(
        resource_type,
        max_length=_MAX_RESOURCE_TYPE_LENGTH,
        field_name='resource_type',
        truncate=False,
    )
    normalized_resource_id = _normalize_resource_id(resource_id)

    normalized_description: str | None = None
    if description is not None:
        if not isinstance(description, str):
            raise AuditLoggingValidationError("description must be a string or None.")
        cleaned_desc = _strip_control_chars(description).strip()
        normalized_description = cleaned_desc or None

    validated_old = _validate_structured_payload(old_values, 'old_values')
    validated_new = _validate_structured_payload(new_values, 'new_values')
    validated_metadata = _validate_structured_payload(metadata, 'metadata')

    if auto_populate_request_context:
        resolved_ip, resolved_ua, resolved_req_id = _extract_request_context_defaults(
            ip_address=ip_address,
            user_agent=user_agent,
            request_id=request_id,
        )
    else:
        resolved_ip = _sanitize_context_string(
            ip_address,
            max_length=_MAX_IP_ADDRESS_LENGTH,
            field_name='ip_address',
            truncate=False,
        )
        resolved_ua = _sanitize_context_string(
            user_agent,
            max_length=_MAX_USER_AGENT_LENGTH,
            field_name='user_agent',
            truncate=True,
        )
        resolved_req_id = _sanitize_context_string(
            request_id,
            max_length=_MAX_REQUEST_ID_LENGTH,
            field_name='request_id',
            truncate=False,
        )

    entry = AuditLog(
        actor_user_id=coerced_actor_id,
        action=normalized_action,
        resource_type=normalized_resource_type,
        resource_id=normalized_resource_id,
        description=normalized_description,
        old_values=validated_old,
        new_values=validated_new,
        event_metadata=validated_metadata,
        ip_address=resolved_ip,
        user_agent=resolved_ua,
        request_id=resolved_req_id,
    )

    try:
        if session is not None:
            session.add(entry)
            session.flush()
            session.refresh(entry)
            return _build_audit_record_snapshot(entry)

        with Session(bind=db.engine, expire_on_commit=False) as standalone_session:
            with standalone_session.begin():
                standalone_session.add(entry)
                standalone_session.flush()
                standalone_session.refresh(entry)
            return _build_audit_record_snapshot(entry)
    except SQLAlchemyError as exc:
        logger.error(
            "Failed to persist audit event (action=%s, error=%s).",
            normalized_action,
            type(exc).__name__,
        )
        raise AuditLoggingPersistenceError(
            "Could not persist audit event due to a database error."
        ) from exc


def list_audit_logs(
    *,
    actor_user_id: uuid.UUID | str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    page: int = 1,
    per_page: int = 20,
) -> AuditLogListResult:
    """
    Query audit log records with optional filtering by actor, action, resource,
    and timezone-aware date range, ordered deterministically newest-first.
    """
    validated_page = _validate_positive_int(page, field_name='page', minimum=1)
    validated_per_page = _validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=_MAX_PER_PAGE,
    )

    coerced_actor_id = _coerce_optional_actor_id(actor_user_id)

    normalized_action: str | None = None
    if action is not None:
        if not isinstance(action, str):
            raise AuditLoggingValidationError("action filter must be a string.")
        cleaned_action = _strip_control_chars(action).strip()
        if cleaned_action:
            normalized_action = _normalize_audit_action(cleaned_action)

    normalized_resource_type = _sanitize_context_string(
        resource_type,
        max_length=_MAX_RESOURCE_TYPE_LENGTH,
        field_name='resource_type',
        truncate=False,
    )
    normalized_resource_id = _normalize_resource_id(resource_id)

    utc_from = (
        _validate_timezone_aware_datetime(created_from, 'created_from')
        if created_from is not None
        else None
    )
    utc_to = (
        _validate_timezone_aware_datetime(created_to, 'created_to')
        if created_to is not None
        else None
    )
    if utc_from is not None and utc_to is not None and utc_from > utc_to:
        raise AuditLoggingValidationError(
            "created_from cannot be later than created_to."
        )

    filters = []
    if coerced_actor_id is not None:
        filters.append(AuditLog.actor_user_id == coerced_actor_id)
    if normalized_action is not None:
        filters.append(AuditLog.action == normalized_action)
    if normalized_resource_type is not None:
        filters.append(AuditLog.resource_type == normalized_resource_type)
    if normalized_resource_id is not None:
        filters.append(AuditLog.resource_id == normalized_resource_id)
    if utc_from is not None:
        filters.append(AuditLog.created_at >= utc_from)
    if utc_to is not None:
        filters.append(AuditLog.created_at <= utc_to)

    try:
        with Session(bind=db.engine, expire_on_commit=False) as read_session:
            total = int(
                read_session.execute(
                    select(func.count(AuditLog.id)).where(*filters)
                ).scalar_one()
            )
            entries = read_session.execute(
                select(AuditLog)
                .where(*filters)
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .offset((validated_page - 1) * validated_per_page)
                .limit(validated_per_page)
            ).scalars().all()
    except SQLAlchemyError as exc:
        logger.error(
            "Failed to query audit logs (error=%s).",
            type(exc).__name__,
        )
        raise AuditLoggingPersistenceError(
            "Could not retrieve audit logs due to a database error."
        ) from exc

    total_pages = (total + validated_per_page - 1) // validated_per_page if total > 0 else 0
    items = tuple(_build_audit_record_snapshot(entry) for entry in entries)

    return AuditLogListResult(
        items=items,
        total=total,
        page=validated_page,
        per_page=validated_per_page,
        total_pages=total_pages,
    )


def get_resource_audit_history(
    resource_type: str,
    resource_id: uuid.UUID | str,
    *,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    page: int = 1,
    per_page: int = 20,
) -> AuditLogListResult:
    """
    Retrieve chronological audit history for a specific affected resource.
    """
    normalized_type = _sanitize_context_string(
        resource_type,
        max_length=_MAX_RESOURCE_TYPE_LENGTH,
        field_name='resource_type',
        truncate=False,
    )
    if normalized_type is None:
        raise AuditLoggingValidationError("resource_type is required.")

    normalized_id = _normalize_resource_id(resource_id)
    if normalized_id is None:
        raise AuditLoggingValidationError("resource_id is required.")

    return list_audit_logs(
        resource_type=normalized_type,
        resource_id=normalized_id,
        created_from=created_from,
        created_to=created_to,
        page=page,
        per_page=per_page,
    )
