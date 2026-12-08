"""
Audit Logs HTTP API blueprint for GGX Backend (`/api/audit-logs`).

Exposes paginated, filtered administrative audit-log retrieval protected by
`audit_logs.view` permission.
"""
from datetime import datetime
from flask import Blueprint, jsonify, request
from app.services.audit_logging import (
    AuditLogRecord,
    AuditLoggingPersistenceError,
    AuditLoggingServiceError,
    AuditLoggingValidationError,
    list_audit_logs,
)
from app.services.authorization import require_permissions

audit_logs_bp = Blueprint('audit_logs', __name__, url_prefix='/api/audit-logs')


def _error_response(error_code: str, message: str, status_code: int):
    return jsonify({
        'status': 'error',
        'error': error_code,
        'message': message,
    }), status_code


def _parse_int_query_param(name: str, default: int) -> int:
    raw_value = request.args.get(name)
    if raw_value is None:
        return default
    stripped = raw_value.strip()
    if not stripped:
        raise AuditLoggingValidationError(f"{name} must be an integer.")
    try:
        return int(stripped, 10)
    except ValueError as exc:
        raise AuditLoggingValidationError(f"{name} must be an integer.") from exc


def _parse_optional_str_param(name: str) -> str | None:
    raw_value = request.args.get(name)
    if raw_value is None:
        return None
    stripped = raw_value.strip()
    return stripped or None


def _parse_optional_iso_datetime(name: str) -> datetime | None:
    raw_value = _parse_optional_str_param(name)
    if raw_value is None:
        return None
    normalized = raw_value[:-1] + '+00:00' if raw_value.endswith(('Z', 'z')) else raw_value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise AuditLoggingValidationError(
            f"{name} must be a valid ISO-8601 timestamp with timezone."
        ) from exc
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        raise AuditLoggingValidationError(
            f"{name} must include a timezone offset or 'Z'."
        )
    return parsed


def _serialize_audit_log(record: AuditLogRecord) -> dict:
    return {
        'id': str(record.id),
        'actor_user_id': (
            str(record.actor_user_id)
            if record.actor_user_id is not None
            else None
        ),
        'action': record.action,
        'resource_type': record.resource_type,
        'resource_id': record.resource_id,
        'description': record.description,
        'old_values': record.old_values,
        'new_values': record.new_values,
        'metadata': record.metadata,
        'ip_address': record.ip_address,
        'user_agent': record.user_agent,
        'request_id': record.request_id,
        'created_at': record.created_at.isoformat(),
    }


@audit_logs_bp.route('', methods=['GET'])
@require_permissions('audit_logs.view')
def retrieve_audit_logs():
    """List audit logs for authorized staff with filtering and pagination."""
    try:
        page = _parse_int_query_param('page', 1)
        per_page = _parse_int_query_param('per_page', 20)
        created_from = _parse_optional_iso_datetime('created_from')
        created_to = _parse_optional_iso_datetime('created_to')
        result = list_audit_logs(
            actor_user_id=_parse_optional_str_param('actor_user_id'),
            action=_parse_optional_str_param('action'),
            resource_type=_parse_optional_str_param('resource_type'),
            resource_id=_parse_optional_str_param('resource_id'),
            created_from=created_from,
            created_to=created_to,
            page=page,
            per_page=per_page,
        )
    except AuditLoggingValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except (AuditLoggingPersistenceError, AuditLoggingServiceError):
        return _error_response(
            'audit_log_lookup_failed',
            'Could not retrieve audit logs.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'audit_logs': [_serialize_audit_log(item) for item in result.items],
            'pagination': {
                'total': result.total,
                'page': result.page,
                'per_page': result.per_page,
                'total_pages': result.total_pages,
            },
        },
    }), 200
