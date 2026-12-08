"""
User Management HTTP API blueprint for GGX Backend (`/api/users`).

Exposes self-service profile retrieval/updates (`profiles.view_own`,
`profiles.update_own`), administrative user listing and detail retrieval
(`users.view_all`), and atomic account-status transitions (`users.manage_status`).
"""
from flask import Blueprint, jsonify, request
from flask_jwt_extended import get_jwt_identity
from app.services.authorization import require_permissions
from app.services.user_management import (
    AdminUserRecord,
    DuplicateUsernameError,
    InvalidStatusTransitionError,
    UserManagementPersistenceError,
    UserManagementServiceError,
    UserManagementValidationError,
    UserNotFoundError,
    UserProfileSnapshot,
    get_own_profile,
    get_user_detail,
    list_users,
    update_own_profile,
    update_user_account_status,
)

users_bp = Blueprint('users', __name__, url_prefix='/api/users')

_UPDATABLE_PROFILE_FIELDS = frozenset({
    'first_name',
    'last_name',
    'username',
    'avatar_url',
})
_STATUS_UPDATE_FIELDS = frozenset({'account_status'})


def _error_response(error_code: str, message: str, status_code: int):
    return jsonify({
        'status': 'error',
        'error': error_code,
        'message': message,
    }), status_code


def _get_json_body() -> dict | None:
    if not request.is_json:
        return None
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None
    return payload


def _parse_int_query_param(name: str, default: int) -> int:
    raw_value = request.args.get(name)
    if raw_value is None:
        return default
    stripped = raw_value.strip()
    if not stripped:
        raise UserManagementValidationError(f"{name} must be an integer.")
    try:
        return int(stripped, 10)
    except ValueError as exc:
        raise UserManagementValidationError(f"{name} must be an integer.") from exc


def _serialize_profile(profile: UserProfileSnapshot) -> dict:
    return {
        'id': str(profile.user_id),
        'email': profile.email,
        'username': profile.username,
        'first_name': profile.first_name,
        'last_name': profile.last_name,
        'avatar_url': profile.avatar_url,
        'email_verified': profile.email_verified,
        'email_verified_at': (
            profile.email_verified_at.isoformat()
            if profile.email_verified_at is not None
            else None
        ),
        'account_status': profile.account_status,
        'roles': list(profile.roles),
        'created_at': profile.created_at.isoformat(),
        'updated_at': profile.updated_at.isoformat(),
    }


def _serialize_admin_user(user: AdminUserRecord) -> dict:
    return {
        'id': str(user.user_id),
        'email': user.email,
        'username': user.username,
        'first_name': user.first_name,
        'last_name': user.last_name,
        'avatar_url': user.avatar_url,
        'account_status': user.account_status,
        'email_verified': user.email_verified,
        'email_verified_at': (
            user.email_verified_at.isoformat()
            if user.email_verified_at is not None
            else None
        ),
        'last_login_at': (
            user.last_login_at.isoformat()
            if user.last_login_at is not None
            else None
        ),
        'created_at': user.created_at.isoformat(),
        'updated_at': user.updated_at.isoformat(),
        'roles': list(user.roles),
    }


@users_bp.route('/me', methods=['GET'])
@require_permissions('profiles.view_own')
def retrieve_own_profile():
    """Retrieve the currently authenticated user's profile."""
    user_id = get_jwt_identity()

    try:
        profile = get_own_profile(user_id=user_id)
    except UserManagementValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except UserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except (UserManagementPersistenceError, UserManagementServiceError):
        return _error_response(
            'profile_lookup_failed',
            'Could not retrieve user profile.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'user': _serialize_profile(profile),
        },
    }), 200


@users_bp.route('/me', methods=['PATCH'])
@require_permissions('profiles.update_own')
def update_authenticated_profile():
    """Update permitted personal profile fields for the authenticated user."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    if not payload:
        return _error_response(
            'validation_error',
            'At least one profile field must be provided for update.',
            400,
        )

    disallowed_fields = sorted(set(payload.keys()) - _UPDATABLE_PROFILE_FIELDS)
    if disallowed_fields:
        return _error_response(
            'validation_error',
            f"Unsupported or restricted fields: {', '.join(disallowed_fields)}.",
            400,
        )

    user_id = get_jwt_identity()
    updates = {key: payload[key] for key in payload if key in _UPDATABLE_PROFILE_FIELDS}

    try:
        profile = update_own_profile(user_id=user_id, **updates)
    except UserManagementValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except DuplicateUsernameError as exc:
        return _error_response('username_already_exists', str(exc), 409)
    except UserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except (UserManagementPersistenceError, UserManagementServiceError):
        return _error_response(
            'profile_update_failed',
            'Could not update user profile.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'Profile updated successfully.',
        'data': {
            'user': _serialize_profile(profile),
        },
    }), 200


@users_bp.route('', methods=['GET'])
@require_permissions('users.view_all')
def list_managed_users():
    """List users for authorized staff with optional search, status filter, and pagination."""
    try:
        page = _parse_int_query_param('page', 1)
        per_page = _parse_int_query_param('per_page', 20)
        result = list_users(
            search=request.args.get('search'),
            account_status=request.args.get('account_status'),
            page=page,
            per_page=per_page,
        )
    except UserManagementValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except (UserManagementPersistenceError, UserManagementServiceError):
        return _error_response(
            'user_listing_failed',
            'Could not retrieve users.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'users': [_serialize_admin_user(user) for user in result.items],
            'pagination': {
                'total': result.total,
                'page': result.page,
                'per_page': result.per_page,
                'total_pages': result.total_pages,
            },
        },
    }), 200


@users_bp.route('/<user_id>', methods=['GET'])
@require_permissions('users.view_all')
def retrieve_managed_user(user_id: str):
    """Retrieve administrative user details by UUID."""
    try:
        user = get_user_detail(user_id=user_id)
    except UserManagementValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except UserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except (UserManagementPersistenceError, UserManagementServiceError):
        return _error_response(
            'user_lookup_failed',
            'Could not retrieve user details.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'user': _serialize_admin_user(user),
        },
    }), 200


@users_bp.route('/<user_id>/status', methods=['PATCH'])
@require_permissions('users.manage_status')
def change_managed_user_status(user_id: str):
    """Suspend, deactivate, or reactivate a user account atomically."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    unexpected_fields = sorted(set(payload.keys()) - _STATUS_UPDATE_FIELDS)
    if unexpected_fields:
        return _error_response(
            'validation_error',
            f"Unsupported fields: {', '.join(unexpected_fields)}.",
            400,
        )

    if 'account_status' not in payload or payload['account_status'] is None:
        return _error_response(
            'validation_error',
            'Missing required field: account_status.',
            400,
        )

    actor_user_id = get_jwt_identity()

    try:
        result = update_user_account_status(
            user_id=user_id,
            new_status=payload['account_status'],
            actor_user_id=actor_user_id,
        )
    except UserManagementValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except UserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except InvalidStatusTransitionError as exc:
        return _error_response('invalid_status_transition', str(exc), 409)
    except (UserManagementPersistenceError, UserManagementServiceError):
        return _error_response(
            'status_update_failed',
            'Could not update user account status.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': f"User account status updated to '{result.account_status}'.",
        'data': {
            'user_id': str(result.user_id),
            'previous_status': result.previous_status,
            'account_status': result.account_status,
            'sessions_invalidated': result.sessions_invalidated,
            'updated_at': result.updated_at.isoformat(),
        },
    }), 200
