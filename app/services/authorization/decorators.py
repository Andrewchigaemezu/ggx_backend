"""
Flask route authorization decorators for GGX Backend (Phase 2C).

Provides `@require_permissions`, `@require_roles`, and `@require_verified_email`
integrated with Flask-JWT-Extended verification, callbacks, and
database-authoritative RBAC resolution.
"""
from functools import wraps
from flask import current_app, g, jsonify, request
from flask_jwt_extended import get_current_user, verify_jwt_in_request
from flask_jwt_extended.config import config as jwt_config
from app.models.permission import Permission
from app.services.authorization.authorization_service import (
    AuthorizationServiceError,
    _normalize_role_name,
    get_user_permissions,
    get_user_roles,
)


def _error_response(error_code: str, message: str, status_code: int):
    return jsonify({
        'status': 'error',
        'error': error_code,
        'message': message,
    }), status_code


def _is_exempt_method() -> bool:
    return request.method in jwt_config.exempt_methods


def _resolve_authenticated_user():
    """
    Ensure JWT verification has succeeded for the current request and return the
    loaded User instance via `get_current_user()`.
    """
    if not g.get('_jwt_extended_jwt'):
        verify_jwt_in_request()

    user = get_current_user()
    if user is None or getattr(user, 'id', None) is None:
        return None, _error_response(
            'user_not_found',
            'Authenticated user could not be loaded.',
            401,
        )
    return user, None


def require_permissions(*permissions: str, require_all: bool = True):
    """
    Require the authenticated user to hold the specified database permissions.

    Validates permission name syntax (`module.action`) at decoration time and
    resolves effective permissions from PostgreSQL on each request.
    """
    if not isinstance(require_all, bool):
        raise TypeError("require_all must be a boolean.")
    if not permissions:
        raise ValueError("At least one permission must be specified.")

    normalized_permissions: list[str] = []
    for permission in permissions:
        norm_name, _ = Permission._parse_and_validate_name(permission)
        normalized_permissions.append(norm_name)
    required_permissions = frozenset(normalized_permissions)

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if _is_exempt_method():
                return current_app.ensure_sync(fn)(*args, **kwargs)

            user, error_response = _resolve_authenticated_user()
            if error_response is not None:
                return error_response

            try:
                effective_permissions = get_user_permissions(user.id)
            except AuthorizationServiceError:
                return _error_response(
                    'authorization_check_failed',
                    'Authorization could not be completed.',
                    500,
                )

            has_access = (
                required_permissions <= effective_permissions
                if require_all
                else not required_permissions.isdisjoint(effective_permissions)
            )
            if not has_access:
                return _error_response(
                    'insufficient_permissions',
                    'You do not have permission to perform this action.',
                    403,
                )

            return current_app.ensure_sync(fn)(*args, **kwargs)

        return wrapper

    return decorator


def require_roles(*roles: str, require_all: bool = False):
    """
    Require the authenticated user to hold the specified database roles.

    Validates role name format at decoration time and resolves assigned roles
    from PostgreSQL on each request. Defaults to ANY semantics (`require_all=False`).
    """
    if not isinstance(require_all, bool):
        raise TypeError("require_all must be a boolean.")
    if not roles:
        raise ValueError("At least one role must be specified.")

    normalized_roles: list[str] = []
    for role in roles:
        if not isinstance(role, str):
            raise TypeError("Role name must be a string.")
        normalized_roles.append(_normalize_role_name(role))
    required_roles = frozenset(normalized_roles)

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if _is_exempt_method():
                return current_app.ensure_sync(fn)(*args, **kwargs)

            user, error_response = _resolve_authenticated_user()
            if error_response is not None:
                return error_response

            try:
                assigned_roles = frozenset(get_user_roles(user.id))
            except AuthorizationServiceError:
                return _error_response(
                    'authorization_check_failed',
                    'Authorization could not be completed.',
                    500,
                )

            has_access = (
                required_roles <= assigned_roles
                if require_all
                else not required_roles.isdisjoint(assigned_roles)
            )
            if not has_access:
                return _error_response(
                    'insufficient_role',
                    'You do not have the required role to perform this action.',
                    403,
                )

            return current_app.ensure_sync(fn)(*args, **kwargs)

        return wrapper

    return decorator


def require_verified_email(fn):
    """
    Require the authenticated user to have a verified email address
    (`email_verified_at IS NOT NULL`).
    """
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if _is_exempt_method():
            return current_app.ensure_sync(fn)(*args, **kwargs)

        user, error_response = _resolve_authenticated_user()
        if error_response is not None:
            return error_response

        if getattr(user, 'email_verified_at', None) is None:
            return _error_response(
                'email_not_verified',
                'Email address must be verified to perform this action.',
                403,
            )

        return current_app.ensure_sync(fn)(*args, **kwargs)

    return wrapper
