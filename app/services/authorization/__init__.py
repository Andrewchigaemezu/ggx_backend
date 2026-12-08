"""
Authorization services package for GGX Backend (Phase 2C).

Exports database-authoritative RBAC resolution, role assignment/revocation
services, result types, exceptions, and route authorization decorators.
"""
from app.services.authorization.authorization_service import (
    AuthorizationPersistenceError,
    AuthorizationServiceError,
    AuthorizationUserNotFoundError,
    AuthorizationValidationError,
    RoleAlreadyAssignedError,
    RoleAssignmentResult,
    RoleNotAssignedError,
    RoleNotFoundError,
    RoleRevocationResult,
    assign_role_to_user,
    get_user_permissions,
    get_user_roles,
    revoke_role_from_user,
    user_has_role,
)
from app.services.authorization.decorators import (
    require_permissions,
    require_roles,
    require_verified_email,
)

__all__ = [
    'AuthorizationServiceError',
    'AuthorizationValidationError',
    'AuthorizationPersistenceError',
    'AuthorizationUserNotFoundError',
    'RoleNotFoundError',
    'RoleAlreadyAssignedError',
    'RoleNotAssignedError',
    'RoleAssignmentResult',
    'RoleRevocationResult',
    'get_user_roles',
    'get_user_permissions',
    'user_has_role',
    'assign_role_to_user',
    'revoke_role_from_user',
    'require_permissions',
    'require_roles',
    'require_verified_email',
]
