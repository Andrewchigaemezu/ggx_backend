"""
User Management services package for GGX Backend (Phase 2D).

Exports self-service profile operations, administrative user lookup/listing,
atomic account-status transitions, result dataclasses, and domain exceptions.
"""
from app.services.user_management.user_management_service import (
    AccountStatusUpdateResult,
    AdminUserRecord,
    DuplicateUsernameError,
    InvalidStatusTransitionError,
    UserListResult,
    UserManagementPersistenceError,
    UserManagementServiceError,
    UserManagementValidationError,
    UserNotFoundError,
    UserProfileSnapshot,
    deactivate_user_account,
    get_own_profile,
    get_user_detail,
    list_users,
    reactivate_user_account,
    suspend_user_account,
    update_own_profile,
    update_user_account_status,
)

__all__ = [
    'UserManagementServiceError',
    'UserManagementValidationError',
    'UserManagementPersistenceError',
    'UserNotFoundError',
    'DuplicateUsernameError',
    'InvalidStatusTransitionError',
    'UserProfileSnapshot',
    'AdminUserRecord',
    'UserListResult',
    'AccountStatusUpdateResult',
    'get_own_profile',
    'update_own_profile',
    'list_users',
    'get_user_detail',
    'update_user_account_status',
    'suspend_user_account',
    'deactivate_user_account',
    'reactivate_user_account',
]
