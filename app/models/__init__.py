"""
Models package.

Database models are exported here for easy access and discovery.
"""
from app.models.user import User, AccountStatus
from app.models.role import Role, SystemRole
from app.models.permission import Permission
from app.models.user_role import UserRole
from app.models.role_permission import RolePermission
from app.models.token_blocklist import TokenBlocklist, TokenType
from app.models.user_action_token import UserActionToken, UserActionTokenPurpose
from app.models.audit_log import AuditLog, AuditLogImmutabilityError
from app.models._catalogue_utils import (
    CatalogueConfigVersionImmutabilityError,
    CatalogueImmutabilityError,
)
from app.models.game import Game
from app.models.platform import Platform
from app.models.game_platform import GamePlatform
from app.models.game_listing_field import FieldScope, FieldType, GameListingField
from app.models.game_listing_field_option import GameListingFieldOption
from app.models.game_platform_field_override import GamePlatformFieldOverride
from app.models.game_platform_field_option_override import GamePlatformFieldOptionOverride
from app.models.game_platform_config_version import GamePlatformConfigVersion

__all__ = [
    'User',
    'AccountStatus',
    'Role',
    'SystemRole',
    'Permission',
    'UserRole',
    'RolePermission',
    'TokenBlocklist',
    'TokenType',
    'UserActionToken',
    'UserActionTokenPurpose',
    'AuditLog',
    'AuditLogImmutabilityError',
    'CatalogueImmutabilityError',
    'CatalogueConfigVersionImmutabilityError',
    'Game',
    'Platform',
    'GamePlatform',
    'GameListingField',
    'FieldType',
    'FieldScope',
    'GameListingFieldOption',
    'GamePlatformFieldOverride',
    'GamePlatformFieldOptionOverride',
    'GamePlatformConfigVersion',
]
