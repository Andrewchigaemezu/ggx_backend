"""
Permission model module.

Defines the Permission entity representing granular authorization actions in the GGX marketplace.
"""
import re
import uuid
from sqlalchemy import CheckConstraint, Index, func
from sqlalchemy.orm import synonym, validates
from app.extensions import db

# Pattern enforcing lowercase snake_case naming conventions for module and action
SNAKE_CASE_PATTERN = re.compile(r'^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$')


class Permission(db.Model):
    """
    Permission entity representing fine-grained system capabilities in GGX.
    Names follow the format: 'module.action' (e.g. 'listing.create', 'user.suspend').
    """
    __tablename__ = 'permissions'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # Permission name: mapped to column 'name', managed via 'name' synonym descriptor
    _name = db.Column(
        'name',
        db.String(100),
        nullable=False
    )

    # Optional description of the permission scope
    description = db.Column(
        db.Text,
        nullable=True
    )

    # System module: derived from permission name (e.g. 'listing', 'transaction', 'user')
    module = db.Column(
        db.String(50),
        nullable=False
    )

    # Audit timestamps
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )

    # Table constraints and indexes
    __table_args__ = (
        # Enforce case-insensitive uniqueness on permission name
        Index(
            'uq_permissions_name_lower',
            func.lower(_name),
            unique=True
        ),
        # Ensure name is not empty or whitespace-only at database level
        CheckConstraint(
            "length(trim(name)) > 0",
            name='ck_permissions_name_not_empty'
        ),
        # Ensure module is not empty or whitespace-only at database level
        CheckConstraint(
            "length(trim(module)) > 0",
            name='ck_permissions_module_not_empty'
        ),
        # PostgreSQL constraint ensuring module equals the portion of name before the first dot
        CheckConstraint(
            "module = split_part(name, '.', 1)",
            name='ck_permissions_module_matches_name'
        ),
    )

    # Relationships
    role_permissions = db.relationship(
        'RolePermission',
        foreign_keys='RolePermission.permission_id',
        back_populates='permission',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    @classmethod
    def _validate_module_value(cls, value: str) -> str:
        """
        Validate module string:
        - Must be a string.
        - Strip leading and trailing whitespace.
        - Normalize to lowercase.
        - Must not be empty.
        - Must not exceed 50 characters.
        - Must follow lowercase snake_case conventions.
        """
        if not isinstance(value, str):
            raise TypeError("Module must be a string")
        norm_mod = value.strip().lower()
        if not norm_mod:
            raise ValueError("Module cannot be empty")
        if len(norm_mod) > 50:
            raise ValueError(
                f"Module '{norm_mod}' exceeds maximum length of 50 characters ({len(norm_mod)} characters)."
            )
        if not SNAKE_CASE_PATTERN.fullmatch(norm_mod):
            raise ValueError(
                f"Invalid module '{norm_mod}'. Module must follow lowercase snake_case conventions."
            )
        return norm_mod

    @classmethod
    def _parse_and_validate_name(cls, name: str):
        """
        Authoritative validation path for permission names:
        - Must be a string.
        - Strip leading and trailing whitespace.
        - Normalize to lowercase.
        - Must not be empty.
        - Must not exceed 100 characters.
        - Must contain exactly one separating dot.
        - Derived module must not exceed 50 characters.
        - Both module and action must follow lowercase snake_case conventions.

        Returns a tuple of (normalized_name, derived_module).
        """
        if not isinstance(name, str):
            raise TypeError("Permission name must be a string")
        norm_name = name.strip().lower()
        if not norm_name:
            raise ValueError("Permission name cannot be empty")
        if len(norm_name) > 100:
            raise ValueError(
                f"Permission name exceeds maximum length of 100 characters ({len(norm_name)} characters)."
            )
        parts = norm_name.split('.')
        if len(parts) != 2:
            raise ValueError(
                f"Invalid permission name '{name}'. Permission names must follow "
                "the format 'module.action' with exactly one separating dot."
            )
        derived_module, action = parts[0], parts[1]

        # Validate derived module using module validator
        cls._validate_module_value(derived_module)

        if not SNAKE_CASE_PATTERN.fullmatch(action):
            raise ValueError(
                f"Invalid action '{action}' in permission name '{name}'. "
                "Action must follow lowercase snake_case conventions."
            )
        return norm_name, derived_module

    def _get_name(self) -> str:
        return self._name

    def _set_name(self, value: str) -> None:
        norm_name, derived_module = self._parse_and_validate_name(value)
        self._name = norm_name
        self.module = derived_module

    # Public 'name' attribute as a synonym for '_name' with descriptor getter and setter
    name = synonym('_name', descriptor=property(_get_name, _set_name))

    @validates('module')
    def validate_module(self, key, value):
        """
        Validate module attribute:
        - Validates type, whitespace, lowercase, non-empty, length <= 50, and snake_case format.
        - Rejects values that conflict with the current permission name if set.
        """
        norm_mod = self._validate_module_value(value)
        if self._name is not None and '.' in self._name:
            derived_mod = self._name.split('.', 1)[0]
            if norm_mod != derived_mod:
                raise ValueError(
                    f"Supplied module '{value}' does not match module "
                    f"'{derived_mod}' derived from permission name '{self._name}'."
                )
        return norm_mod

    def __init__(self, **kwargs):
        """
        Initialize a Permission instance:
        - Permission name is required.
        - Name parsing and module derivation occur via _parse_and_validate_name (invoked by name setter).
        - Validates that an explicitly supplied module matches the derived module.
        - UUID generation is handled by the column default.
        """
        if 'name' not in kwargs or kwargs['name'] is None:
            raise ValueError("Permission name is required.")

        supplied_module = kwargs.pop('module', None)
        super().__init__(**kwargs)

        if supplied_module is not None:
            norm_supplied = self._validate_module_value(supplied_module)
            if norm_supplied != self.module:
                raise ValueError(
                    f"Supplied module '{supplied_module}' does not match module "
                    f"'{self.module}' derived from permission name '{self.name}'."
                )

    def __repr__(self) -> str:
        return f"<Permission {self.name} ({self.id})>"
