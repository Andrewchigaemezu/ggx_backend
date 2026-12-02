"""
Role model module.

Defines the Role entity representing authorization roles in the GGX marketplace.
"""
import re
import uuid
from sqlalchemy import CheckConstraint, Index, func
from sqlalchemy.orm import validates
from sqlalchemy.sql import expression
from app.extensions import db


class SystemRole:
    """Planned foundational system roles for GGX."""
    BUYER = 'buyer'
    SELLER = 'seller'
    OPERATIONS_STAFF = 'operations_staff'
    SUPER_ADMIN = 'super_admin'

    ALL = (BUYER, SELLER, OPERATIONS_STAFF, SUPER_ADMIN)


# Pattern enforcing lowercase snake_case naming convention
SNAKE_CASE_PATTERN = re.compile(r'^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$')


class Role(db.Model):
    """
    Role entity representing access roles in GGX.
    """
    __tablename__ = 'roles'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # Role name: required, normalized to lowercase snake_case
    # Uniqueness (including case-insensitive) is enforced via uq_roles_name_lower
    name = db.Column(
        db.String(50),
        nullable=False
    )

    # Optional description of role capabilities
    description = db.Column(
        db.Text,
        nullable=True
    )

    # Flag identifying foundational GGX platform roles
    is_system = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=expression.false()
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
        # Ensure role name is not empty or whitespace-only at database level
        CheckConstraint(
            "length(trim(name)) > 0",
            name='ck_roles_name_not_empty'
        ),
        # Enforce case-insensitive uniqueness at database level
        Index(
            'uq_roles_name_lower',
            func.lower(name),
            unique=True
        ),
    )

    # Relationships
    user_roles = db.relationship(
        'UserRole',
        foreign_keys='UserRole.role_id',
        back_populates='role',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    role_permissions = db.relationship(
        'RolePermission',
        foreign_keys='RolePermission.role_id',
        back_populates='role',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    @validates('name')
    def validate_name(self, key, value):
        """
        Validate and normalize role name:
        - Must be a string (rejects non-strings, including None).
        - Stripped of leading and trailing whitespace.
        - Normalized to lowercase.
        - Must not be empty.
        - Must not exceed 50 characters.
        - Must follow lowercase snake_case conventions using fullmatch.
        """
        if not isinstance(value, str):
            raise TypeError("Role name must be a string")
        norm_name = value.strip().lower()
        if not norm_name:
            raise ValueError("Role name cannot be empty")
        if len(norm_name) > 50:
            raise ValueError(
                f"Role name exceeds maximum length of 50 characters ({len(norm_name)} characters)."
            )
        if not SNAKE_CASE_PATTERN.fullmatch(norm_name):
            raise ValueError(
                f"Invalid role name '{norm_name}'. Role names must follow lowercase snake_case "
                "(e.g., 'buyer', 'seller', 'operations_staff', 'super_admin')."
            )
        return norm_name

    def __repr__(self) -> str:
        return f"<Role {self.name} ({self.id})>"
