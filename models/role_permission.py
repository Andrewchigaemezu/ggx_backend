"""
RolePermission model module.

Defines the RolePermission entity representing the many-to-many mapping between roles and permissions in the GGX marketplace.
"""
import uuid
from sqlalchemy import Index, UniqueConstraint, func
from app.extensions import db


class RolePermission(db.Model):
    """
    RolePermission entity representing the assignment of a permission to a role.
    Enforces uniqueness per role-permission pair and tracks assignment metadata.
    """
    __tablename__ = 'role_permissions'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # Reference to the assigned role
    role_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'roles.id',
            ondelete='CASCADE',
            name='fk_role_permissions_role_id_roles'
        ),
        nullable=False
    )

    # Reference to the assigned permission
    permission_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'permissions.id',
            ondelete='CASCADE',
            name='fk_role_permissions_permission_id_permissions'
        ),
        nullable=False
    )

    # Timestamp when the permission was assigned to the role
    assigned_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    # Optional reference to the user/admin who performed the permission assignment
    assigned_by = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='SET NULL',
            name='fk_role_permissions_assigned_by_users'
        ),
        nullable=True
    )

    # Table constraints and indexes
    __table_args__ = (
        # Prevent duplicate assignment of the same permission to a role
        # Note: Composite unique constraint creates an underlying unique index on (role_id, permission_id),
        # which also efficiently serves queries filtering by role_id alone (leftmost prefix).
        UniqueConstraint(
            'role_id',
            'permission_id',
            name='uq_role_permissions_role_id_permission_id'
        ),
        # Dedicated index for looking up roles that possess a specific permission
        Index(
            'idx_role_permissions_permission_id',
            permission_id
        ),
    )

    # Relationships
    role = db.relationship(
        'Role',
        foreign_keys=[role_id],
        back_populates='role_permissions'
    )

    permission = db.relationship(
        'Permission',
        foreign_keys=[permission_id],
        back_populates='role_permissions'
    )

    assigner = db.relationship(
        'User',
        foreign_keys=[assigned_by]
    )

    def __repr__(self) -> str:
        return f"<RolePermission role_id={self.role_id} permission_id={self.permission_id}>"
