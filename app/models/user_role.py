"""
UserRole model module.

Defines the UserRole entity representing the many-to-many mapping between users and roles in the GGX marketplace.
"""
import uuid
from sqlalchemy import Index, UniqueConstraint, func
from app.extensions import db


class UserRole(db.Model):
    """
    UserRole entity representing the assignment of an authorization role to a user.
    Enforces uniqueness per user-role pair and tracks assignment metadata.
    """
    __tablename__ = 'user_roles'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # Reference to the assigned user
    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='CASCADE',
            name='fk_user_roles_user_id_users'
        ),
        nullable=False
    )

    # Reference to the assigned role
    role_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'roles.id',
            ondelete='CASCADE',
            name='fk_user_roles_role_id_roles'
        ),
        nullable=False
    )

    # Timestamp when the role was assigned
    assigned_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    # Optional reference to the user/admin who performed the role assignment
    assigned_by = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='SET NULL',
            name='fk_user_roles_assigned_by_users'
        ),
        nullable=True
    )

    # Table constraints and indexes
    __table_args__ = (
        # Prevent duplicate role assignments to the same user
        # Note: This composite unique constraint creates an underlying unique index on (user_id, role_id),
        # which also efficiently serves queries filtering by user_id alone (leftmost prefix).
        UniqueConstraint(
            'user_id',
            'role_id',
            name='uq_user_roles_user_id_role_id'
        ),
        # Dedicated index for role lookups (e.g. querying all users assigned to a specific role)
        Index(
            'idx_user_roles_role_id',
            role_id
        ),
    )

    # Relationships
    user = db.relationship(
        'User',
        foreign_keys=[user_id],
        back_populates='user_roles'
    )

    role = db.relationship(
        'Role',
        foreign_keys=[role_id],
        back_populates='user_roles'
    )

    assigner = db.relationship(
        'User',
        foreign_keys=[assigned_by]
    )

    def __repr__(self) -> str:
        return f"<UserRole user_id={self.user_id} role_id={self.role_id}>"
