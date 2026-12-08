"""
AuditLog model module.

Defines the append-only AuditLog entity for recording security, administrative,
and future marketplace/business audit events in PostgreSQL (with SQLite test
schema compatibility).
"""
import uuid
import sqlalchemy as sa
from sqlalchemy import CheckConstraint, Index, event, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session, validates
from app.extensions import db

JSON_PAYLOAD_TYPE = db.JSON().with_variant(
    JSONB(astext_type=sa.Text()),
    'postgresql',
)


class AuditLogImmutabilityError(RuntimeError):
    """Raised when code attempts to update or delete an append-only AuditLog record."""


class AuditLog(db.Model):
    """
    Append-only audit trail entry for GGX security, administrative, and domain events.
    """
    __tablename__ = 'audit_logs'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    # Responsible user when applicable; preserved as NULL if user is ever deleted
    actor_user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='SET NULL',
            name='fk_audit_logs_actor_user_id_users',
        ),
        nullable=True,
    )

    # Machine-readable event identifier (e.g., 'auth.login_succeeded', 'user.profile_updated')
    action = db.Column(
        db.String(100),
        nullable=False,
    )

    # Generic affected entity classification and identifier (not an FK)
    resource_type = db.Column(
        db.String(64),
        nullable=True,
    )

    resource_id = db.Column(
        db.String(64),
        nullable=True,
    )

    # Concise administrative summary of the event
    description = db.Column(
        db.Text,
        nullable=True,
    )

    # Structured before/after snapshots and supplementary context
    old_values = db.Column(
        JSON_PAYLOAD_TYPE,
        nullable=True,
    )

    new_values = db.Column(
        JSON_PAYLOAD_TYPE,
        nullable=True,
    )

    # Attribute named `event_metadata` to avoid colliding with SQLAlchemy `db.Model.metadata`
    event_metadata = db.Column(
        'metadata',
        JSON_PAYLOAD_TYPE,
        nullable=True,
    )

    # Request provenance fields (explicitly populated or extracted safely)
    ip_address = db.Column(
        db.String(45),
        nullable=True,
    )

    user_agent = db.Column(
        db.String(512),
        nullable=True,
    )

    request_id = db.Column(
        db.String(64),
        nullable=True,
    )

    # Append-only creation timestamp (no updated_at column)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "length(trim(action)) > 0",
            name='ck_audit_logs_action_not_empty',
        ),
        Index(
            'idx_audit_logs_created_at_id',
            created_at.desc(),
            id.desc(),
        ),
        Index(
            'idx_audit_logs_actor_created_at',
            'actor_user_id',
            'created_at',
        ),
        Index(
            'idx_audit_logs_action_created_at',
            'action',
            'created_at',
        ),
        Index(
            'idx_audit_logs_resource_history',
            'resource_type',
            'resource_id',
            'created_at',
        ),
    )

    # Read-only reference to actor; never cascade-deletes audit records
    actor = db.relationship(
        'User',
        foreign_keys=[actor_user_id],
        viewonly=True,
    )

    @validates('action')
    def validate_action(self, key, value):
        """Ensure action is a non-empty string within column length limits."""
        if not isinstance(value, str):
            raise TypeError("Audit action must be a string.")
        normalized = value.strip()
        if not normalized:
            raise ValueError("Audit action cannot be empty.")
        if len(normalized) > 100:
            raise ValueError("Audit action exceeds maximum length of 100 characters.")
        return normalized

    @validates('resource_type', 'resource_id', 'ip_address', 'user_agent', 'request_id')
    def validate_bounded_optional_strings(self, key, value):
        """Validate length limits on optional bounded string columns."""
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError(f"{key} must be a string or None.")
        max_lengths = {
            'resource_type': 64,
            'resource_id': 64,
            'ip_address': 45,
            'user_agent': 512,
            'request_id': 64,
        }
        stripped = value.strip()
        if not stripped:
            return None
        if len(stripped) > max_lengths[key]:
            raise ValueError(
                f"{key} exceeds maximum length of {max_lengths[key]} characters."
            )
        return stripped

    def __repr__(self) -> str:
        return f"<AuditLog id={self.id} action={self.action}>"


@event.listens_for(AuditLog, 'before_update')
def _prevent_audit_log_update(mapper, connection, target):
    """Block ORM-level updates on persisted AuditLog instances."""
    raise AuditLogImmutabilityError(
        "AuditLog records are append-only and cannot be updated."
    )


@event.listens_for(AuditLog, 'before_delete')
def _prevent_audit_log_delete(mapper, connection, target):
    """Block ORM-level deletes on persisted AuditLog instances."""
    raise AuditLogImmutabilityError(
        "AuditLog records are append-only and cannot be deleted."
    )


@event.listens_for(Session, 'do_orm_execute')
def _prevent_audit_log_bulk_mutation(orm_execute_state):
    """Block ORM-level bulk UPDATE and DELETE statements targeting AuditLog."""
    if not (orm_execute_state.is_update or orm_execute_state.is_delete):
        return
    if any(mapper.class_ is AuditLog for mapper in orm_execute_state.all_mappers):
        raise AuditLogImmutabilityError(
            "AuditLog records are append-only and cannot be modified or deleted in bulk."
        )
