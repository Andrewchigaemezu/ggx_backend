"""
UserActionToken model module.

Defines the UserActionToken entity for single-use, hashed user action tokens
(email verification and password reset) persisted in PostgreSQL.
"""
from datetime import datetime, timezone
import uuid
from sqlalchemy import CheckConstraint, Index, UniqueConstraint, func
from sqlalchemy.orm import validates
from app.extensions import db


class UserActionTokenPurpose:
    """Allowed purposes for one-time user action tokens."""
    EMAIL_VERIFICATION = 'email_verification'
    PASSWORD_RESET = 'password_reset'

    ALL = (EMAIL_VERIFICATION, PASSWORD_RESET)


class UserActionToken(db.Model):
    """
    Single-use hashed action tokens persisted in PostgreSQL.
    Stores token hashes alongside purpose, owning user, expiration timestamp,
    consumption timestamp, and creation timestamp without storing plaintext tokens.
    """
    __tablename__ = 'user_action_tokens'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # Owning user reference; cascades when the user record is deleted
    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='CASCADE',
            name='fk_user_action_tokens_user_id_users'
        ),
        nullable=False
    )

    # Cryptographic hash of the one-time action token; uniqueness enforced via uq_user_action_tokens_token_hash
    token_hash = db.Column(
        db.String(255),
        nullable=False
    )

    # Action token category: 'email_verification' or 'password_reset'
    purpose = db.Column(
        db.String(30),
        nullable=False
    )

    # Token expiration timestamp
    expires_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False
    )

    # Timestamp when the token was atomically consumed (NULL while unused)
    consumed_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    # Audit timestamp recording when the token record was created
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    # Table constraints and indexes
    __table_args__ = (
        # Prevent duplicate token hashes and provide unique-index lookups
        UniqueConstraint(
            'token_hash',
            name='uq_user_action_tokens_token_hash'
        ),
        # Restrict purpose to supported user action workflows at database level
        CheckConstraint(
            "purpose IN ('email_verification', 'password_reset')",
            name='ck_user_action_tokens_purpose'
        ),
        # Prevent empty or whitespace-only token hashes
        CheckConstraint(
            "length(trim(token_hash)) > 0",
            name='ck_user_action_tokens_token_hash_not_empty'
        ),
        # Dedicated indexes for per-user queries and expired-token cleanup
        Index('idx_user_action_tokens_user_id', 'user_id'),
        Index('idx_user_action_tokens_expires_at', 'expires_at'),
    )

    # Relationships
    user = db.relationship(
        'User',
        foreign_keys=[user_id],
        back_populates='action_tokens'
    )

    @validates('token_hash')
    def validate_token_hash(self, key, value):
        """Ensure token_hash is a valid non-empty string within column limits."""
        if not isinstance(value, str):
            raise TypeError("Token hash must be a string")

        if not value or not value.strip():
            raise ValueError("Token hash cannot be empty")

        if value != value.strip():
            raise ValueError("Token hash cannot contain surrounding whitespace")

        if len(value) > 255:
            raise ValueError("Token hash exceeds maximum length of 255 characters")

        return value

    @validates('purpose')
    def validate_purpose(self, key, value):
        """Validate purpose is one of the allowed UserActionTokenPurpose constants."""
        if not isinstance(value, str):
            raise TypeError("Token purpose must be a string")

        norm_purpose = value.strip().lower()
        if norm_purpose not in UserActionTokenPurpose.ALL:
            raise ValueError(
                f"Invalid token purpose '{value}'. "
                f"Allowed purposes: {', '.join(UserActionTokenPurpose.ALL)}"
            )
        return norm_purpose

    @validates('expires_at', 'consumed_at')
    def validate_timestamps(self, key, value):
        """Ensure expiration and consumption timestamps are timezone-aware UTC datetimes."""
        if value is None:
            if key == 'consumed_at':
                return None
            raise ValueError("expires_at cannot be None")

        if not isinstance(value, datetime):
            raise TypeError(f"{key} must be a datetime instance")

        if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
            raise ValueError(f"{key} must be timezone-aware")

        return value.astimezone(timezone.utc)

    def __repr__(self) -> str:
        return f"<UserActionToken id={self.id} purpose={self.purpose}>"
