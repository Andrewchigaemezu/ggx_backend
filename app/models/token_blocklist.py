"""
TokenBlocklist model module.

Defines the TokenBlocklist entity for PostgreSQL-backed JWT revocation
(logout, refresh-token rotation, and administrative session invalidation).
"""
import uuid
from sqlalchemy import CheckConstraint, Index, UniqueConstraint, func
from sqlalchemy.orm import validates
from app.extensions import db


class TokenType:
    """Allowed JWT token types stored in the blocklist."""
    ACCESS = 'access'
    REFRESH = 'refresh'

    ALL = (ACCESS, REFRESH)


class TokenBlocklist(db.Model):
    """
    Revoked JWT tokens persisted in PostgreSQL.
    Stores each revoked token's JTI alongside type, owning user, expiration,
    revocation timestamp, and optional revocation reason.
    """
    __tablename__ = 'token_blocklist'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # JWT ID (jti) claim; uniqueness enforced by uq_token_blocklist_jti
    jti = db.Column(
        db.String(64),
        nullable=False
    )

    # Token category: 'access' or 'refresh'
    token_type = db.Column(
        db.String(16),
        nullable=False
    )

    # Owning user reference; cascades when the user record is deleted
    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='CASCADE',
            name='fk_token_blocklist_user_id_users'
        ),
        nullable=False
    )

    # Token expiration timestamp for pruning expired blocklist entries
    expires_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False
    )

    # Timestamp when the token was added to the blocklist
    revoked_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now()
    )

    # Optional revocation context (e.g., 'logout', 'refresh_rotation', 'account_status_change')
    reason = db.Column(
        db.String(50),
        nullable=True
    )

    # Table constraints and indexes
    __table_args__ = (
        # Prevent duplicate revocation records and support O(log N) JTI lookups
        UniqueConstraint(
            'jti',
            name='uq_token_blocklist_jti'
        ),
        # Restrict token_type to approved values at database level
        CheckConstraint(
            "token_type IN ('access', 'refresh')",
            name='ck_token_blocklist_token_type'
        ),
        # Prevent empty or whitespace-only JTIs
        CheckConstraint(
            "length(trim(jti)) > 0",
            name='ck_token_blocklist_jti_not_empty'
        ),
        # Dedicated indexes for user-level and expiration-based lookups
        Index('idx_token_blocklist_user_id', 'user_id'),
        Index('idx_token_blocklist_expires_at', 'expires_at'),
    )

    # Relationships
    user = db.relationship(
        'User',
        foreign_keys=[user_id]
    )

    @validates('jti')
    def validate_jti(self, key, value):
        """Ensure the JTI is valid without modifying its identifier."""

        if not isinstance(value, str):
            raise TypeError("Token JTI must be a string")

        if not value or not value.strip():
            raise ValueError("Token JTI cannot be empty")

        if value != value.strip():
            raise ValueError("Token JTI cannot contain surrounding whitespace")

        if len(value) > 64:
            raise ValueError(
                "Token JTI exceeds maximum length of 64 characters."
            )

        return value

    @validates('token_type')
    def validate_token_type(self, key, value):
        """Validate token_type is 'access' or 'refresh'."""
        if not isinstance(value, str):
            raise TypeError("Token type must be a string")
        norm_type = value.strip().lower()
        if norm_type not in TokenType.ALL:
            raise ValueError(
                f"Invalid token type '{value}'. Allowed types: {', '.join(TokenType.ALL)}"
            )
        return norm_type

    def __repr__(self) -> str:
        return f"<TokenBlocklist jti={self.jti} type={self.token_type}>"
