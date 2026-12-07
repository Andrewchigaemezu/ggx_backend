"""
User model module.

Defines the User entity representing system accounts in the GGX marketplace.
"""
import uuid
from sqlalchemy import CheckConstraint, Index, func
from sqlalchemy.orm import validates
from app.extensions import db


class AccountStatus:
    """Allowed account status values for a User."""
    ACTIVE = 'active'
    SUSPENDED = 'suspended'
    DEACTIVATED = 'deactivated'

    ALL = (ACTIVE, SUSPENDED, DEACTIVATED)


class User(db.Model):
    """
    User entity representing registered gamers and users in GGX.
    """
    __tablename__ = 'users'

    # Primary identifier: UUID generated via Python uuid.uuid4
    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False
    )

    # Email: required, normalized to lowercase (uniqueness enforced via uq_users_email_lower)
    email = db.Column(
        db.String(255),
        nullable=False
    )

    # Username: required (case-insensitive uniqueness enforced via uq_users_username_lower)
    username = db.Column(
        db.String(50),
        nullable=False
    )

    # Password hash: required, never plaintext
    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    # User profile fields
    first_name = db.Column(
        db.String(100),
        nullable=False
    )

    last_name = db.Column(
        db.String(100),
        nullable=False
    )

    avatar_url = db.Column(
        db.Text,
        nullable=True
    )

    # Email verification timestamp
    email_verified_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    # Account status: active, suspended, deactivated
    account_status = db.Column(
        db.String(20),
        nullable=False,
        default=AccountStatus.ACTIVE,
        server_default=AccountStatus.ACTIVE
    )

    # Last login timestamp
    last_login_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    # JWT session invalidation cutoff timestamp (tokens issued prior are invalid)
    tokens_valid_after = db.Column(
        db.DateTime(timezone=True),
        nullable=True
    )

    # JWT session version used for user-wide token invalidation
    token_version = db.Column(
        db.Integer,
        nullable=False,
        default=0,
        server_default='0'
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
        # Enforce valid account statuses at the database level
        CheckConstraint(
            "account_status IN ('active', 'suspended', 'deactivated')",
            name='ck_users_account_status'
        ),
        # Ensure email is not empty or whitespace-only at database level
        CheckConstraint(
            "length(trim(email)) > 0",
            name='ck_users_email_not_empty'
        ),
        # Ensure username is not empty or whitespace-only at database level
        CheckConstraint(
            "length(trim(username)) > 0",
            name='ck_users_username_not_empty'
        ),
        # Enforce case-insensitive uniqueness for email and username
        Index(
            'uq_users_email_lower',
            func.lower(email),
            unique=True
        ),
        Index(
            'uq_users_username_lower',
            func.lower(username),
            unique=True
        ),
    )

    # Relationships
    user_roles = db.relationship(
        'UserRole',
        foreign_keys='UserRole.user_id',
        back_populates='user',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    action_tokens = db.relationship(
        'UserActionToken',
        foreign_keys='UserActionToken.user_id',
        back_populates='user',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    @validates('email')
    def validate_email(self, key, address):
        """
        Normalize email addresses to lowercase before storage.
        """
        if address is not None:
            if not isinstance(address, str):
                raise TypeError("Email must be a string")
            address = address.strip().lower()
            if not address:
                raise ValueError("Email cannot be empty")
            return address
        return address

    @validates('username')
    def validate_username(self, key, username):
        """
        Validate username:
        - Requires a string.
        - Removes leading and trailing whitespace.
        - Rejects empty usernames.
        - Preserves the original capitalization.
        """
        if username is not None:
            if not isinstance(username, str):
                raise TypeError("Username must be a string")
            username = username.strip()
            if not username:
                raise ValueError("Username cannot be empty")
            return username
        return username

    @validates('account_status')
    def validate_account_status(self, key, status):
        """
        Validate account status at the ORM layer.
        """
        if status is not None and status not in AccountStatus.ALL:
            raise ValueError(
                f"Invalid account status '{status}'. "
                f"Allowed statuses: {', '.join(AccountStatus.ALL)}"
            )
        return status

    def __repr__(self) -> str:
        return f"<User {self.username} ({self.id})>"
