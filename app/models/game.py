"""
Game model module.

Defines the top-level supported game entity in the GGX marketplace catalogue.
"""
import uuid
from sqlalchemy import CheckConstraint, Index, func
from sqlalchemy.orm import validates
from sqlalchemy.sql import expression
from app.extensions import db
from app.models._catalogue_utils import (
    validate_bounded_string,
    validate_non_negative_int,
    validate_slug_value,
)


class Game(db.Model):
    """Supported gaming title managed by catalogue administrators."""

    __tablename__ = 'games'

    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    name = db.Column(
        db.String(100),
        nullable=False,
    )

    slug = db.Column(
        db.String(100),
        nullable=False,
    )

    description = db.Column(
        db.Text,
        nullable=True,
    )

    icon_url = db.Column(
        db.Text,
        nullable=True,
    )

    is_active = db.Column(
        db.Boolean,
        nullable=False,
        default=True,
        server_default=expression.true(),
    )

    display_order = db.Column(
        db.Integer,
        nullable=False,
        default=0,
        server_default='0',
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "length(trim(name)) > 0",
            name='ck_games_name_not_empty',
        ),
        CheckConstraint(
            "length(trim(slug)) > 0",
            name='ck_games_slug_not_empty',
        ),
        CheckConstraint(
            "display_order >= 0",
            name='ck_games_display_order_non_negative',
        ),
        Index(
            'uq_games_name_lower',
            func.lower(name),
            unique=True,
        ),
        Index(
            'uq_games_slug_lower',
            func.lower(slug),
            unique=True,
        ),
        Index(
            'idx_games_active_order',
            'is_active',
            'display_order',
        ),
    )

    game_platforms = db.relationship(
        'GamePlatform',
        foreign_keys='GamePlatform.game_id',
        back_populates='game',
        passive_deletes=True,
    )

    listing_fields = db.relationship(
        'GameListingField',
        foreign_keys='GameListingField.game_id',
        back_populates='game',
        passive_deletes=True,
    )

    @validates('name')
    def validate_name(self, key, value):
        return validate_bounded_string(value, 'name', 100, required=True)

    @validates('slug')
    def validate_slug(self, key, value):
        return validate_slug_value(value, 'slug', max_length=100)

    @validates('display_order')
    def validate_display_order(self, key, value):
        return validate_non_negative_int(value, 'display_order', required=True)

    def __repr__(self) -> str:
        return f"<Game {self.slug} ({self.id})>"
