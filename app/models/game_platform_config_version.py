"""
GamePlatformConfigVersion model module.

Defines immutable, append-only published schema snapshots for a GamePlatform
association. Protected at both SQLAlchemy ORM and PostgreSQL trigger layers.
"""
import copy
import re
import uuid
from sqlalchemy import CheckConstraint, Index, UniqueConstraint, event, func
from sqlalchemy.orm import Session, validates
from app.extensions import db
from app.models._catalogue_utils import CatalogueConfigVersionImmutabilityError
from app.models.audit_log import JSON_PAYLOAD_TYPE

_SHA256_HEX_RE = re.compile(r'^[0-9a-f]{64}$')


class GamePlatformConfigVersion(db.Model):
    """Immutable published configuration snapshot for a GamePlatform pairing."""

    __tablename__ = 'game_platform_config_versions'

    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    game_platform_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'game_platforms.id',
            ondelete='RESTRICT',
            name='fk_gpcv_game_platform_id_gp',
        ),
        nullable=False,
    )

    version_number = db.Column(
        db.Integer,
        nullable=False,
    )

    draft_revision_at_publish = db.Column(
        db.Integer,
        nullable=False,
    )

    schema_snapshot = db.Column(
        JSON_PAYLOAD_TYPE,
        nullable=False,
    )

    schema_hash = db.Column(
        db.String(64),
        nullable=False,
    )

    created_by = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'users.id',
            ondelete='SET NULL',
            name='fk_gpcv_created_by_users',
        ),
        nullable=True,
    )

    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint(
            'game_platform_id',
            'version_number',
            name='uq_gpcv_gp_id_version_number',
        ),
        CheckConstraint(
            "version_number >= 1",
            name='ck_gpcv_version_number_positive',
        ),
        CheckConstraint(
            "draft_revision_at_publish >= 1",
            name='ck_gpcv_draft_revision_positive',
        ),
        CheckConstraint(
            "length(trim(schema_hash)) = 64",
            name='ck_gpcv_schema_hash_length',
        ),
        Index(
            'idx_gpcv_gp_id_version_desc',
            'game_platform_id',
            version_number.desc(),
        ),
    )

    game_platform = db.relationship(
        'GamePlatform',
        foreign_keys=[game_platform_id],
        back_populates='config_versions',
    )

    creator = db.relationship(
        'User',
        foreign_keys=[created_by],
        viewonly=True,
    )

    @validates('version_number', 'draft_revision_at_publish')
    def validate_positive_ints(self, key, value):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{key} must be an integer.")
        if value < 1:
            raise ValueError(f"{key} must be >= 1.")
        return value

    @validates('schema_snapshot')
    def validate_schema_snapshot(self, key, value):
        if not isinstance(value, dict):
            raise TypeError("schema_snapshot must be a dictionary.")
        return copy.deepcopy(value)

    @validates('schema_hash')
    def validate_schema_hash(self, key, value):
        if not isinstance(value, str):
            raise TypeError("schema_hash must be a string.")
        normalized = value.strip().lower()
        if _SHA256_HEX_RE.fullmatch(normalized) is None:
            raise ValueError("schema_hash must be a 64-character lowercase SHA-256 hex digest.")
        return normalized

    def __repr__(self) -> str:
        return (
            f"<GamePlatformConfigVersion id={self.id} "
            f"gp_id={self.game_platform_id} v={self.version_number}>"
        )


@event.listens_for(GamePlatformConfigVersion, 'before_update')
def _prevent_config_version_update(mapper, connection, target):
    """Block ORM-level updates on persisted GamePlatformConfigVersion snapshots."""
    raise CatalogueConfigVersionImmutabilityError(
        "GamePlatformConfigVersion snapshots are immutable and cannot be updated."
    )


@event.listens_for(GamePlatformConfigVersion, 'before_delete')
def _prevent_config_version_delete(mapper, connection, target):
    """Block ORM-level deletes on persisted GamePlatformConfigVersion snapshots."""
    raise CatalogueConfigVersionImmutabilityError(
        "GamePlatformConfigVersion snapshots are immutable and cannot be deleted."
    )


@event.listens_for(Session, 'do_orm_execute')
def _prevent_config_version_bulk_mutation(orm_execute_state):
    """Block ORM-level bulk UPDATE and DELETE statements targeting config versions."""
    if not (orm_execute_state.is_update or orm_execute_state.is_delete):
        return
    if any(
        mapper.class_ is GamePlatformConfigVersion
        for mapper in orm_execute_state.all_mappers
    ):
        raise CatalogueConfigVersionImmutabilityError(
            "GamePlatformConfigVersion snapshots are immutable and cannot be modified or deleted in bulk."
        )
