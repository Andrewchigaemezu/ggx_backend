"""
GameListingFieldOption model module.

Defines normalized selectable options for `select` and `multi_select`
GameListingField definitions. Common option records are never mutated for
platform-specific overrides; overrides/additions live in
GamePlatformFieldOptionOverride.
"""
import uuid
from sqlalchemy import CheckConstraint, Index, UniqueConstraint, event, func, inspect, select
from sqlalchemy.orm import Session, object_session, validates
from sqlalchemy.orm.base import NO_VALUE
from sqlalchemy.sql import expression
from app.extensions import db
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    enforce_publication_marker_and_immutability,
    get_committed_first_published_at,
    resolve_parent_record,
    validate_bounded_string,
    validate_non_negative_int,
    validate_snake_case_identifier,
)


class GameListingFieldOption(db.Model):
    """Selectable option belonging to a `select` or `multi_select` listing field."""

    __tablename__ = 'game_listing_field_options'

    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    field_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'game_listing_fields.id',
            ondelete='RESTRICT',
            name='fk_glfo_field_id_fields',
        ),
        nullable=False,
    )

    option_value = db.Column(
        db.String(64),
        nullable=False,
    )

    option_label = db.Column(
        db.String(120),
        nullable=False,
    )

    display_order = db.Column(
        db.Integer,
        nullable=False,
        default=0,
        server_default='0',
    )

    is_active = db.Column(
        db.Boolean,
        nullable=False,
        default=True,
        server_default=expression.true(),
    )

    # Populated on first publication; locks option_value and deletion
    first_published_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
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
        # Composite candidate key referenced by GamePlatformFieldOptionOverride
        UniqueConstraint(
            'id',
            'field_id',
            name='uq_glfo_id_field_id',
        ),
        CheckConstraint(
            "length(trim(option_value)) > 0",
            name='ck_glfo_value_not_empty',
        ),
        CheckConstraint(
            "length(trim(option_label)) > 0",
            name='ck_glfo_label_not_empty',
        ),
        CheckConstraint(
            "display_order >= 0",
            name='ck_glfo_display_order_non_negative',
        ),
        Index(
            'uq_glfo_field_id_value_lower',
            'field_id',
            func.lower(option_value),
            unique=True,
        ),
        Index(
            'idx_glfo_field_active_order',
            'field_id',
            'is_active',
            'display_order',
        ),
    )

    field = db.relationship(
        'GameListingField',
        foreign_keys=[field_id],
        back_populates='options',
    )

    platform_overrides = db.relationship(
        'GamePlatformFieldOptionOverride',
        primaryjoin=(
            'and_(GamePlatformFieldOptionOverride.option_id == GameListingFieldOption.id, '
            'GamePlatformFieldOptionOverride.field_id == GameListingFieldOption.field_id)'
        ),
        foreign_keys=(
            '[GamePlatformFieldOptionOverride.option_id, '
            'GamePlatformFieldOptionOverride.field_id]'
        ),
        back_populates='option',
        overlaps='field,game_platform,option_overrides',
        cascade='all',
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        _validate_option_field_consistency_and_type(self, require_parent=False)
        if self.field is not None and self.field_id is None and self.field.id is not None:
            self.field_id = self.field.id

    @validates('option_value')
    def validate_option_value(self, key, value):
        return validate_snake_case_identifier(value, 'option_value', max_length=64)

    @validates('option_label')
    def validate_option_label(self, key, value):
        return validate_bounded_string(value, 'option_label', 120, required=True)

    @validates('display_order')
    def validate_display_order(self, key, value):
        return validate_non_negative_int(value, 'display_order', required=True)

    def __repr__(self) -> str:
        return (
            f"<GameListingFieldOption id={self.id} field_id={self.field_id} "
            f"value={self.option_value}>"
        )


def _validate_option_field_consistency_and_type(
    target: GameListingFieldOption,
    executor=None,
    *,
    require_parent: bool = True,
) -> None:
    """
    Validate option-to-field identity consistency, resolve the owning
    GameListingField (including pending in-session or transient parents), and
    confirm its `field_type` is `select` or `multi_select`.
    """
    from app.models.game_listing_field import FieldType, GameListingField

    eff_executor = executor if executor is not None else object_session(target)
    insp = inspect(target)
    field_rel = target.field if insp.attrs.field.loaded_value is not NO_VALUE else None
    parent_field = resolve_parent_record(
        eff_executor,
        GameListingField,
        field_rel,
        target.field_id,
        rel_name='field',
        fk_name='field_id',
        required=require_parent,
        columns=(GameListingField.id, GameListingField.field_type),
    )

    if parent_field is not None and parent_field.field_type not in FieldType.OPTION_TYPES:
        raise ValueError(
            f"Options cannot be attached to field_type '{parent_field.field_type}'; "
            "must be 'select' or 'multi_select'."
        )


def _assert_option_deletable(executor, target: GameListingFieldOption) -> None:
    """
    Block permanent deletion of options that have appeared in published snapshots
    or are referenced by Mode A overrides on a published GamePlatform.
    """
    from app.models.game_platform import is_game_platform_published
    from app.models.game_platform_field_option_override import GamePlatformFieldOptionOverride

    insp = inspect(target)
    pub_attr = insp.attrs.first_published_at
    in_memory_pub = target.first_published_at if pub_attr.loaded_value is not NO_VALUE else None
    if (
        get_committed_first_published_at(target, executor=executor) is not None
        or in_memory_pub is not None
    ):
        raise CatalogueImmutabilityError(
            "Published GameListingFieldOption records cannot be deleted; "
            "deactivate with is_active=False instead."
        )

    if target.id is not None and executor is not None:
        referencing_gp_ids = executor.execute(
            select(GamePlatformFieldOptionOverride.game_platform_id).where(
                GamePlatformFieldOptionOverride.option_id == target.id
            )
        ).scalars().all()
        for gp_id in referencing_gp_ids:
            if is_game_platform_published(executor, gp_id, _allow_deleted_target=True):
                raise CatalogueImmutabilityError(
                    "GameListingFieldOption is referenced by overrides on a published GamePlatform "
                    "and cannot be deleted."
                )

    candidates = []
    if isinstance(executor, Session):
        candidates.extend(list(executor.new) + list(executor.dirty))
    po_attr = insp.attrs.get('platform_overrides')
    if po_attr is not None and po_attr.loaded_value is not NO_VALUE:
        candidates.extend(target.platform_overrides)

    seen_ids = set()
    for pending in candidates:
        if id(pending) in seen_ids:
            continue
        seen_ids.add(id(pending))
        if isinstance(executor, Session) and pending in executor.deleted:
            continue
        if not isinstance(pending, GamePlatformFieldOptionOverride):
            continue
        opt_attr = inspect(pending).attrs.option
        matches_target = (
            (opt_attr.loaded_value is not NO_VALUE and pending.option is target)
            or (target.id is not None and pending.option_id == target.id)
        )
        if matches_target:
            gp_attr = inspect(pending).attrs.game_platform
            pending_gp = gp_attr.loaded_value if gp_attr.loaded_value is not NO_VALUE else None
            pending_gp_id = pending.game_platform_id or (pending_gp.id if pending_gp is not None else None)
            if is_game_platform_published(
                executor, pending_gp_id, target=pending_gp, _allow_deleted_target=True
            ):
                raise CatalogueImmutabilityError(
                    "GameListingFieldOption is referenced by overrides on a published GamePlatform "
                    "and cannot be deleted."
                )


_OPTION_IMMUTABLE_ATTRS = ('option_value', 'field_id')


@event.listens_for(Session, 'before_flush')
def _guard_option_on_before_flush(session, flush_context, instances):
    """
    Validate option publication markers and parent field_type against in-session
    pending/dirty fields, and block deletion of published options.
    """
    for obj in list(session.new) + list(session.dirty):
        if isinstance(obj, GameListingFieldOption) and obj not in session.deleted:
            enforce_publication_marker_and_immutability(
                obj,
                _OPTION_IMMUTABLE_ATTRS,
                'GameListingFieldOption',
                executor=session,
            )
            _validate_option_field_consistency_and_type(obj, executor=session, require_parent=True)

    for obj in list(session.deleted):
        if isinstance(obj, GameListingFieldOption):
            _assert_option_deletable(session, obj)


@event.listens_for(GameListingFieldOption, 'before_insert')
def _validate_option_parent_field_type(mapper, connection, target):
    """Ensure new options have no publication marker and attach to `select`/`multi_select` fields."""
    enforce_publication_marker_and_immutability(
        target,
        _OPTION_IMMUTABLE_ATTRS,
        'GameListingFieldOption',
        executor=connection,
    )
    _validate_option_field_consistency_and_type(target, executor=connection, require_parent=True)


@event.listens_for(GameListingFieldOption, 'before_update')
def _enforce_published_option_immutability(mapper, connection, target):
    """Prevent modifying `option_value`, `field_id`, or `first_published_at` after published use."""
    enforce_publication_marker_and_immutability(
        target,
        _OPTION_IMMUTABLE_ATTRS,
        'GameListingFieldOption',
        executor=connection,
    )
    _validate_option_field_consistency_and_type(target, executor=connection, require_parent=True)


@event.listens_for(GameListingFieldOption, 'before_delete')
def _prevent_published_option_delete(mapper, connection, target):
    """Defense-in-depth guard blocking deletion of published options."""
    _assert_option_deletable(connection, target)
