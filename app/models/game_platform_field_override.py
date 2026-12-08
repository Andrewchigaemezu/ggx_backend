"""
GamePlatformFieldOverride model module.

Allows platform-specific overrides of common (`scope='game'`) GameListingField
settings for a particular GamePlatform association without mutating the shared
common field definition.
"""
import uuid
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    Index,
    UniqueConstraint,
    event,
    func,
    inspect,
    select,
)
from sqlalchemy.orm import Session, object_session, validates
from sqlalchemy.orm.base import NO_VALUE
from sqlalchemy.sql import expression
from app.extensions import db
from app.models._catalogue_utils import (
    ALL_VALIDATION_ATTRS,
    CatalogueImmutabilityError,
    enforce_publication_marker_and_immutability,
    get_committed_first_published_at,
    resolve_parent_record,
    validate_bounded_string,
    validate_date_bound_value,
    validate_non_negative_int,
    validate_numeric_bound,
    validate_regex_pattern_value,
    validate_validation_rules_for_type,
)
from app.models.game_listing_field import FieldScope, GameListingField


class GamePlatformFieldOverride(db.Model):
    """
    Platform-specific override for an inherited common GameListingField.

    Composite FKs enforce that `game_platform_id` and `field_id` belong to the
    exact same `Game` and that `field_id` is strictly a common (`scope='game'`) field.
    Once published (`first_published_at`), structural identity and deletion are locked.
    """

    __tablename__ = 'game_platform_field_overrides'

    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    game_id = db.Column(
        db.Uuid(as_uuid=True),
        nullable=False,
    )

    game_platform_id = db.Column(
        db.Uuid(as_uuid=True),
        nullable=False,
    )

    field_id = db.Column(
        db.Uuid(as_uuid=True),
        nullable=False,
    )

    # Constant 'game' discriminator participating in composite FK to game_listing_fields
    parent_scope = db.Column(
        db.String(20),
        nullable=False,
        default=FieldScope.GAME,
        server_default=FieldScope.GAME,
    )

    # Override attributes (NULL means inherit from parent GameListingField)
    label_override = db.Column(db.String(120), nullable=True)
    help_text_override = db.Column(db.Text, nullable=True)
    clear_help_text = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=expression.false(),
    )
    placeholder_override = db.Column(db.String(160), nullable=True)
    clear_placeholder = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=expression.false(),
    )
    is_required_override = db.Column(db.Boolean, nullable=True)
    is_active_override = db.Column(db.Boolean, nullable=True)
    display_order_override = db.Column(db.Integer, nullable=True)

    # Typed validation overrides
    min_length_override = db.Column(db.Integer, nullable=True)
    max_length_override = db.Column(db.Integer, nullable=True)
    regex_pattern_override = db.Column(db.String(255), nullable=True)

    min_value_override = db.Column(db.Numeric(18, 4), nullable=True)
    max_value_override = db.Column(db.Numeric(18, 4), nullable=True)
    allow_decimal_override = db.Column(db.Boolean, nullable=True)

    min_date_override = db.Column(db.Date, nullable=True)
    max_date_override = db.Column(db.Date, nullable=True)

    min_selections_override = db.Column(db.Integer, nullable=True)
    max_selections_override = db.Column(db.Integer, nullable=True)

    # Populated on first publication; locks structural identity and deletion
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
        ForeignKeyConstraint(
            ['game_platform_id', 'game_id'],
            ['game_platforms.id', 'game_platforms.game_id'],
            name='fk_gpfo_gp_id_game_id',
            ondelete='RESTRICT',
        ),
        ForeignKeyConstraint(
            ['field_id', 'game_id', 'parent_scope'],
            ['game_listing_fields.id', 'game_listing_fields.game_id', 'game_listing_fields.scope'],
            name='fk_gpfo_field_id_game_scope',
            ondelete='RESTRICT',
        ),
        UniqueConstraint(
            'game_platform_id',
            'field_id',
            name='uq_gpfo_gp_id_field_id',
        ),
        CheckConstraint(
            "parent_scope = 'game'",
            name='ck_gpfo_parent_scope_game',
        ),
        CheckConstraint(
            "label_override IS NULL OR length(trim(label_override)) > 0",
            name='ck_gpfo_label_not_empty',
        ),
        CheckConstraint(
            "display_order_override IS NULL OR display_order_override >= 0",
            name='ck_gpfo_display_order_non_negative',
        ),
        CheckConstraint(
            "NOT (clear_help_text AND help_text_override IS NOT NULL)",
            name='ck_gpfo_help_text_clear_exclusive',
        ),
        CheckConstraint(
            "NOT (clear_placeholder AND placeholder_override IS NOT NULL)",
            name='ck_gpfo_placeholder_clear_exclusive',
        ),
        CheckConstraint(
            "(min_length_override IS NULL OR min_length_override >= 0) "
            "AND (max_length_override IS NULL OR max_length_override >= 1) "
            "AND (min_length_override IS NULL OR max_length_override IS NULL "
            "OR max_length_override >= min_length_override)",
            name='ck_gpfo_length_bounds_valid',
        ),
        CheckConstraint(
            "min_value_override IS NULL OR max_value_override IS NULL "
            "OR max_value_override >= min_value_override",
            name='ck_gpfo_value_bounds_valid',
        ),
        CheckConstraint(
            "min_date_override IS NULL OR max_date_override IS NULL "
            "OR max_date_override >= min_date_override",
            name='ck_gpfo_date_bounds_valid',
        ),
        CheckConstraint(
            "(min_selections_override IS NULL OR min_selections_override >= 0) "
            "AND (max_selections_override IS NULL OR max_selections_override >= 1) "
            "AND (min_selections_override IS NULL OR max_selections_override IS NULL "
            "OR max_selections_override >= min_selections_override)",
            name='ck_gpfo_selection_bounds_valid',
        ),
        Index(
            'idx_gpfo_field_id',
            'field_id',
        ),
    )

    game_platform = db.relationship(
        'GamePlatform',
        primaryjoin=(
            'and_(GamePlatformFieldOverride.game_platform_id == GamePlatform.id, '
            'GamePlatformFieldOverride.game_id == GamePlatform.game_id)'
        ),
        foreign_keys=[game_platform_id, game_id],
        back_populates='field_overrides',
        overlaps='field,field_overrides',
    )

    field = db.relationship(
        'GameListingField',
        primaryjoin=(
            'and_(GamePlatformFieldOverride.field_id == GameListingField.id, '
            'GamePlatformFieldOverride.game_id == GameListingField.game_id, '
            'GamePlatformFieldOverride.parent_scope == GameListingField.scope)'
        ),
        foreign_keys=[field_id, game_id, parent_scope],
        back_populates='field_overrides',
        overlaps='game_platform,field_overrides',
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if self.parent_scope is None:
            self.parent_scope = FieldScope.GAME
        self._validate_relationship_consistency(require_parent=False)
        if self.game_platform is not None:
            if self.game_platform_id is None and self.game_platform.id is not None:
                self.game_platform_id = self.game_platform.id
            if self.game_id is None:
                if self.game_platform.game_id is not None:
                    self.game_id = self.game_platform.game_id
                elif (
                    inspect(self.game_platform).attrs.game.loaded_value is not NO_VALUE
                    and self.game_platform.game is not None
                    and self.game_platform.game.id is not None
                ):
                    self.game_id = self.game_platform.game.id
        if self.field is not None:
            if self.field_id is None and self.field.id is not None:
                self.field_id = self.field.id
            if self.game_id is None:
                if self.field.game_id is not None:
                    self.game_id = self.field.game_id
                elif (
                    inspect(self.field).attrs.game.loaded_value is not NO_VALUE
                    and self.field.game is not None
                    and self.field.game.id is not None
                ):
                    self.game_id = self.field.game.id
        self._validate_override_rules_compatibility(require_parent=False)

    def _resolve_parent_field(self, executor=None, *, require_parent: bool = True):
        eff_executor = executor if executor is not None else object_session(self)
        insp = inspect(self)
        field_rel = self.field if insp.attrs.field.loaded_value is not NO_VALUE else None
        return resolve_parent_record(
            eff_executor,
            GameListingField,
            field_rel,
            self.field_id,
            rel_name='field',
            fk_name='field_id',
            required=require_parent,
            columns=(
                GameListingField.id,
                GameListingField.game_id,
                GameListingField.scope,
                GameListingField.field_type,
                GameListingField.min_length,
                GameListingField.max_length,
                GameListingField.min_value,
                GameListingField.max_value,
                GameListingField.min_date,
                GameListingField.max_date,
                GameListingField.min_selections,
                GameListingField.max_selections,
            ),
        )

    def _validate_relationship_consistency(self, executor=None, *, require_parent: bool = True) -> None:
        """
        Validate consistency across `game_platform`, `field`, `game_platform_id`,
        `field_id`, `game_id`, and `parent_scope` so missing parents, mismatched
        games, or non-common fields fail deterministically before SQL flush.
        """
        from app.models.game_platform import GamePlatform

        if self.parent_scope != FieldScope.GAME:
            raise ValueError("GamePlatformFieldOverride can only target common ('game') fields.")

        eff_executor = executor if executor is not None else object_session(self)
        insp = inspect(self)
        gp_rel = self.game_platform if insp.attrs.game_platform.loaded_value is not NO_VALUE else None

        gp_obj = resolve_parent_record(
            eff_executor,
            GamePlatform,
            gp_rel,
            self.game_platform_id,
            rel_name='game_platform',
            fk_name='game_platform_id',
            required=require_parent,
            columns=(GamePlatform.id, GamePlatform.game_id),
        )
        field_obj = self._resolve_parent_field(eff_executor, require_parent=require_parent)

        gp_game_id = None
        gp_game_obj = None
        if gp_obj is not None:
            gp_game_id = gp_obj.game_id
            if isinstance(gp_obj, GamePlatform):
                gp_game_attr = inspect(gp_obj).attrs.game
                if gp_game_attr.loaded_value is not NO_VALUE and gp_obj.game is not None:
                    gp_game_obj = gp_obj.game
                    if gp_game_id is None:
                        gp_game_id = gp_game_obj.id

        field_game_id = None
        field_game_obj = None
        if field_obj is not None:
            field_game_id = field_obj.game_id
            if isinstance(field_obj, GameListingField):
                f_game_attr = inspect(field_obj).attrs.game
                if f_game_attr.loaded_value is not NO_VALUE and field_obj.game is not None:
                    field_game_obj = field_obj.game
                    if field_game_id is None:
                        field_game_id = field_game_obj.id
            if field_obj.scope != FieldScope.GAME:
                raise ValueError("GamePlatformFieldOverride can only override common ('game') fields.")

        if gp_game_obj is not None and field_game_obj is not None and gp_game_obj is not field_game_obj:
            if gp_game_obj.id is None or field_game_obj.id is None or gp_game_obj.id != field_game_obj.id:
                raise ValueError("GamePlatformFieldOverride game_platform and field belong to different games.")

        game_ids = {gid for gid in (self.game_id, gp_game_id, field_game_id) if gid is not None}
        if len(game_ids) > 1:
            raise ValueError("GamePlatformFieldOverride game_platform, field, and game_id must belong to the same game.")

    def _validate_override_rules_compatibility(self, executor=None, *, require_parent: bool = True) -> None:
        """
        Validate `clear_*` exclusivity, override bounds, effective paired bounds,
        and compatibility with the parent field's `field_type`.
        """
        if self.clear_help_text and self.help_text_override is not None:
            raise ValueError("clear_help_text and help_text_override cannot both be set.")
        if self.clear_placeholder and self.placeholder_override is not None:
            raise ValueError("clear_placeholder and placeholder_override cannot both be set.")

        override_values = {
            attr: getattr(self, f"{attr}_override")
            for attr in ALL_VALIDATION_ATTRS
        }
        parent = self._resolve_parent_field(executor, require_parent=require_parent)
        if parent is None:
            # Verify standalone paired bounds on construction if parent isn't bound yet
            for min_attr, max_attr in (
                ('min_length', 'max_length'),
                ('min_value', 'max_value'),
                ('min_date', 'max_date'),
                ('min_selections', 'max_selections'),
            ):
                min_v = override_values[min_attr]
                max_v = override_values[max_attr]
                if min_v is not None and max_v is not None and max_v < min_v:
                    raise ValueError(f"{max_attr}_override must be >= {min_attr}_override.")
            return

        validate_validation_rules_for_type(
            parent.field_type,
            override_values,
            attr_suffix='_override',
        )

        # Verify resolved effective min/max pairs when override sets one side
        for min_attr, max_attr in (
            ('min_length', 'max_length'),
            ('min_value', 'max_value'),
            ('min_date', 'max_date'),
            ('min_selections', 'max_selections'),
        ):
            eff_min = override_values[min_attr] if override_values[min_attr] is not None else getattr(parent, min_attr)
            eff_max = override_values[max_attr] if override_values[max_attr] is not None else getattr(parent, max_attr)
            if eff_min is not None and eff_max is not None and eff_max < eff_min:
                raise ValueError(
                    f"Effective {max_attr} ({eff_max}) cannot be less than effective {min_attr} ({eff_min})."
                )

    @validates('parent_scope')
    def validate_parent_scope(self, key, value):
        if value != FieldScope.GAME:
            raise ValueError("GamePlatformFieldOverride can only target common ('game') fields.")
        return value

    @validates('label_override')
    def validate_label_override(self, key, value):
        return validate_bounded_string(value, 'label_override', 120, required=False)

    @validates('display_order_override')
    def validate_display_order_override(self, key, value):
        return validate_non_negative_int(value, 'display_order_override', required=False)

    @validates('min_length_override', 'min_selections_override')
    def validate_non_negative_override_limits(self, key, value):
        return validate_non_negative_int(value, key, required=False)

    @validates('max_length_override', 'max_selections_override')
    def validate_positive_override_limits(self, key, value):
        if value is None:
            return None
        parsed = validate_non_negative_int(value, key, required=False)
        if parsed is not None and parsed < 1:
            raise ValueError(f"{key} must be >= 1.")
        return parsed

    @validates('min_value_override', 'max_value_override')
    def validate_numeric_override_bounds(self, key, value):
        return validate_numeric_bound(value, key)

    @validates('regex_pattern_override')
    def validate_regex_pattern_override(self, key, value):
        return validate_regex_pattern_value(value, 'regex_pattern_override')

    @validates('min_date_override', 'max_date_override')
    def validate_date_override_bounds(self, key, value):
        return validate_date_bound_value(value, key)

    @validates('allow_decimal_override')
    def validate_allow_decimal_override(self, key, value):
        if value is not None and not isinstance(value, bool):
            raise TypeError("allow_decimal_override must be a boolean or None.")
        return value

    def __repr__(self) -> str:
        return (
            f"<GamePlatformFieldOverride id={self.id} "
            f"gp_id={self.game_platform_id} field_id={self.field_id}>"
        )


def _assert_field_override_deletable(executor, target: GamePlatformFieldOverride) -> None:
    """
    Prevent permanent deletion of field overrides that belong to a GamePlatform
    with published configuration history or carry their own publication marker.
    """
    from app.models.game_platform import is_game_platform_published

    insp = inspect(target)
    pub_attr = insp.attrs.first_published_at
    in_memory_pub = target.first_published_at if pub_attr.loaded_value is not NO_VALUE else None
    if (
        get_committed_first_published_at(target, executor=executor) is not None
        or in_memory_pub is not None
    ):
        raise CatalogueImmutabilityError(
            "Published GamePlatformFieldOverride records cannot be deleted; "
            "deactivate with is_active_override=False instead."
        )

    gp_attr = insp.attrs.game_platform_id
    eff_gp_id = gp_attr.loaded_value if gp_attr.loaded_value is not NO_VALUE else None
    if insp.persistent and getattr(target, 'id', None) is not None:
        db_gp_id = executor.execute(
            select(GamePlatformFieldOverride.game_platform_id).where(
                GamePlatformFieldOverride.id == target.id
            )
        ).scalar_one_or_none()
        if db_gp_id is not None:
            eff_gp_id = db_gp_id

    gp_rel_attr = insp.attrs.game_platform
    gp_target = gp_rel_attr.loaded_value if gp_rel_attr.loaded_value is not NO_VALUE else None
    if (eff_gp_id is not None or gp_target is not None) and is_game_platform_published(
        executor, eff_gp_id, target=gp_target, _allow_deleted_target=True
    ):
        raise CatalogueImmutabilityError(
            "GamePlatformFieldOverride belonging to a published GamePlatform cannot be deleted; "
            "deactivate with is_active_override=False instead."
        )


_FIELD_OVERRIDE_IMMUTABLE_ATTRS = ('game_id', 'game_platform_id', 'field_id', 'parent_scope')


@event.listens_for(Session, 'before_flush')
def _guard_field_override_on_before_flush(session, flush_context, instances):
    """
    Validate new/dirty GamePlatformFieldOverride objects (including publication markers
    and pending/dirty parent fields) and block deletion of published overrides before
    delete cascades run.
    """
    for obj in list(session.new) + list(session.dirty):
        if isinstance(obj, GamePlatformFieldOverride) and obj not in session.deleted:
            enforce_publication_marker_and_immutability(
                obj,
                _FIELD_OVERRIDE_IMMUTABLE_ATTRS,
                'GamePlatformFieldOverride',
                executor=session,
            )
            obj._validate_relationship_consistency(session, require_parent=True)
            obj._validate_override_rules_compatibility(session, require_parent=True)
        elif isinstance(obj, GameListingField) and obj not in session.deleted:
            # Re-validate persisted overrides attached to a field whose type/bounds changed in draft
            if inspect(obj).persistent:
                attached_overrides = session.execute(
                    select(GamePlatformFieldOverride).where(
                        GamePlatformFieldOverride.field_id == obj.id
                    )
                ).scalars().all()
                for ov in attached_overrides:
                    if ov not in session.deleted:
                        ov._validate_override_rules_compatibility(session, require_parent=True)

    for obj in list(session.deleted):
        if isinstance(obj, GamePlatformFieldOverride):
            _assert_field_override_deletable(session, obj)


@event.listens_for(GamePlatformFieldOverride, 'before_insert')
def _validate_field_override_before_insert(mapper, connection, target):
    enforce_publication_marker_and_immutability(
        target,
        _FIELD_OVERRIDE_IMMUTABLE_ATTRS,
        'GamePlatformFieldOverride',
        executor=connection,
    )
    target._validate_relationship_consistency(connection, require_parent=True)
    target._validate_override_rules_compatibility(connection, require_parent=True)


@event.listens_for(GamePlatformFieldOverride, 'before_update')
def _enforce_published_field_override_immutability(mapper, connection, target):
    """Prevent altering structural identity or modifying/resetting `first_published_at`."""
    enforce_publication_marker_and_immutability(
        target,
        _FIELD_OVERRIDE_IMMUTABLE_ATTRS,
        'GamePlatformFieldOverride',
        executor=connection,
    )
    target._validate_relationship_consistency(connection, require_parent=True)
    target._validate_override_rules_compatibility(connection, require_parent=True)


@event.listens_for(GamePlatformFieldOverride, 'before_delete')
def _prevent_published_field_override_delete(mapper, connection, target):
    """Defense-in-depth guard blocking deletion of published field overrides."""
    _assert_field_override_deletable(connection, target)
