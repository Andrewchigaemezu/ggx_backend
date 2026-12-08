"""
GamePlatformFieldOptionOverride model module.

Supports dual-mode platform customization of options on common (`scope='game'`)
select and multi-select GameListingFields without mutating shared option rows:
  1. Inherited option exclusion/override (`option_id IS NOT NULL`, Mode A)
  2. Platform-specific added option (`option_id IS NULL`, Mode B)
"""
import uuid
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    Index,
    event,
    func,
    inspect,
    select,
    text,
)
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
from app.models.game_listing_field import FieldScope, FieldType, GameListingField


class GamePlatformFieldOptionOverride(db.Model):
    """
    Dual-mode platform option customization on a common (`scope='game'`) field.
    Composite FKs guarantee same-Game, common-field, and option-to-field integrity.
    """

    __tablename__ = 'game_platform_field_option_overrides'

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

    parent_scope = db.Column(
        db.String(20),
        nullable=False,
        default=FieldScope.GAME,
        server_default=FieldScope.GAME,
    )

    # Mode A: non-NULL targets a common option; Mode B: NULL adds a platform option
    option_id = db.Column(
        db.Uuid(as_uuid=True),
        nullable=True,
    )

    # Mode A fields (inherited common option exclusion / override)
    is_excluded = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=expression.false(),
    )
    label_override = db.Column(db.String(120), nullable=True)
    display_order_override = db.Column(db.Integer, nullable=True)

    # Mode B fields (platform-added option)
    added_option_value = db.Column(db.String(64), nullable=True)
    added_option_label = db.Column(db.String(120), nullable=True)
    added_display_order = db.Column(db.Integer, nullable=True)
    added_is_active = db.Column(
        db.Boolean,
        nullable=False,
        default=True,
        server_default=expression.true(),
    )

    # Populated on first publication ONLY for Mode B (platform-added options);
    # Mode A remains NULL (enforced by ck_gpfoo_dual_mode_valid).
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
            name='fk_gpfoo_gp_id_game_id',
            ondelete='RESTRICT',
        ),
        ForeignKeyConstraint(
            ['field_id', 'game_id', 'parent_scope'],
            ['game_listing_fields.id', 'game_listing_fields.game_id', 'game_listing_fields.scope'],
            name='fk_gpfoo_field_id_game_scope',
            ondelete='RESTRICT',
        ),
        ForeignKeyConstraint(
            ['option_id', 'field_id'],
            ['game_listing_field_options.id', 'game_listing_field_options.field_id'],
            name='fk_gpfoo_option_id_field_id',
            ondelete='RESTRICT',
        ),
        CheckConstraint(
            "parent_scope = 'game'",
            name='ck_gpfoo_parent_scope_game',
        ),
        CheckConstraint(
            "("
            "option_id IS NOT NULL "
            "AND added_option_value IS NULL "
            "AND added_option_label IS NULL "
            "AND added_display_order IS NULL "
            "AND added_is_active "
            "AND first_published_at IS NULL"
            ") OR ("
            "option_id IS NULL "
            "AND NOT is_excluded "
            "AND label_override IS NULL "
            "AND display_order_override IS NULL "
            "AND added_option_value IS NOT NULL "
            "AND length(trim(added_option_value)) > 0 "
            "AND added_option_label IS NOT NULL "
            "AND length(trim(added_option_label)) > 0"
            ")",
            name='ck_gpfoo_dual_mode_valid',
        ),
        CheckConstraint(
            "label_override IS NULL OR length(trim(label_override)) > 0",
            name='ck_gpfoo_label_override_not_empty',
        ),
        CheckConstraint(
            "display_order_override IS NULL OR display_order_override >= 0",
            name='ck_gpfoo_display_order_non_negative',
        ),
        CheckConstraint(
            "added_display_order IS NULL OR added_display_order >= 0",
            name='ck_gpfoo_added_display_order_non_negative',
        ),
        Index(
            'uq_gpfoo_gp_option_id',
            'game_platform_id',
            'option_id',
            unique=True,
            postgresql_where=text('option_id IS NOT NULL'),
            sqlite_where=text('option_id IS NOT NULL'),
        ),
        Index(
            'uq_gpfoo_gp_field_added_value_lower',
            'game_platform_id',
            'field_id',
            func.lower(added_option_value),
            unique=True,
            postgresql_where=text('option_id IS NULL'),
            sqlite_where=text('option_id IS NULL'),
        ),
        Index(
            'idx_gpfoo_gp_field',
            'game_platform_id',
            'field_id',
        ),
    )

    game_platform = db.relationship(
        'GamePlatform',
        primaryjoin=(
            'and_(GamePlatformFieldOptionOverride.game_platform_id == GamePlatform.id, '
            'GamePlatformFieldOptionOverride.game_id == GamePlatform.game_id)'
        ),
        foreign_keys=[game_platform_id, game_id],
        back_populates='option_overrides',
        overlaps='field,option,option_overrides',
    )

    field = db.relationship(
        'GameListingField',
        primaryjoin=(
            'and_(GamePlatformFieldOptionOverride.field_id == GameListingField.id, '
            'GamePlatformFieldOptionOverride.game_id == GameListingField.game_id, '
            'GamePlatformFieldOptionOverride.parent_scope == GameListingField.scope)'
        ),
        foreign_keys=[field_id, game_id, parent_scope],
        back_populates='option_overrides',
        overlaps='game_platform,option,option_overrides',
    )

    option = db.relationship(
        'GameListingFieldOption',
        primaryjoin=(
            'and_(GamePlatformFieldOptionOverride.option_id == GameListingFieldOption.id, '
            'GamePlatformFieldOptionOverride.field_id == GameListingFieldOption.field_id)'
        ),
        foreign_keys=[option_id, field_id],
        back_populates='platform_overrides',
        overlaps='field,game_platform,option_overrides',
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if self.parent_scope is None:
            self.parent_scope = FieldScope.GAME
        self._validate_relationship_consistency_and_mode(require_parent=False)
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
        if self.option is not None:
            if self.option_id is None and self.option.id is not None:
                self.option_id = self.option.id
            if self.field_id is None and self.option.field_id is not None:
                self.field_id = self.option.field_id
            if (
                self.field is None
                and self.field_id is None
                and inspect(self.option).attrs.field.loaded_value is not NO_VALUE
                and self.option.field is not None
            ):
                self.field = self.option.field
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

    @property
    def is_platform_addition(self) -> bool:
        """Return True when this row defines a platform-specific added option."""
        opt_attr = inspect(self).attrs.option
        has_opt_rel = opt_attr.loaded_value is not NO_VALUE and self.option is not None
        return self.option_id is None and not has_opt_rel

    def _validate_relationship_consistency_and_mode(
        self,
        executor=None,
        *,
        require_parent: bool = True,
    ) -> None:
        """
        Validate consistency across GamePlatform, GameListingField,
        GameListingFieldOption, their FK columns, parent field_type, and
        Mode A vs Mode B attribute exclusivity.
        """
        from app.models.game_listing_field_option import GameListingFieldOption
        from app.models.game_platform import GamePlatform

        if self.parent_scope != FieldScope.GAME:
            raise ValueError(
                "GamePlatformFieldOptionOverride can only target common ('game') fields."
            )

        eff_executor = executor if executor is not None else object_session(self)
        insp = inspect(self)
        gp_rel = self.game_platform if insp.attrs.game_platform.loaded_value is not NO_VALUE else None
        field_rel = self.field if insp.attrs.field.loaded_value is not NO_VALUE else None
        opt_rel = self.option if insp.attrs.option.loaded_value is not NO_VALUE else None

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

        # Determine mode from relationship presence as well as option_id so transient
        # inherited-option overrides (where option.id is still None) remain Mode A.
        is_mode_a = (opt_rel is not None) or (self.option_id is not None)
        opt_obj = None
        if is_mode_a:
            opt_obj = resolve_parent_record(
                eff_executor,
                GameListingFieldOption,
                opt_rel,
                self.option_id,
                rel_name='option',
                fk_name='option_id',
                required=require_parent,
                columns=(GameListingFieldOption.id, GameListingFieldOption.field_id),
            )

        eff_field_rel = field_rel
        eff_field_id = self.field_id
        if eff_field_rel is None and eff_field_id is None and opt_obj is not None:
            if isinstance(opt_obj, GameListingFieldOption):
                opt_field_attr = inspect(opt_obj).attrs.field
                if opt_field_attr.loaded_value is not NO_VALUE and opt_obj.field is not None:
                    eff_field_rel = opt_obj.field
            if eff_field_id is None:
                eff_field_id = opt_obj.field_id

        field_obj = resolve_parent_record(
            eff_executor,
            GameListingField,
            eff_field_rel,
            eff_field_id,
            rel_name='field',
            fk_name='field_id',
            required=require_parent,
            columns=(
                GameListingField.id,
                GameListingField.game_id,
                GameListingField.scope,
                GameListingField.field_type,
            ),
        )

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
                raise ValueError(
                    "GamePlatformFieldOptionOverride can only target common ('game') fields."
                )
            if field_obj.field_type not in FieldType.OPTION_TYPES:
                raise ValueError(
                    f"Option overrides/additions cannot target field_type '{field_obj.field_type}'; "
                    "must be 'select' or 'multi_select'."
                )

        if opt_obj is not None and field_obj is not None:
            opt_field_id = opt_obj.field_id
            target_field_id = field_obj.id if field_obj.id is not None else self.field_id
            if opt_field_id is not None and target_field_id is not None and opt_field_id != target_field_id:
                raise ValueError("option does not belong to the specified field_id.")
            if isinstance(opt_obj, GameListingFieldOption) and isinstance(field_obj, GameListingField):
                opt_field_attr = inspect(opt_obj).attrs.field
                if (
                    opt_field_attr.loaded_value is not NO_VALUE
                    and opt_obj.field is not None
                    and opt_obj.field is not field_obj
                    and (
                        opt_obj.field.id is None
                        or field_obj.id is None
                        or opt_obj.field.id != field_obj.id
                    )
                ):
                    raise ValueError("option does not belong to the specified field.")

        if gp_game_obj is not None and field_game_obj is not None and gp_game_obj is not field_game_obj:
            if gp_game_obj.id is None or field_game_obj.id is None or gp_game_obj.id != field_game_obj.id:
                raise ValueError(
                    "GamePlatformFieldOptionOverride game_platform and field belong to different games."
                )

        game_ids = {gid for gid in (self.game_id, gp_game_id, field_game_id) if gid is not None}
        if len(game_ids) > 1:
            raise ValueError(
                "GamePlatformFieldOptionOverride game_platform, field, and game_id must belong to the same game."
            )

        if is_mode_a:
            if (
                self.added_option_value is not None
                or self.added_option_label is not None
                or self.added_display_order is not None
                or (self.added_is_active is False)
                or self.first_published_at is not None
            ):
                raise ValueError(
                    "Mode A inherited-option overrides cannot specify platform-added option fields or first_published_at."
                )
        else:
            if self.is_excluded or self.label_override is not None or self.display_order_override is not None:
                raise ValueError(
                    "Mode B platform-added options cannot specify Mode A exclusion or override fields."
                )

    @validates('parent_scope')
    def validate_parent_scope(self, key, value):
        if value != FieldScope.GAME:
            raise ValueError(
                "GamePlatformFieldOptionOverride can only target common ('game') fields."
            )
        return value

    @validates('label_override', 'added_option_label')
    def validate_labels(self, key, value):
        return validate_bounded_string(value, key, 120, required=False)

    @validates('added_option_value')
    def validate_added_option_value(self, key, value):
        if value is None:
            return None
        return validate_snake_case_identifier(value, 'added_option_value', max_length=64)

    @validates('display_order_override', 'added_display_order')
    def validate_display_orders(self, key, value):
        return validate_non_negative_int(value, key, required=False)

    def __repr__(self) -> str:
        mode = 'addition' if self.option_id is None else 'override'
        return (
            f"<GamePlatformFieldOptionOverride id={self.id} mode={mode} "
            f"gp_id={self.game_platform_id} field_id={self.field_id}>"
        )


def _assert_option_override_deletable(executor, target: GamePlatformFieldOptionOverride) -> None:
    """
    Mode-specific deletion protection:
    - Mode B (`option_id IS NULL`): blocked once `first_published_at` is committed or set.
    - Mode A (`option_id IS NOT NULL`): blocked when its owning `GamePlatform` has
      published configuration history.
    """
    from app.models.game_platform import is_game_platform_published

    insp = inspect(target)
    opt_attr = insp.attrs.option_id
    gp_attr = insp.attrs.game_platform_id
    eff_option_id = opt_attr.loaded_value if opt_attr.loaded_value is not NO_VALUE else None
    eff_gp_id = gp_attr.loaded_value if gp_attr.loaded_value is not NO_VALUE else None
    has_opt_rel = (
        insp.attrs.option.loaded_value is not NO_VALUE and target.option is not None
    )

    if insp.persistent and getattr(target, 'id', None) is not None:
        row = executor.execute(
            select(
                GamePlatformFieldOptionOverride.option_id,
                GamePlatformFieldOptionOverride.game_platform_id,
            ).where(GamePlatformFieldOptionOverride.id == target.id)
        ).one_or_none()
        if row is not None:
            eff_option_id, eff_gp_id = row
            has_opt_rel = False

    if eff_option_id is None and not has_opt_rel:
        pub_attr = insp.attrs.first_published_at
        in_memory_pub = target.first_published_at if pub_attr.loaded_value is not NO_VALUE else None
        if (
            get_committed_first_published_at(target, executor=executor) is not None
            or in_memory_pub is not None
        ):
            raise CatalogueImmutabilityError(
                "Published platform-added option records cannot be deleted; "
                "deactivate with added_is_active=False instead."
            )
    else:
        gp_rel_attr = insp.attrs.game_platform
        gp_target = gp_rel_attr.loaded_value if gp_rel_attr.loaded_value is not NO_VALUE else None
        if (eff_gp_id is not None or gp_target is not None) and is_game_platform_published(
            executor, eff_gp_id, target=gp_target, _allow_deleted_target=True
        ):
            raise CatalogueImmutabilityError(
                "Inherited-option overrides on a published GamePlatform cannot be permanently deleted; "
                "update override settings in a new draft instead."
            )


_MODE_A_IMMUTABLE_ATTRS = ('option_id', 'field_id', 'game_platform_id', 'game_id', 'parent_scope')
_MODE_B_IMMUTABLE_ATTRS = (
    'added_option_value',
    'field_id',
    'game_platform_id',
    'game_id',
    'option_id',
    'parent_scope',
)


def _enforce_option_override_immutability_and_markers(executor, target: GamePlatformFieldOptionOverride) -> None:
    """
    Enforce Mode A/Mode B publication-marker rules and structural immutability across
    Session flush and mapper INSERT/UPDATE events.
    """
    from app.models.game_platform import is_game_platform_published

    insp = inspect(target)
    if not insp.persistent:
        opt_attr = insp.attrs.option
        has_opt_rel = opt_attr.loaded_value is not NO_VALUE and target.option is not None
        if target.option_id is not None or has_opt_rel:
            if target.first_published_at is not None:
                raise ValueError("Mode A inherited-option overrides cannot set first_published_at.")
        else:
            enforce_publication_marker_and_immutability(
                target,
                _MODE_B_IMMUTABLE_ATTRS,
                'GamePlatformFieldOptionOverride',
                executor=executor,
            )
        return

    row = executor.execute(
        select(
            GamePlatformFieldOptionOverride.option_id,
            GamePlatformFieldOptionOverride.game_platform_id,
        ).where(GamePlatformFieldOptionOverride.id == target.id)
    ).one_or_none()

    db_option_id = row[0] if row is not None else target.option_id
    db_gp_id = row[1] if row is not None else target.game_platform_id

    if db_option_id is None:
        enforce_publication_marker_and_immutability(
            target,
            _MODE_B_IMMUTABLE_ATTRS,
            'GamePlatformFieldOptionOverride',
            executor=executor,
        )
    else:
        if target.first_published_at is not None:
            raise ValueError("Mode A inherited-option overrides cannot set first_published_at.")
        gp_rel_attr = insp.attrs.game_platform
        gp_target = gp_rel_attr.loaded_value if gp_rel_attr.loaded_value is not NO_VALUE else None
        if is_game_platform_published(executor, db_gp_id, target=gp_target):
            changed = [
                attr for attr in _MODE_A_IMMUTABLE_ATTRS
                if insp.attrs[attr].history.has_changes()
            ]
            if changed:
                raise CatalogueImmutabilityError(
                    f"Mode A GamePlatformFieldOptionOverride attribute(s) {', '.join(changed)} "
                    "cannot be changed after owning GamePlatform publication."
                )


@event.listens_for(Session, 'before_flush')
def _guard_option_override_on_before_flush(session, flush_context, instances):
    """
    Validate Mode A/B consistency, publication markers, and parent field_type
    (including pending/dirty parent fields), and block deletion of published
    Mode B additions or Mode A overrides on published GamePlatforms.
    """
    for obj in list(session.new) + list(session.dirty):
        if isinstance(obj, GamePlatformFieldOptionOverride) and obj not in session.deleted:
            _enforce_option_override_immutability_and_markers(session, obj)
            obj._validate_relationship_consistency_and_mode(session, require_parent=True)

    for obj in list(session.deleted):
        if isinstance(obj, GamePlatformFieldOptionOverride):
            _assert_option_override_deletable(session, obj)


@event.listens_for(GamePlatformFieldOptionOverride, 'before_insert')
def _validate_option_override_before_insert(mapper, connection, target):
    """Validate publication markers, Mode A/B consistency, ownership, and option-type compatibility."""
    _enforce_option_override_immutability_and_markers(connection, target)
    target._validate_relationship_consistency_and_mode(connection, require_parent=True)


@event.listens_for(GamePlatformFieldOptionOverride, 'before_update')
def _enforce_published_option_override_immutability(mapper, connection, target):
    """Enforce mode-specific immutability and publication markers on option overrides/additions."""
    _enforce_option_override_immutability_and_markers(connection, target)
    target._validate_relationship_consistency_and_mode(connection, require_parent=True)


@event.listens_for(GamePlatformFieldOptionOverride, 'before_delete')
def _prevent_published_option_override_delete(mapper, connection, target):
    """Defense-in-depth guard blocking deletion of published Mode A/B overrides."""
    _assert_option_override_deletable(connection, target)
