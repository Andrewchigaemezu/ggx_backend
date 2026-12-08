"""
GameListingField model module.

Defines administrator-configured dynamic listing fields scoped either to a Game
(common inherited fields: `scope='game'`, `game_platform_id IS NULL`) or to a
specific GamePlatform (`scope='game_platform'`, `game_platform_id IS NOT NULL`).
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
    text,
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
    validate_snake_case_identifier,
    validate_validation_rules_for_type,
)


class FieldType:
    """Approved dynamic listing field types for GGX Phase 3A."""

    TEXT = 'text'
    LONG_TEXT = 'long_text'
    NUMBER = 'number'
    SELECT = 'select'
    MULTI_SELECT = 'multi_select'
    BOOLEAN = 'boolean'
    DATE = 'date'

    ALL = (
        TEXT,
        LONG_TEXT,
        NUMBER,
        SELECT,
        MULTI_SELECT,
        BOOLEAN,
        DATE,
    )
    OPTION_TYPES = frozenset({SELECT, MULTI_SELECT})


class FieldScope:
    """Ownership scope for a dynamic listing field."""

    GAME = 'game'
    GAME_PLATFORM = 'game_platform'

    ALL = (GAME, GAME_PLATFORM)


class GameListingField(db.Model):
    """
    Dynamic field definition for gaming account listings.

    `field_key`, `field_type`, and ownership attributes become immutable after the
    field has appeared in any published configuration snapshot (`first_published_at`).
    """

    __tablename__ = 'game_listing_fields'

    id = db.Column(
        db.Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    game_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'games.id',
            ondelete='RESTRICT',
            name='fk_glf_game_id_games',
        ),
        nullable=False,
    )

    # NULL for common game-wide fields; non-NULL for platform-specific fields
    game_platform_id = db.Column(
        db.Uuid(as_uuid=True),
        nullable=True,
    )

    scope = db.Column(
        db.String(20),
        nullable=False,
        default=FieldScope.GAME,
        server_default=FieldScope.GAME,
    )

    field_key = db.Column(
        db.String(64),
        nullable=False,
    )

    label = db.Column(
        db.String(120),
        nullable=False,
    )

    field_type = db.Column(
        db.String(20),
        nullable=False,
    )

    help_text = db.Column(
        db.Text,
        nullable=True,
    )

    placeholder = db.Column(
        db.String(160),
        nullable=True,
    )

    is_required = db.Column(
        db.Boolean,
        nullable=False,
        default=False,
        server_default=expression.false(),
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

    # Normalized validation rule columns (interpreted per field_type)
    min_length = db.Column(db.Integer, nullable=True)
    max_length = db.Column(db.Integer, nullable=True)
    regex_pattern = db.Column(db.String(255), nullable=True)

    min_value = db.Column(db.Numeric(18, 4), nullable=True)
    max_value = db.Column(db.Numeric(18, 4), nullable=True)
    allow_decimal = db.Column(db.Boolean, nullable=True)

    min_date = db.Column(db.Date, nullable=True)
    max_date = db.Column(db.Date, nullable=True)

    min_selections = db.Column(db.Integer, nullable=True)
    max_selections = db.Column(db.Integer, nullable=True)

    # Populated on first publication; locks field_key, field_type, scope, and deletion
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
        # Composite FK guarantees platform-specific fields only attach to a
        # GamePlatform belonging to the exact same Game.
        ForeignKeyConstraint(
            ['game_platform_id', 'game_id'],
            ['game_platforms.id', 'game_platforms.game_id'],
            name='fk_glf_gp_id_game_id',
            ondelete='RESTRICT',
        ),
        # Composite candidate key referenced by override tables to ensure only
        # common (`scope='game'`) fields of the same Game can be overridden.
        UniqueConstraint(
            'id',
            'game_id',
            'scope',
            name='uq_glf_id_game_id_scope',
        ),
        CheckConstraint(
            "scope IN ('game', 'game_platform')",
            name='ck_glf_scope_valid',
        ),
        CheckConstraint(
            "(scope = 'game' AND game_platform_id IS NULL) "
            "OR (scope = 'game_platform' AND game_platform_id IS NOT NULL)",
            name='ck_glf_scope_matches_platform',
        ),
        CheckConstraint(
            "length(trim(field_key)) > 0",
            name='ck_glf_key_not_empty',
        ),
        CheckConstraint(
            "length(trim(label)) > 0",
            name='ck_glf_label_not_empty',
        ),
        CheckConstraint(
            "field_type IN ('text', 'long_text', 'number', 'select', 'multi_select', 'boolean', 'date')",
            name='ck_glf_field_type_valid',
        ),
        CheckConstraint(
            "display_order >= 0",
            name='ck_glf_display_order_non_negative',
        ),
        CheckConstraint(
            "(min_length IS NULL OR min_length >= 0) "
            "AND (max_length IS NULL OR max_length >= 1) "
            "AND (min_length IS NULL OR max_length IS NULL OR max_length >= min_length)",
            name='ck_glf_length_bounds_valid',
        ),
        CheckConstraint(
            "min_value IS NULL OR max_value IS NULL OR max_value >= min_value",
            name='ck_glf_value_bounds_valid',
        ),
        CheckConstraint(
            "min_date IS NULL OR max_date IS NULL OR max_date >= min_date",
            name='ck_glf_date_bounds_valid',
        ),
        CheckConstraint(
            "(min_selections IS NULL OR min_selections >= 0) "
            "AND (max_selections IS NULL OR max_selections >= 1) "
            "AND (min_selections IS NULL OR max_selections IS NULL OR max_selections >= min_selections)",
            name='ck_glf_selection_bounds_valid',
        ),
        CheckConstraint(
            "("
            "field_type IN ('text', 'long_text') "
            "AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL "
            "AND min_date IS NULL AND max_date IS NULL "
            "AND min_selections IS NULL AND max_selections IS NULL"
            ") OR ("
            "field_type = 'number' "
            "AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL "
            "AND min_date IS NULL AND max_date IS NULL "
            "AND min_selections IS NULL AND max_selections IS NULL"
            ") OR ("
            "field_type = 'date' "
            "AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL "
            "AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL "
            "AND min_selections IS NULL AND max_selections IS NULL"
            ") OR ("
            "field_type IN ('select', 'multi_select') "
            "AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL "
            "AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL "
            "AND min_date IS NULL AND max_date IS NULL"
            ") OR ("
            "field_type = 'boolean' "
            "AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL "
            "AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL "
            "AND min_date IS NULL AND max_date IS NULL "
            "AND min_selections IS NULL AND max_selections IS NULL"
            ")",
            name='ck_glf_validation_rules_match_type',
        ),
        Index(
            'uq_glf_game_field_key_lower',
            'game_id',
            func.lower(field_key),
            unique=True,
            postgresql_where=text("game_platform_id IS NULL"),
            sqlite_where=text("game_platform_id IS NULL"),
        ),
        Index(
            'uq_glf_gp_field_key_lower',
            'game_platform_id',
            func.lower(field_key),
            unique=True,
            postgresql_where=text("game_platform_id IS NOT NULL"),
            sqlite_where=text("game_platform_id IS NOT NULL"),
        ),
        Index(
            'idx_glf_game_scope_order',
            'game_id',
            'scope',
            'display_order',
        ),
        Index(
            'idx_glf_gp_order',
            'game_platform_id',
            'display_order',
        ),
    )

    game = db.relationship(
        'Game',
        foreign_keys=[game_id],
        back_populates='listing_fields',
    )

    game_platform = db.relationship(
        'GamePlatform',
        primaryjoin=(
            'and_(GameListingField.game_platform_id == GamePlatform.id, '
            'GameListingField.game_id == GamePlatform.game_id)'
        ),
        foreign_keys=[game_platform_id, game_id],
        back_populates='platform_fields',
        overlaps='game,listing_fields',
    )

    options = db.relationship(
        'GameListingFieldOption',
        foreign_keys='GameListingFieldOption.field_id',
        back_populates='field',
        order_by='GameListingFieldOption.display_order',
        cascade='all',
    )

    field_overrides = db.relationship(
        'GamePlatformFieldOverride',
        primaryjoin=(
            'and_(GamePlatformFieldOverride.field_id == GameListingField.id, '
            'GamePlatformFieldOverride.game_id == GameListingField.game_id, '
            'GamePlatformFieldOverride.parent_scope == GameListingField.scope)'
        ),
        foreign_keys=(
            '[GamePlatformFieldOverride.field_id, '
            'GamePlatformFieldOverride.game_id, '
            'GamePlatformFieldOverride.parent_scope]'
        ),
        back_populates='field',
        overlaps='game_platform,field_overrides',
        cascade='all',
    )

    option_overrides = db.relationship(
        'GamePlatformFieldOptionOverride',
        primaryjoin=(
            'and_(GamePlatformFieldOptionOverride.field_id == GameListingField.id, '
            'GamePlatformFieldOptionOverride.game_id == GameListingField.game_id, '
            'GamePlatformFieldOptionOverride.parent_scope == GameListingField.scope)'
        ),
        foreign_keys=(
            '[GamePlatformFieldOptionOverride.field_id, '
            'GamePlatformFieldOptionOverride.game_id, '
            'GamePlatformFieldOptionOverride.parent_scope]'
        ),
        back_populates='field',
        overlaps='game_platform,option,option_overrides',
        cascade='all',
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._validate_game_and_platform_consistency(require_parent=False)
        if self.game is not None and self.game_id is None and self.game.id is not None:
            self.game_id = self.game.id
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

        has_gp = self.game_platform_id is not None or self.game_platform is not None
        if 'scope' not in kwargs:
            self.scope = FieldScope.GAME_PLATFORM if has_gp else FieldScope.GAME
        elif self.scope == FieldScope.GAME and has_gp:
            raise ValueError("Common ('game') fields cannot specify game_platform or game_platform_id.")
        elif self.scope == FieldScope.GAME_PLATFORM and not has_gp:
            raise ValueError("Platform-specific ('game_platform') fields require game_platform or game_platform_id.")

        if self.field_type is not None:
            self.validate_validation_rules_compatibility()

    def _validate_game_and_platform_consistency(self, executor=None, *, require_parent: bool = True) -> None:
        """
        Validate Game and optional GamePlatform references, rejecting missing parents,
        deleted parents, contradictory relationship/FK pairs, and cross-game assignments
        before SQL flush while preserving valid transient relationship-only graphs.
        """
        from app.models.game import Game
        from app.models.game_platform import GamePlatform

        eff_executor = executor if executor is not None else object_session(self)
        insp = inspect(self)
        game_rel = self.game if insp.attrs.game.loaded_value is not NO_VALUE else None
        gp_rel = self.game_platform if insp.attrs.game_platform.loaded_value is not NO_VALUE else None

        is_platform_scoped = self.scope == FieldScope.GAME_PLATFORM
        gp_obj = None
        if gp_rel is not None or self.game_platform_id is not None or (
            require_parent and is_platform_scoped
        ):
            gp_obj = resolve_parent_record(
                eff_executor,
                GamePlatform,
                gp_rel,
                self.game_platform_id,
                rel_name='game_platform',
                fk_name='game_platform_id',
                required=(require_parent and is_platform_scoped),
                columns=(GamePlatform.id, GamePlatform.game_id),
            )

        gp_game_obj = None
        gp_game_id = None
        if gp_obj is not None:
            gp_game_id = gp_obj.game_id
            if isinstance(gp_obj, GamePlatform):
                gp_game_attr = inspect(gp_obj).attrs.game
                if gp_game_attr.loaded_value is not NO_VALUE and gp_obj.game is not None:
                    gp_game_obj = gp_obj.game
                    if gp_game_id is None:
                        gp_game_id = gp_game_obj.id
            if require_parent and gp_game_id is None and gp_game_obj is None:
                raise ValueError("Referenced GamePlatform has no associated Game.")

        has_explicit_game = game_rel is not None or self.game_id is not None
        game_obj = None
        if has_explicit_game or (require_parent and gp_obj is None):
            game_obj = resolve_parent_record(
                eff_executor,
                Game,
                game_rel,
                self.game_id,
                rel_name='game',
                fk_name='game_id',
                required=(require_parent and gp_obj is None),
                columns=(Game.id,),
            )

        # When GamePlatform is provided without an explicit Game on this field,
        # verify that the Game referenced by GamePlatform also resolves cleanly.
        if game_obj is None and gp_obj is not None and (
            require_parent or gp_game_obj is not None
        ):
            resolve_parent_record(
                eff_executor,
                Game,
                gp_game_obj,
                gp_game_id,
                rel_name='game',
                fk_name='game_id',
                required=require_parent,
                columns=(Game.id,),
            )

        target_game_obj = game_obj if isinstance(game_obj, Game) else None
        if target_game_obj is not None and gp_game_obj is not None and target_game_obj is not gp_game_obj:
            if target_game_obj.id is None or gp_game_obj.id is None or target_game_obj.id != gp_game_obj.id:
                raise ValueError("game and game_platform belong to different games.")

        resolved_game_id = game_obj.id if game_obj is not None and game_obj.id is not None else self.game_id
        if resolved_game_id is not None and gp_game_id is not None and resolved_game_id != gp_game_id:
            raise ValueError("game_id and game_platform belong to different games.")

    def validate_validation_rules_compatibility(self) -> None:
        """
        Validate that populated validation columns are compatible with `field_type`
        and that paired min/max bounds are consistently ordered.
        """
        values = {attr: getattr(self, attr) for attr in ALL_VALIDATION_ATTRS}
        validate_validation_rules_for_type(self.field_type, values)

    @validates('scope')
    def validate_scope(self, key, value):
        if not isinstance(value, str):
            raise TypeError("scope must be a string.")
        normalized = value.strip().lower()
        if normalized not in FieldScope.ALL:
            raise ValueError(
                f"Invalid scope '{value}'. Allowed scopes: {', '.join(FieldScope.ALL)}"
            )
        return normalized

    @validates('field_key')
    def validate_field_key(self, key, value):
        return validate_snake_case_identifier(value, 'field_key', max_length=64)

    @validates('label')
    def validate_label(self, key, value):
        return validate_bounded_string(value, 'label', 120, required=True)

    @validates('field_type')
    def validate_field_type(self, key, value):
        if not isinstance(value, str):
            raise TypeError("field_type must be a string.")
        normalized = value.strip().lower()
        if normalized not in FieldType.ALL:
            raise ValueError(
                f"Invalid field_type '{value}'. Allowed types: {', '.join(FieldType.ALL)}"
            )
        return normalized

    @validates('display_order')
    def validate_display_order(self, key, value):
        return validate_non_negative_int(value, 'display_order', required=True)

    @validates('min_length', 'min_selections')
    def validate_non_negative_limits(self, key, value):
        return validate_non_negative_int(value, key, required=False)

    @validates('max_length', 'max_selections')
    def validate_positive_limits(self, key, value):
        if value is None:
            return None
        parsed = validate_non_negative_int(value, key, required=False)
        if parsed is not None and parsed < 1:
            raise ValueError(f"{key} must be >= 1.")
        return parsed

    @validates('min_value', 'max_value')
    def validate_numeric_bounds(self, key, value):
        return validate_numeric_bound(value, key)

    @validates('regex_pattern')
    def validate_regex_pattern(self, key, value):
        return validate_regex_pattern_value(value, 'regex_pattern')

    @validates('min_date', 'max_date')
    def validate_date_bounds(self, key, value):
        return validate_date_bound_value(value, key)

    @validates('allow_decimal')
    def validate_allow_decimal(self, key, value):
        if value is not None and not isinstance(value, bool):
            raise TypeError("allow_decimal must be a boolean or None.")
        return value

    def __repr__(self) -> str:
        return (
            f"<GameListingField id={self.id} scope={self.scope} "
            f"key={self.field_key} type={self.field_type}>"
        )


def _child_belongs_to_field(child, target: GameListingField) -> bool:
    """Return True if a pending/dirty child record references `target` via rel or FK."""
    field_attr = inspect(child).attrs.get('field')
    if field_attr is not None and field_attr.loaded_value is not NO_VALUE and child.field is target:
        return True
    return target.id is not None and getattr(child, 'field_id', None) == target.id


def _assert_field_deletable(executor, target: GameListingField) -> None:
    """
    Prevent permanent deletion of a published field or any field with published
    child dependencies or overrides on a published GamePlatform; deactivate with
    `is_active=False` instead.
    """
    from app.models.game_listing_field_option import GameListingFieldOption
    from app.models.game_platform import is_game_platform_published
    from app.models.game_platform_field_option_override import GamePlatformFieldOptionOverride
    from app.models.game_platform_field_override import GamePlatformFieldOverride

    insp = inspect(target)
    pub_attr_state = insp.attrs.first_published_at
    in_memory_pub = (
        target.first_published_at if pub_attr_state.loaded_value is not NO_VALUE else None
    )
    if (
        get_committed_first_published_at(target, executor=executor) is not None
        or in_memory_pub is not None
    ):
        raise CatalogueImmutabilityError(
            "Published GameListingField records cannot be deleted; deactivate with is_active=False instead."
        )

    eff_gp_id = target.game_platform_id if insp.attrs.game_platform_id.loaded_value is not NO_VALUE else None
    if insp.persistent and target.id is not None:
        db_gp_id = executor.execute(
            select(GameListingField.game_platform_id).where(GameListingField.id == target.id)
        ).scalar_one_or_none()
        eff_gp_id = db_gp_id

    gp_rel_attr = insp.attrs.game_platform
    gp_target = gp_rel_attr.loaded_value if gp_rel_attr.loaded_value is not NO_VALUE else None
    if (eff_gp_id is not None or gp_target is not None) and is_game_platform_published(
        executor, eff_gp_id, target=gp_target, _allow_deleted_target=True
    ):
        raise CatalogueImmutabilityError(
            "GameListingField belonging to a published GamePlatform cannot be deleted; "
            "deactivate with is_active=False instead."
        )

    if target.id is not None and executor is not None:
        has_published_option = executor.execute(
            select(GameListingFieldOption.id)
            .where(
                GameListingFieldOption.field_id == target.id,
                GameListingFieldOption.first_published_at.is_not(None),
            )
            .limit(1)
        ).scalar_one_or_none()
        if has_published_option is not None:
            raise CatalogueImmutabilityError(
                "GameListingField has published options and cannot be deleted."
            )

        # Check both self-marked field overrides AND field overrides on published GamePlatforms
        field_override_rows = executor.execute(
            select(
                GamePlatformFieldOverride.game_platform_id,
                GamePlatformFieldOverride.first_published_at,
            ).where(GamePlatformFieldOverride.field_id == target.id)
        ).all()
        for gp_id, ov_pub_at in field_override_rows:
            if ov_pub_at is not None or is_game_platform_published(
                executor, gp_id, _allow_deleted_target=True
            ):
                raise CatalogueImmutabilityError(
                    "GameListingField has published field overrides or overrides on a published GamePlatform "
                    "and cannot be deleted."
                )

        has_published_added_opt = executor.execute(
            select(GamePlatformFieldOptionOverride.id)
            .where(
                GamePlatformFieldOptionOverride.field_id == target.id,
                GamePlatformFieldOptionOverride.first_published_at.is_not(None),
            )
            .limit(1)
        ).scalar_one_or_none()
        if has_published_added_opt is not None:
            raise CatalogueImmutabilityError(
                "GameListingField has published platform-added options and cannot be deleted."
            )

        # Mode A inherited-option overrides/exclusions rely on the owning
        # GamePlatform's published configuration history and target option status.
        mode_a_rows = executor.execute(
            select(
                GamePlatformFieldOptionOverride.game_platform_id,
                GamePlatformFieldOptionOverride.option_id,
            ).where(
                GamePlatformFieldOptionOverride.field_id == target.id,
                GamePlatformFieldOptionOverride.option_id.is_not(None),
            )
        ).all()
        for gp_id, opt_id in mode_a_rows:
            if is_game_platform_published(executor, gp_id, _allow_deleted_target=True):
                raise CatalogueImmutabilityError(
                    "GameListingField has inherited-option overrides on a published GamePlatform "
                    "and cannot be deleted."
                )
            if opt_id is not None:
                opt_pub = executor.execute(
                    select(GameListingFieldOption.first_published_at)
                    .where(GameListingFieldOption.id == opt_id)
                ).scalar_one_or_none()
                if opt_pub is not None:
                    raise CatalogueImmutabilityError(
                        "GameListingField has inherited-option overrides referencing a published option "
                        "and cannot be deleted."
                    )

    # Collect all in-memory & Session pending/dirty child candidates (handles rel-only links where FK is None),
    # skipping children already scheduled for deletion in `Session.deleted` (published children remain
    # independently protected by persisted DB checks above and their own delete listeners).
    session_candidates = []
    if isinstance(executor, Session):
        session_candidates.extend(list(executor.new) + list(executor.dirty))
    for rel_name in ('options', 'field_overrides', 'option_overrides'):
        rel_attr = insp.attrs.get(rel_name)
        if rel_attr is not None and rel_attr.loaded_value is not NO_VALUE:
            session_candidates.extend(getattr(target, rel_name))

    seen_ids = set()
    for pending in session_candidates:
        if id(pending) in seen_ids:
            continue
        seen_ids.add(id(pending))
        if isinstance(executor, Session) and pending in executor.deleted:
            continue
        if isinstance(pending, GameListingFieldOption) and _child_belongs_to_field(pending, target):
            if pending.first_published_at is not None:
                raise CatalogueImmutabilityError(
                    "GameListingField has published options and cannot be deleted."
                )
            if pending.id is not None and executor is not None:
                has_pub_gp_mode_a = executor.execute(
                    select(GamePlatformFieldOptionOverride.game_platform_id).where(
                        GamePlatformFieldOptionOverride.option_id == pending.id
                    )
                ).scalars().all()
                if any(
                    is_game_platform_published(executor, gp_id, _allow_deleted_target=True)
                    for gp_id in has_pub_gp_mode_a
                ):
                    raise CatalogueImmutabilityError(
                        "GameListingField has options referenced by overrides on a published GamePlatform "
                        "and cannot be deleted."
                    )
            opt_overrides_attr = inspect(pending).attrs.get('platform_overrides')
            if opt_overrides_attr is not None and opt_overrides_attr.loaded_value is not NO_VALUE:
                for ov in pending.platform_overrides:
                    if isinstance(executor, Session) and ov in executor.deleted:
                        continue
                    ov_gp_attr = inspect(ov).attrs.game_platform
                    ov_gp = ov_gp_attr.loaded_value if ov_gp_attr.loaded_value is not NO_VALUE else None
                    if is_game_platform_published(
                        executor, ov.game_platform_id, target=ov_gp, _allow_deleted_target=True
                    ):
                        raise CatalogueImmutabilityError(
                            "GameListingField has options referenced by overrides on a published GamePlatform "
                            "and cannot be deleted."
                        )
        elif isinstance(pending, GamePlatformFieldOverride) and _child_belongs_to_field(pending, target):
            pending_gp_attr = inspect(pending).attrs.game_platform
            pending_gp = (
                pending_gp_attr.loaded_value if pending_gp_attr.loaded_value is not NO_VALUE else None
            )
            pending_gp_id = pending.game_platform_id or (pending_gp.id if pending_gp is not None else None)
            if pending.first_published_at is not None or is_game_platform_published(
                executor, pending_gp_id, target=pending_gp, _allow_deleted_target=True
            ):
                raise CatalogueImmutabilityError(
                    "GameListingField has published field overrides or overrides on a published GamePlatform "
                    "and cannot be deleted."
                )
        elif isinstance(pending, GamePlatformFieldOptionOverride) and _child_belongs_to_field(pending, target):
            pending_opt_attr = inspect(pending).attrs.option
            has_opt_rel = (
                pending_opt_attr.loaded_value is not NO_VALUE and pending.option is not None
            )
            is_mode_a = pending.option_id is not None or has_opt_rel
            pending_gp_attr = inspect(pending).attrs.game_platform
            pending_gp = (
                pending_gp_attr.loaded_value if pending_gp_attr.loaded_value is not NO_VALUE else None
            )
            pending_gp_id = pending.game_platform_id or (pending_gp.id if pending_gp is not None else None)
            if pending.first_published_at is not None or (
                is_mode_a
                and is_game_platform_published(
                    executor, pending_gp_id, target=pending_gp, _allow_deleted_target=True
                )
            ):
                raise CatalogueImmutabilityError(
                    "GameListingField has published option override dependencies and cannot be deleted."
                )


def _assert_no_option_dependencies_on_type_change(executor, field_obj: GameListingField) -> None:
    """
    Ensure changing a field away from `select`/`multi_select` does not leave
    persisted or pending option dependencies attached. Options and option overrides
    must be deleted and flushed (or removed in a separate draft transaction) before
    changing `field_type` away from option types.
    """
    from app.models.game_listing_field_option import GameListingFieldOption
    from app.models.game_platform_field_option_override import GamePlatformFieldOptionOverride

    existing_opt = executor.execute(
        select(GameListingFieldOption.id)
        .where(GameListingFieldOption.field_id == field_obj.id)
        .limit(1)
    ).scalar_one_or_none()
    if existing_opt is not None:
        raise ValueError(
            "Cannot change field_type away from select/multi_select while options exist."
        )

    existing_opt_override = executor.execute(
        select(GamePlatformFieldOptionOverride.id)
        .where(GamePlatformFieldOptionOverride.field_id == field_obj.id)
        .limit(1)
    ).scalar_one_or_none()
    if existing_opt_override is not None:
        raise ValueError(
            "Cannot change field_type away from select/multi_select while option overrides exist."
        )

    if isinstance(executor, Session):
        for pending in list(executor.new) + list(executor.dirty):
            if pending in executor.deleted:
                continue
            if (
                isinstance(pending, GameListingFieldOption)
                and _child_belongs_to_field(pending, field_obj)
            ):
                raise ValueError(
                    "Cannot change field_type away from select/multi_select while options exist."
                )
            if (
                isinstance(pending, GamePlatformFieldOptionOverride)
                and _child_belongs_to_field(pending, field_obj)
            ):
                raise ValueError(
                    "Cannot change field_type away from select/multi_select while option overrides exist."
                )


def _validate_scope_and_platform_presence(target: GameListingField) -> None:
    gp_attr = inspect(target).attrs.game_platform
    has_gp = (
        target.game_platform_id is not None
        or (gp_attr.loaded_value is not NO_VALUE and target.game_platform is not None)
    )
    if target.scope == FieldScope.GAME and has_gp:
        raise ValueError("Common ('game') fields cannot specify game_platform or game_platform_id.")
    if target.scope == FieldScope.GAME_PLATFORM and not has_gp:
        raise ValueError("Platform-specific ('game_platform') fields require game_platform or game_platform_id.")


_FIELD_IMMUTABLE_ATTRS = ('field_key', 'field_type', 'scope', 'game_id', 'game_platform_id')


@event.listens_for(Session, 'before_flush')
def _guard_published_field_delete_before_cascades(session, flush_context, instances):
    """
    Validate GameListingField dirty/new compatibility and publication markers
    before flush and reject deleting published GameListingField instances BEFORE
    ORM delete cascades execute child DELETEs.
    """
    for obj in list(session.new) + list(session.dirty):
        if isinstance(obj, GameListingField) and obj not in session.deleted:
            enforce_publication_marker_and_immutability(
                obj,
                _FIELD_IMMUTABLE_ATTRS,
                'GameListingField',
                executor=session,
            )
            obj._validate_game_and_platform_consistency(session, require_parent=True)
            _validate_scope_and_platform_presence(obj)
            obj.validate_validation_rules_compatibility()
            if (
                inspect(obj).attrs.field_type.history.has_changes()
                and obj.field_type not in FieldType.OPTION_TYPES
            ):
                _assert_no_option_dependencies_on_type_change(session, obj)

    for obj in list(session.deleted):
        if isinstance(obj, GameListingField):
            _assert_field_deletable(session, obj)


@event.listens_for(GameListingField, 'before_insert')
def _validate_field_before_insert(mapper, connection, target):
    """Validate publication marker, field_type/rule compatibility, and scope consistency before insert."""
    enforce_publication_marker_and_immutability(
        target,
        _FIELD_IMMUTABLE_ATTRS,
        'GameListingField',
        executor=connection,
    )
    target._validate_game_and_platform_consistency(connection, require_parent=True)
    _validate_scope_and_platform_presence(target)
    target.validate_validation_rules_compatibility()


@event.listens_for(GameListingField, 'before_update')
def _enforce_published_field_immutability(mapper, connection, target):
    """
    Prevent modifying `field_key`, `field_type`, `scope`, `game_id`, or
    `game_platform_id` after the field has appeared in a published configuration.
    Validate rule compatibility and block changing `field_type` away from option
    types while options or option overrides exist.
    """
    enforce_publication_marker_and_immutability(
        target,
        _FIELD_IMMUTABLE_ATTRS,
        'GameListingField',
        executor=connection,
    )
    target._validate_game_and_platform_consistency(connection, require_parent=True)
    _validate_scope_and_platform_presence(target)
    target.validate_validation_rules_compatibility()

    if (
        inspect(target).attrs.field_type.history.has_changes()
        and target.field_type not in FieldType.OPTION_TYPES
    ):
        _assert_no_option_dependencies_on_type_change(connection, target)


@event.listens_for(GameListingField, 'before_delete')
def _prevent_published_field_delete(mapper, connection, target):
    """Defense-in-depth guard blocking permanent deletion of published fields."""
    _assert_field_deletable(connection, target)
