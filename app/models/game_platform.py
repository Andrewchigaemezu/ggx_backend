"""
GamePlatform model module.

Associates a Game with a supported Platform and tracks independent draft
revisions (`draft_revision`), published revisions (`published_revision`), and
the active published snapshot version (`current_config_version`).
"""
import uuid
from sqlalchemy import CheckConstraint, Index, UniqueConstraint, event, func, inspect, select
from sqlalchemy.orm import Session, validates
from sqlalchemy.orm.base import NO_VALUE
from sqlalchemy.sql import expression
from app.extensions import db
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    _is_instance_deleted,
    validate_non_negative_int,
)


class GamePlatform(db.Model):
    """
    Valid Game-Platform pairing carrying independent draft and publication state.
    Exposes composite uniqueness `(id, game_id)` so child field and override tables
    cannot link records across mismatched games.
    """

    __tablename__ = 'game_platforms'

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
            name='fk_game_platforms_game_id_games',
        ),
        nullable=False,
    )

    platform_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey(
            'platforms.id',
            ondelete='RESTRICT',
            name='fk_game_platforms_platform_id_platforms',
        ),
        nullable=False,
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

    # 0 indicates never published; incremented to 1, 2, ... upon publication
    current_config_version = db.Column(
        db.Integer,
        nullable=False,
        default=0,
        server_default='0',
    )

    draft_revision = db.Column(
        db.Integer,
        nullable=False,
        default=1,
        server_default='1',
    )

    # NULL until the GamePlatform association has published at least once
    published_revision = db.Column(
        db.Integer,
        nullable=True,
        default=None,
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
        UniqueConstraint(
            'game_id',
            'platform_id',
            name='uq_game_platforms_game_id_platform_id',
        ),
        # Composite candidate key referenced by GameListingField & overrides
        UniqueConstraint(
            'id',
            'game_id',
            name='uq_game_platforms_id_game_id',
        ),
        CheckConstraint(
            "display_order >= 0",
            name='ck_game_platforms_display_order_non_negative',
        ),
        CheckConstraint(
            "current_config_version >= 0",
            name='ck_game_platforms_config_version_non_negative',
        ),
        CheckConstraint(
            "draft_revision >= 1",
            name='ck_game_platforms_draft_revision_positive',
        ),
        CheckConstraint(
            "published_revision IS NULL OR (published_revision >= 1 AND published_revision <= draft_revision)",
            name='ck_game_platforms_published_revision_valid',
        ),
        Index(
            'idx_game_platforms_platform_id',
            'platform_id',
        ),
        Index(
            'idx_game_platforms_game_active_order',
            'game_id',
            'is_active',
            'display_order',
        ),
    )

    game = db.relationship(
        'Game',
        foreign_keys=[game_id],
        back_populates='game_platforms',
    )

    platform = db.relationship(
        'Platform',
        foreign_keys=[platform_id],
        back_populates='game_platforms',
    )

    platform_fields = db.relationship(
        'GameListingField',
        primaryjoin=(
            'and_(GameListingField.game_platform_id == GamePlatform.id, '
            'GameListingField.game_id == GamePlatform.game_id)'
        ),
        foreign_keys='[GameListingField.game_platform_id, GameListingField.game_id]',
        back_populates='game_platform',
        overlaps='game,listing_fields',
        passive_deletes='all',
    )

    field_overrides = db.relationship(
        'GamePlatformFieldOverride',
        primaryjoin=(
            'and_(GamePlatformFieldOverride.game_platform_id == GamePlatform.id, '
            'GamePlatformFieldOverride.game_id == GamePlatform.game_id)'
        ),
        foreign_keys='[GamePlatformFieldOverride.game_platform_id, GamePlatformFieldOverride.game_id]',
        back_populates='game_platform',
        overlaps='field,field_overrides',
        cascade='all',
    )

    option_overrides = db.relationship(
        'GamePlatformFieldOptionOverride',
        primaryjoin=(
            'and_(GamePlatformFieldOptionOverride.game_platform_id == GamePlatform.id, '
            'GamePlatformFieldOptionOverride.game_id == GamePlatform.game_id)'
        ),
        foreign_keys='[GamePlatformFieldOptionOverride.game_platform_id, GamePlatformFieldOptionOverride.game_id]',
        back_populates='game_platform',
        overlaps='field,option,option_overrides',
        cascade='all',
    )

    config_versions = db.relationship(
        'GamePlatformConfigVersion',
        foreign_keys='GamePlatformConfigVersion.game_platform_id',
        back_populates='game_platform',
        order_by='GamePlatformConfigVersion.version_number',
        passive_deletes='all',
    )

    @property
    def has_unpublished_changes(self) -> bool:
        """Return True when the association has never published or has draft edits pending."""
        return self.published_revision is None or self.draft_revision != self.published_revision

    @validates('display_order')
    def validate_display_order(self, key, value):
        return validate_non_negative_int(value, 'display_order', required=True)

    def __repr__(self) -> str:
        return (
            f"<GamePlatform id={self.id} game_id={self.game_id} "
            f"platform_id={self.platform_id} v={self.current_config_version}>"
        )


def _resolve_gp_instance(
    executor,
    game_platform_id,
    target: GamePlatform | None,
    *,
    allow_deleted: bool = False,
) -> GamePlatform | None:
    """
    Identify and validate the in-memory GamePlatform instance when available.

    - Validates type and `(target.id, game_platform_id)` consistency.
    - Rejects scheduled-for-deletion, already-deleted, and stale detached records
      unless `allow_deleted=True` (used by parent/child deletion guards themselves).
    - Preserves legitimate transient and pending relationship-only GamePlatforms.
    """
    if target is not None:
        if not isinstance(target, GamePlatform):
            raise TypeError("target must be a GamePlatform instance.")
        if game_platform_id is not None and target.id != game_platform_id:
            raise ValueError("GamePlatform target does not match game_platform_id.")

        t_insp = inspect(target)
        if not allow_deleted and _is_instance_deleted(target, executor):
            raise ValueError("GamePlatform is marked for deletion or has already been deleted.")

        if t_insp.transient:
            return target
        if t_insp.pending:
            if isinstance(executor, Session) and t_insp.session is not executor:
                if target.id is None:
                    raise ValueError(
                        "GamePlatform is pending in a different Session and cannot be resolved."
                    )
                found = executor.get(GamePlatform, target.id)
                if found is None:
                    raise ValueError(f"Referenced GamePlatform ({target.id}) does not exist.")
                if not allow_deleted and _is_instance_deleted(found, executor):
                    raise ValueError(f"Referenced GamePlatform ({target.id}) is marked for deletion.")
                return found
            return target

        # Persistent or detached instance with DB identity
        if target.id is None:
            raise ValueError("GamePlatform target has no valid primary key.")

        if not allow_deleted and executor is not None:
            if isinstance(executor, Session):
                if t_insp.persistent and t_insp.session is executor:
                    return target
                found = executor.get(GamePlatform, target.id)
                if found is None:
                    raise ValueError(
                        f"Stale detached GamePlatform ({target.id}) no longer exists in database."
                    )
                if _is_instance_deleted(found, executor):
                    raise ValueError(
                        f"Referenced GamePlatform ({target.id}) is marked for deletion."
                    )
                return found
            exists = executor.execute(
                select(GamePlatform.id).where(GamePlatform.id == target.id)
            ).scalar_one_or_none()
            if exists is None:
                raise ValueError(
                    f"Stale or nonexistent GamePlatform ({target.id}) does not exist in database."
                )

        return target

    if game_platform_id is not None and isinstance(executor, Session):
        for deleted_obj in executor.deleted:
            if not isinstance(deleted_obj, GamePlatform):
                continue
            del_insp = inspect(deleted_obj)
            id_attr = del_insp.attrs.id
            deleted_id = (
                del_insp.identity[0]
                if del_insp.identity
                else (id_attr.loaded_value if id_attr.loaded_value is not NO_VALUE else None)
            )
            if deleted_id == game_platform_id:
                if not allow_deleted:
                    raise ValueError(
                        f"Referenced GamePlatform ({game_platform_id}) is marked for deletion."
                    )
                return deleted_obj
        for pending in executor.new:
            if isinstance(pending, GamePlatform) and pending.id == game_platform_id:
                if not allow_deleted and _is_instance_deleted(pending, executor):
                    raise ValueError(
                        f"Referenced GamePlatform ({game_platform_id}) is marked for deletion."
                    )
                return pending
        ident_key = executor.identity_key(GamePlatform, (game_platform_id,))
        if ident_key in executor.identity_map:
            ident_obj = executor.identity_map[ident_key]
            if not allow_deleted and _is_instance_deleted(ident_obj, executor):
                raise ValueError(
                    f"Referenced GamePlatform ({game_platform_id}) is marked for deletion."
                )
            return ident_obj
    return None


def _child_rel_matches_gp(child, effective_gp_id, resolved_target: GamePlatform | None) -> bool:
    """
    Return True if `child` associates with `effective_gp_id` or `resolved_target`
    via relationship-only, FK-only, persisted, pending, or deleted attribute history
    without triggering lazy database loads on expired/detached instances.
    """
    child_insp = inspect(child)

    gp_id_attr = child_insp.attrs.get('game_platform_id')
    if gp_id_attr is not None and effective_gp_id is not None:
        id_candidates = []
        if gp_id_attr.loaded_value is not NO_VALUE:
            id_candidates.append(gp_id_attr.loaded_value)
        hist = gp_id_attr.history
        id_candidates.extend(hist.unchanged)
        id_candidates.extend(hist.added)
        id_candidates.extend(hist.deleted)
        if any(cand == effective_gp_id for cand in id_candidates if cand is not None):
            return True

    gp_attr = child_insp.attrs.get('game_platform')
    if gp_attr is not None:
        rel_candidates = []
        if gp_attr.loaded_value is not NO_VALUE:
            rel_candidates.append(gp_attr.loaded_value)
        rel_hist = gp_attr.history
        rel_candidates.extend(rel_hist.unchanged)
        rel_candidates.extend(rel_hist.added)
        rel_candidates.extend(rel_hist.deleted)
        for gp_cand in rel_candidates:
            if gp_cand is None:
                continue
            if resolved_target is not None and gp_cand is resolved_target:
                return True
            if effective_gp_id is not None and getattr(gp_cand, 'id', None) == effective_gp_id:
                return True

    return False


def is_game_platform_published(
    executor,
    game_platform_id,
    target: GamePlatform | None = None,
    *,
    _allow_deleted_target: bool = False,
) -> bool:
    """
    Determine whether a GamePlatform has participated in any published
    configuration snapshot or owns published configuration children.

    Resolution order:
    1. Identify and validate the related GamePlatform object where available.
    2. Check current and committed in-memory publication state (and loaded collections).
    3. Check pending/dirty/deleted Session records (including relationship-only links where FK is None).
    4. Check authoritative DB state when an identifier and executor are available.
    5. Return False only after establishing that no published history exists.
    """
    from app.models.game_listing_field import GameListingField
    from app.models.game_platform_config_version import GamePlatformConfigVersion
    from app.models.game_platform_field_option_override import GamePlatformFieldOptionOverride
    from app.models.game_platform_field_override import GamePlatformFieldOverride

    # 1. Identify related GamePlatform object & effective identifier
    resolved_target = _resolve_gp_instance(
        executor,
        game_platform_id,
        target,
        allow_deleted=_allow_deleted_target,
    )
    effective_gp_id = (
        game_platform_id
        if game_platform_id is not None
        else (resolved_target.id if resolved_target is not None else None)
    )

    # 2. Check current and committed in-memory publication state on resolved_target
    if resolved_target is not None:
        insp = inspect(resolved_target)
        ver_attr = insp.attrs.current_config_version
        version_hist = ver_attr.history
        committed_version = (
            version_hist.deleted[0]
            if version_hist.deleted
            else (
                version_hist.unchanged[0]
                if version_hist.unchanged
                else (resolved_target.current_config_version if ver_attr.loaded_value is not NO_VALUE else None)
            )
        )
        pub_attr = insp.attrs.published_revision
        pub_hist = pub_attr.history
        committed_pub_rev = (
            pub_hist.deleted[0]
            if pub_hist.deleted
            else (
                pub_hist.unchanged[0]
                if pub_hist.unchanged
                else (resolved_target.published_revision if pub_attr.loaded_value is not NO_VALUE else None)
            )
        )
        current_ver = resolved_target.current_config_version if ver_attr.loaded_value is not NO_VALUE else None
        current_pub_rev = resolved_target.published_revision if pub_attr.loaded_value is not NO_VALUE else None
        if (
            (committed_version is not None and committed_version > 0)
            or (current_ver is not None and current_ver > 0)
            or committed_pub_rev is not None
            or current_pub_rev is not None
        ):
            return True

        cv_attr = insp.attrs.config_versions
        if cv_attr.loaded_value is not NO_VALUE and any(True for _ in resolved_target.config_versions):
            return True

        for rel_name in ('platform_fields', 'field_overrides', 'option_overrides'):
            rel_attr = insp.attrs.get(rel_name)
            if rel_attr is not None and rel_attr.loaded_value is not NO_VALUE:
                if any(
                    getattr(child, 'first_published_at', None) is not None
                    for child in getattr(resolved_target, rel_name)
                ):
                    return True

    # 3. Check pending, dirty, & deletion-scheduled Session objects (including rel-only children)
    if isinstance(executor, Session):
        session_candidates = list(executor.new) + list(executor.dirty) + list(executor.deleted)
        seen_ids = set()
        for pending in session_candidates:
            if id(pending) in seen_ids:
                continue
            seen_ids.add(id(pending))
            if (
                isinstance(pending, GamePlatform)
                and (
                    (effective_gp_id is not None and pending.id == effective_gp_id)
                    or (resolved_target is not None and pending is resolved_target)
                )
                and (
                    (pending.current_config_version is not None and pending.current_config_version > 0)
                    or pending.published_revision is not None
                )
            ):
                return True
            if isinstance(pending, GamePlatformConfigVersion) and _child_rel_matches_gp(
                pending, effective_gp_id, resolved_target
            ):
                return True
            if (
                isinstance(pending, (GameListingField, GamePlatformFieldOverride, GamePlatformFieldOptionOverride))
                and _child_rel_matches_gp(pending, effective_gp_id, resolved_target)
                and pending.first_published_at is not None
            ):
                return True

    # 4. Check authoritative DB state when identifier and executor are available
    if effective_gp_id is None or executor is None:
        return False

    gp_row = executor.execute(
        select(
            GamePlatform.current_config_version,
            GamePlatform.published_revision,
        ).where(GamePlatform.id == effective_gp_id)
    ).one_or_none()
    if gp_row is not None:
        db_version, db_pub_rev = gp_row
        if (db_version is not None and db_version > 0) or db_pub_rev is not None:
            return True

    has_config_version = executor.execute(
        select(GamePlatformConfigVersion.id)
        .where(GamePlatformConfigVersion.game_platform_id == effective_gp_id)
        .limit(1)
    ).scalar_one_or_none()
    if has_config_version is not None:
        return True

    has_published_field = executor.execute(
        select(GameListingField.id)
        .where(
            GameListingField.game_platform_id == effective_gp_id,
            GameListingField.first_published_at.is_not(None),
        )
        .limit(1)
    ).scalar_one_or_none()
    if has_published_field is not None:
        return True

    has_published_field_override = executor.execute(
        select(GamePlatformFieldOverride.id)
        .where(
            GamePlatformFieldOverride.game_platform_id == effective_gp_id,
            GamePlatformFieldOverride.first_published_at.is_not(None),
        )
        .limit(1)
    ).scalar_one_or_none()
    if has_published_field_override is not None:
        return True

    has_published_added_opt = executor.execute(
        select(GamePlatformFieldOptionOverride.id)
        .where(
            GamePlatformFieldOptionOverride.game_platform_id == effective_gp_id,
            GamePlatformFieldOptionOverride.first_published_at.is_not(None),
        )
        .limit(1)
    ).scalar_one_or_none()
    if has_published_added_opt is not None:
        return True

    # 5. No published history found
    return False


def _assert_game_platform_deletable(executor, target: GamePlatform) -> None:
    """
    Prevent permanent deletion of any GamePlatform that has published history or
    published child configuration records; deactivate with `is_active=False` instead.
    """
    if is_game_platform_published(executor, target.id, target=target, _allow_deleted_target=True):
        raise CatalogueImmutabilityError(
            "Published GamePlatform records cannot be deleted; deactivate with is_active=False instead."
        )


def _assert_override_deletable_on_flush(session: Session, obj) -> None:
    """
    Prevent permanent deletion of published GamePlatformFieldOverride and
    GamePlatformFieldOptionOverride rows using the canonical per-model guards
    before ORM delete cascades execute.
    """
    from app.models.game_platform_field_option_override import (
        GamePlatformFieldOptionOverride,
        _assert_option_override_deletable,
    )
    from app.models.game_platform_field_override import (
        GamePlatformFieldOverride,
        _assert_field_override_deletable,
    )

    if isinstance(obj, GamePlatformFieldOverride):
        _assert_field_override_deletable(session, obj)
    elif isinstance(obj, GamePlatformFieldOptionOverride):
        _assert_option_override_deletable(session, obj)


@event.listens_for(Session, 'before_flush')
def _guard_published_game_platform_delete_before_cascades(session, flush_context, instances):
    """
    Reject deleting published GamePlatform instances and published child overrides
    before ORM delete cascades execute child DELETEs.
    """
    for obj in list(session.deleted):
        if isinstance(obj, GamePlatform):
            _assert_game_platform_deletable(session, obj)
        else:
            _assert_override_deletable_on_flush(session, obj)


@event.listens_for(GamePlatform, 'before_delete')
def _prevent_published_game_platform_delete(mapper, connection, target):
    """Defense-in-depth guard blocking deletion of published GamePlatform records."""
    _assert_game_platform_deletable(connection, target)
