"""
Unit and integration tests for GGX Phase 3A.3 Catalogue Service (Game management).

Isolation:
- When `TEST_DATABASE_URL` is set, verifies it points strictly to local
  migrated PostgreSQL `ggx_test` (never `ggx_dev` or `DATABASE_URL`), runs
  each test inside an outer transaction with `join_transaction_mode='create_savepoint'`,
  and never calls `db.create_all()` or `db.drop_all()`.
- When `TEST_DATABASE_URL` is unset, runs against an isolated in-memory SQLite
  schema with `PRAGMA foreign_keys=ON` and outer-transaction/savepoint rollback.
"""
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import hashlib
import os
import re
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import event, select, text
from sqlalchemy.exc import IntegrityError, OperationalError, PendingRollbackError
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401 - register all models on db.metadata
from app.services.audit_logging import AuditLoggingPersistenceError
from app.services.query_utils import escape_like_pattern
from app.models import (
    AuditLog,
    FieldScope,
    FieldType,
    Game,
    GameListingField,
    GamePlatform,
    GamePlatformConfigVersion,
    GamePlatformFieldOptionOverride,
    GamePlatformFieldOverride,
    Platform,
    User,
)
from app.services.catalogue import (
    GameConflictError,
    GameDependencyError,
    GameListResult,
    GameNotFoundError,
    GamePersistenceError,
    GamePlatformConflictError,
    GamePlatformDependencyError,
    GamePlatformListResult,
    GamePlatformNotFoundError,
    GamePlatformPersistenceError,
    GamePlatformServiceError,
    GamePlatformSnapshot,
    GamePlatformValidationError,
    GameServiceError,
    GameSnapshot,
    GameValidationError,
    PlatformConflictError,
    PlatformDependencyError,
    PlatformListResult,
    PlatformNotFoundError,
    PlatformPersistenceError,
    PlatformServiceError,
    PlatformSnapshot,
    PlatformValidationError,
    create_game,
    create_game_platform,
    create_platform,
    delete_game,
    delete_game_platform,
    delete_platform,
    get_game,
    get_game_platform,
    get_platform,
    list_games,
    list_game_platforms,
    list_platforms,
    set_game_active,
    set_game_platform_active,
    set_platform_active,
    update_game,
    update_game_platform,
    update_platform,
)

EXPECTED_CATALOGUE_MIGRATION_REVISION = 'd8b4e2a19f03'


def _normalize_postgres_url(raw_url: str) -> str:
    if raw_url.startswith('postgres://'):
        return raw_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if raw_url.startswith('postgresql://') and not raw_url.startswith('postgresql+psycopg://'):
        return raw_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    return raw_url


class BaseCatalogueServiceTestCase(unittest.TestCase):
    """Dual SQLite / PostgreSQL (`ggx_test`) isolated test harness."""

    app = None
    _real_engine = None
    is_postgresql = False

    @classmethod
    def setUpClass(cls):
        test_db_url = os.getenv('TEST_DATABASE_URL')
        dev_db_url = os.getenv('DATABASE_URL', '')

        if test_db_url and test_db_url.strip():
            trimmed = test_db_url.strip()
            parsed = urlparse(trimmed)
            target_db = parsed.path.lstrip('/')
            allowed_pg_db = target_db == 'ggx_test' or target_db.startswith('ggx_cat_')
            if (
                'ggx_dev' in trimmed
                or (dev_db_url and trimmed == dev_db_url.strip())
                or not parsed.scheme.startswith('postgresql')
                or not allowed_pg_db
            ):
                raise RuntimeError(
                    "SAFETY ERROR: TEST_DATABASE_URL must point strictly to 'ggx_test' or a disposable 'ggx_cat_*' database."
                )
            cls.is_postgresql = True
            db_uri = _normalize_postgres_url(trimmed)
        else:
            cls.is_postgresql = False
            db_uri = 'sqlite:///:memory:'

        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = db_uri
        app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
        app.config['TESTING'] = True
        db.init_app(app)

        with app.app_context():
            cls._real_engine = db.engine
            if cls.is_postgresql:
                with cls._real_engine.connect() as conn:
                    current_db = conn.execute(text("SELECT current_database();")).scalar_one()
                    if current_db == 'ggx_dev' or not (
                        current_db == 'ggx_test' or current_db.startswith('ggx_cat_')
                    ):
                        raise RuntimeError(
                            f"SAFETY ERROR: Active database is '{current_db}', expected 'ggx_test' or 'ggx_cat_*'."
                        )
                    rev = conn.execute(text("SELECT version_num FROM alembic_version;")).scalar_one_or_none()
                    if rev != EXPECTED_CATALOGUE_MIGRATION_REVISION:
                        raise RuntimeError(
                            f"{current_db} Alembic revision is '{rev}', expected '{EXPECTED_CATALOGUE_MIGRATION_REVISION}'."
                        )
            else:
                @event.listens_for(cls._real_engine, 'connect')
                def _setup_sqlite(dbapi_connection, _connection_record):
                    dbapi_connection.isolation_level = None
                    cursor = dbapi_connection.cursor()
                    cursor.execute("PRAGMA foreign_keys=ON")
                    cursor.close()

                    def _split_part(string, delimiter, index):
                        if string is None:
                            return None
                        parts = string.split(delimiter)
                        idx = int(index) - 1
                        return parts[idx] if 0 <= idx < len(parts) else ""

                    dbapi_connection.create_function('split_part', 3, _split_part)

                @event.listens_for(cls._real_engine, 'begin')
                def _sqlite_emit_begin(conn):
                    conn.exec_driver_sql("BEGIN")

                db.create_all()

        cls.app = app

    @classmethod
    def tearDownClass(cls):
        if cls.app is not None:
            with cls.app.app_context():
                db.session.remove()
                if not cls.is_postgresql:
                    db.drop_all()
                if cls._real_engine is not None:
                    cls._real_engine.dispose()

    def _rollback_outer_transaction(self):
        if self.outer_transaction.is_active:
            self.outer_transaction.rollback()

    def _restore_default_engine(self):
        db.engines[None] = self._real_engine

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)

        self.connection = self._real_engine.connect()
        self.addCleanup(self.connection.close)

        self.outer_transaction = self.connection.begin()
        self.addCleanup(self._rollback_outer_transaction)

        db.session.remove()
        db.engines[None] = self.connection
        self.addCleanup(self._restore_default_engine)
        self.addCleanup(db.session.remove)

        orig_session_init = Session.__init__
        bound_connection = self.connection

        def _isolated_session_init(session_self, bind=None, **kwargs):
            if (bind is bound_connection or bind is None) and 'join_transaction_mode' not in kwargs:
                kwargs['join_transaction_mode'] = 'create_savepoint'
            return orig_session_init(session_self, bind=bind, **kwargs)

        self._session_patch = patch.object(Session, '__init__', _isolated_session_init)
        self._session_patch.start()
        self.addCleanup(self._session_patch.stop)

        self.session = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        self.addCleanup(self.session.close)

    def _create_actor(
        self,
        suffix: str = 'admin',
        *,
        session: Session | None = None,
    ) -> User:
        target_session = session or self.session
        unique = f"{suffix}_{uuid.uuid4().hex[:8]}"
        user = User(
            email=f'{unique}@example.com',
            username=unique,
            password_hash='scrypt:32768:8:1$testsalt$testhash',
            first_name='Catalogue',
            last_name='Admin',
        )
        if session is not None:
            target_session.add(user)
            target_session.flush()
        else:
            with target_session.begin_nested():
                target_session.add(user)
                target_session.flush()
        return user

    def _get_game_audits(self, game_id: uuid.UUID, *, session: Session | None = None) -> list[AuditLog]:
        active = session or self.session
        with active.no_autoflush:
            return list(
                active.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.resource_type == 'game',
                        AuditLog.resource_id == str(game_id),
                    )
                    .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
                ).scalars().all()
            )


class GameServiceTests(BaseCatalogueServiceTestCase):
    """Comprehensive tests for Phase 3A.3 Game catalogue service operations."""

    def test_create_game_success_normalization_and_snapshot_immutability(self):
        actor = self._create_actor('creator')
        snapshot = create_game(
            name='  Counter-Strike 2  ',
            slug='  COUNTER-STRIKE-2  ',
            description='  Tactical FPS marketplace  ',
            icon_url='  https://cdn.ggx.example/icons/cs2.png  ',
            display_order=3,
            actor_user_id=actor.id,
        )

        self.assertIsInstance(snapshot, GameSnapshot)
        self.assertIsInstance(snapshot.id, uuid.UUID)
        self.assertEqual(snapshot.name, 'Counter-Strike 2')
        self.assertEqual(snapshot.slug, 'counter-strike-2')
        self.assertEqual(snapshot.description, 'Tactical FPS marketplace')
        self.assertEqual(snapshot.icon_url, 'https://cdn.ggx.example/icons/cs2.png')
        self.assertTrue(snapshot.is_active)
        self.assertEqual(snapshot.display_order, 3)
        self.assertIsNotNone(snapshot.created_at.tzinfo)
        self.assertIsNotNone(snapshot.updated_at.tzinfo)

        # Snapshot is frozen and contains no ORM relationship attributes
        with self.assertRaises(FrozenInstanceError):
            snapshot.name = 'Mutated'  # type: ignore[misc]
        self.assertFalse(hasattr(snapshot, 'game_platforms'))

        # Verify audit event created atomically
        audits = self._get_game_audits(snapshot.id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, 'catalogue.game_created')
        self.assertEqual(audits[0].actor_user_id, actor.id)
        self.assertEqual(audits[0].resource_type, 'game')
        self.assertEqual(audits[0].resource_id, str(snapshot.id))
        self.assertEqual(audits[0].new_values['slug'], 'counter-strike-2')
        self.assertEqual(audits[0].new_values['is_active'], True)

        # Default display_order=0, is_active=True, and exact max-length bounds accepted
        max_name = 'G' * 100
        max_slug = 's' * 100
        max_desc = 'd' * 5000
        max_icon_url = 'https://cdn.ggx.example/' + ('a' * (2048 - len('https://cdn.ggx.example/')))
        max_snap = create_game(
            name=max_name,
            slug=max_slug,
            description=max_desc,
            icon_url=max_icon_url,
        )
        self.assertEqual(max_snap.display_order, 0)
        self.assertTrue(max_snap.is_active)
        self.assertEqual(len(max_snap.name), 100)
        self.assertEqual(len(max_snap.slug), 100)
        self.assertEqual(len(max_snap.description), 5000)
        self.assertEqual(len(max_snap.icon_url), 2048)

    def test_duplicate_name_and_slug_rejected_case_insensitively(self):
        create_game(name='Valorant', slug='valorant')

        with self.assertRaises(GameConflictError) as ctx_name:
            create_game(name='  VALORANT  ', slug='valorant-alt')
        self.assertIn('name', str(ctx_name.exception).lower())

        with self.assertRaises(GameConflictError) as ctx_slug:
            create_game(name='Valorant Alt', slug='  VALORANT  ')
        self.assertIn('slug', str(ctx_slug.exception).lower())

    def test_invalid_inputs_rejected_strictly(self):
        invalid_create_cases = [
            {'name': '', 'slug': 'valid-slug'},
            {'name': '   ', 'slug': 'valid-slug'},
            {'name': None, 'slug': 'valid-slug'},
            {'name': 123, 'slug': 'valid-slug'},
            {'name': 'x' * 101, 'slug': 'valid-slug'},
            {'name': 'Valid', 'slug': ''},
            {'name': 'Valid', 'slug': 'bad_slug'},
            {'name': 'Valid', 'slug': '-leading-hyphen'},
            {'name': 'Valid', 'slug': 'bad--hyphen'},
            {'name': 'Valid', 'slug': 'x' * 101},
            {'name': 'Valid', 'slug': 'valid', 'display_order': -1},
            {'name': 'Valid', 'slug': 'valid', 'display_order': True},
            {'name': 'Valid', 'slug': 'valid', 'display_order': '1'},
            {'name': 'Valid', 'slug': 'valid', 'icon_url': ''},
            {'name': 'Valid', 'slug': 'valid', 'icon_url': '   '},
            {'name': 'Valid', 'slug': 'valid', 'icon_url': 'javascript:alert(1)'},
            {'name': 'Valid', 'slug': 'valid', 'icon_url': 'https://user:pass@cdn.example/icon.png'},
            {'name': 'Valid', 'slug': 'valid', 'icon_url': 'https://cdn.example/has space.png'},
            {'name': 'Valid', 'slug': 'valid', 'description': 999},
            {'name': 'Valid', 'slug': 'valid', 'description': 'd' * 5001},
            {'name': 'Valid', 'slug': 'valid', 'actor_user_id': 'not-a-uuid'},
        ]
        for kwargs in invalid_create_cases:
            with self.assertRaises(GameValidationError):
                create_game(**kwargs)

        with self.assertRaises(TypeError):
            create_game(name='Valid', slug='valid', session='not-a-session')  # type: ignore[arg-type]

        for bad_id in ('not-a-uuid', '', 123, None):
            with self.assertRaises(GameValidationError):
                get_game(bad_id)  # type: ignore[arg-type]

        for bad_list_kwargs in (
            {'page': 0},
            {'page': True},
            {'per_page': 0},
            {'per_page': 101},
            {'per_page': False},
            {'is_active': 'true'},
            {'is_active': 1},
            {'search': 123},
            {'search': 's' * 256},
        ):
            with self.assertRaises(GameValidationError):
                list_games(**bad_list_kwargs)

    def test_get_game_by_uuid_and_missing_game_error(self):
        created = create_game(name='Apex Legends', slug='apex-legends')

        fetched_uuid = get_game(created.id)
        fetched_str = get_game(str(created.id))
        self.assertEqual(fetched_uuid, created)
        self.assertEqual(fetched_str, created)

        missing_id = uuid.uuid4()
        for fn in (
            lambda: get_game(missing_id),
            lambda: update_game(missing_id, name='Missing'),
            lambda: set_game_active(missing_id, False),
            lambda: delete_game(missing_id),
        ):
            with self.assertRaises(GameNotFoundError):
                fn()

    def test_list_games_pagination_search_escaping_and_deterministic_ordering(self):
        # Verify shared escape_like_pattern helper and backslash/wildcard literal search
        self.assertEqual(escape_like_pattern(r'a\b%c_d'), r'a\\b\%c\_d')

        empty_res = list_games(search='no-match-anywhere')
        self.assertEqual(empty_res.total, 0)
        self.assertEqual(empty_res.total_pages, 0)
        self.assertEqual(empty_res.items, ())

        # Create games carefully with tied display_order and wildcard/backslash characters
        g_b = create_game(name='Bravo Game', slug='bravo-game', display_order=10)
        g_a1 = create_game(name=r'Alpha%_\Special', slug='alpha-special', display_order=5)
        g_a2 = create_game(name='alpha_plain', slug='alpha-plain', display_order=5)
        g_c = create_game(name='Charlie Inactive', slug='charlie-inactive', display_order=1)
        set_game_active(g_c.id, False)

        # Page 1, per_page 2 -> total=4, total_pages=2
        page1 = list_games(page=1, per_page=2)
        page2 = list_games(page=2, per_page=2)
        empty_page = list_games(page=3, per_page=2)

        self.assertIsInstance(page1, GameListResult)
        self.assertEqual(page1.total, 4)
        self.assertEqual(page1.page, 1)
        self.assertEqual(page1.per_page, 2)
        self.assertEqual(page1.total_pages, 2)
        self.assertEqual(len(page1.items), 2)
        self.assertEqual(len(page2.items), 2)
        self.assertEqual(empty_page.items, ())

        # Verify no overlap across pages and active filter works
        ids_p1 = {item.id for item in page1.items}
        ids_p2 = {item.id for item in page2.items}
        self.assertEqual(len(ids_p1 & ids_p2), 0)
        self.assertEqual(ids_p1 | ids_p2, {g_a1.id, g_a2.id, g_b.id, g_c.id})

        active_only = list_games(is_active=True)
        self.assertEqual(active_only.total, 3)
        self.assertTrue(all(item.is_active for item in active_only.items))

        inactive_only = list_games(is_active=False)
        self.assertEqual([item.id for item in inactive_only.items], [g_c.id])

        # SQL LIKE wildcard/backslash escaping: '%_\\' must ONLY match 'Alpha%_\\Special'
        wildcard_res = list_games(search=r'%_\ ')
        self.assertEqual([item.id for item in wildcard_res.items], [g_a1.id])
        backslash_res = list_games(search='\\')
        self.assertEqual([item.id for item in backslash_res.items], [g_a1.id])

        # Case-insensitive search across name and slug
        ci_res = list_games(search='ALPHA_PLAIN')
        self.assertEqual([item.id for item in ci_res.items], [g_a2.id])
        slug_res = list_games(search='BRAVO-GAME')
        self.assertEqual([item.id for item in slug_res.items], [g_b.id])

        # Non-exact total_pages remainder calculation (total=5, per_page=2 -> total_pages=3)
        t1 = create_game(name='SameOrderOne', slug='same-order-1', display_order=20)
        self.assertEqual(list_games(page=1, per_page=2).total_pages, 3)
        # Deterministic UUID tie-breaker when both display_order and lower(name) or display_order tie
        t2 = create_game(name='SameOrderTwo', slug='same-order-2', display_order=20)
        res_repeat_1 = list_games(search='SameOrder')
        res_repeat_2 = list_games(search='SameOrder')
        self.assertEqual(res_repeat_1.items, res_repeat_2.items)
        self.assertEqual([item.id for item in res_repeat_1.items], [t1.id, t2.id])

    def test_update_game_partial_nullable_clearing_conflicts_and_noop_audit(self):
        actor = self._create_actor('editor')
        other = create_game(name='Other Game', slug='other-game')
        game = create_game(
            name='Rocket League',
            slug='rocket-league',
            description='Car soccer',
            icon_url='https://cdn.ggx.example/rl.png',
            display_order=2,
            actor_user_id=actor.id,
        )

        # Partial update modifying only name & display_order preserves description & icon_url
        updated = update_game(
            game.id,
            name='  Rocket League Remastered  ',
            display_order=7,
            actor_user_id=actor.id,
        )
        self.assertEqual(updated.name, 'Rocket League Remastered')
        self.assertEqual(updated.slug, 'rocket-league')
        self.assertEqual(updated.description, 'Car soccer')
        self.assertEqual(updated.icon_url, 'https://cdn.ggx.example/rl.png')
        self.assertEqual(updated.display_order, 7)

        audits = self._get_game_audits(game.id)
        self.assertEqual(len(audits), 2)
        by_action = {a.action: a for a in audits}
        self.assertEqual(set(by_action.keys()), {'catalogue.game_created', 'catalogue.game_updated'})
        upd_audit = by_action['catalogue.game_updated']
        self.assertEqual(
            upd_audit.old_values,
            {'name': 'Rocket League', 'display_order': 2},
        )
        self.assertEqual(
            upd_audit.new_values,
            {'name': 'Rocket League Remastered', 'display_order': 7},
        )
        self.assertEqual(upd_audit.event_metadata, {'changed_fields': ['display_order', 'name']})

        # Explicit None clears nullable fields while omitted fields remain unchanged
        cleared = update_game(
            game.id,
            description=None,
            icon_url=None,
            actor_user_id=actor.id,
        )
        self.assertIsNone(cleared.description)
        self.assertIsNone(cleared.icon_url)
        self.assertEqual(cleared.name, 'Rocket League Remastered')

        # Duplicate conflict on another row rejects without corrupting game
        with self.assertRaises(GameConflictError):
            update_game(game.id, name='OTHER GAME')
        with self.assertRaises(GameConflictError):
            update_game(game.id, slug='other-game')
        self.assertEqual(get_game(other.id).slug, 'other-game')

        # Updating with no arguments fails validation
        with self.assertRaises(GameValidationError):
            update_game(game.id)

        # No-op update emits NO redundant audit event
        audit_count_before = len(self._get_game_audits(game.id))
        noop_snap = update_game(
            game.id,
            name='Rocket League Remastered',
            description='   ',  # normalizes to None, already None
            display_order=7,
            actor_user_id=actor.id,
        )
        self.assertEqual(noop_snap.name, 'Rocket League Remastered')
        self.assertEqual(len(self._get_game_audits(game.id)), audit_count_before)

    def test_set_game_active_transitions_noop_and_preserves_catalogue_children(self):
        actor = self._create_actor('status_admin')
        snap = create_game(name='Path of Exile 2', slug='path-of-exile-2', actor_user_id=actor.id)

        # Create dependent Platform, GamePlatform, Field, and ConfigVersion to confirm
        # deactivation leaves all dependent records intact
        with self.session.begin_nested():
            plat = Platform(name='PC', slug='pc-test')
            self.session.add(plat)
            self.session.flush()
            gp = GamePlatform(
                game_id=snap.id,
                platform_id=plat.id,
                current_config_version=1,
                published_revision=1,
            )
            field = GameListingField(
                game_id=snap.id,
                scope=FieldScope.GAME,
                field_key='league_mode',
                label='League',
                field_type=FieldType.TEXT,
            )
            self.session.add_all([gp, field])
            self.session.flush()
            cfg = GamePlatformConfigVersion(
                game_platform_id=gp.id,
                version_number=1,
                draft_revision_at_publish=1,
                schema_snapshot={'version': 1, 'fields': []},
                schema_hash=hashlib.sha256(b'poe2-v1').hexdigest(),
            )
            self.session.add(cfg)
            self.session.flush()
        gp_id, field_id, cfg_id = gp.id, field.id, cfg.id

        # Non-boolean inputs rejected
        for invalid_active in (1, 0, 'true', 'false', None):
            with self.assertRaises(GameValidationError):
                set_game_active(snap.id, invalid_active)  # type: ignore[arg-type]

        # Deactivate -> audit event logged & children preserved
        deactivated = set_game_active(snap.id, False, actor_user_id=actor.id)
        self.assertFalse(deactivated.is_active)
        self.assertIsNotNone(self.session.get(GamePlatform, gp_id))
        self.assertIsNotNone(self.session.get(GameListingField, field_id))
        self.assertIsNotNone(self.session.get(GamePlatformConfigVersion, cfg_id))

        # Redundant False -> False emits NO extra audit
        audits_after_deact = self._get_game_audits(snap.id)
        self.assertEqual(len(audits_after_deact), 2)
        status_audits_1 = [a for a in audits_after_deact if a.action == 'catalogue.game_status_changed']
        self.assertEqual(len(status_audits_1), 1)
        self.assertEqual(status_audits_1[0].old_values, {'is_active': True})
        self.assertEqual(status_audits_1[0].new_values, {'is_active': False})

        noop_deact = set_game_active(snap.id, False, actor_user_id=actor.id)
        self.assertFalse(noop_deact.is_active)
        self.assertEqual(len(self._get_game_audits(snap.id)), 2)

        # Reactivate -> audit event logged
        reactivated = set_game_active(snap.id, True, actor_user_id=actor.id)
        self.assertTrue(reactivated.is_active)
        audits_after_react = self._get_game_audits(snap.id)
        self.assertEqual(len(audits_after_react), 3)
        status_audits_2 = [a for a in audits_after_react if a.action == 'catalogue.game_status_changed']
        self.assertEqual(len(status_audits_2), 2)
        self.assertTrue(
            any(
                a.old_values == {'is_active': False} and a.new_values == {'is_active': True}
                for a in status_audits_2
            )
        )

    def test_delete_game_unused_succeeds_and_dependencies_block_deletion(self):
        actor = self._create_actor('deleter')

        # 1. Unused Game deletes cleanly and records catalogue.game_deleted
        unused = create_game(name='Unused Temp Game', slug='unused-temp-game', actor_user_id=actor.id)
        delete_game(unused.id, actor_user_id=actor.id)
        with self.assertRaises(GameNotFoundError):
            get_game(unused.id)

        delete_audits = self._get_game_audits(unused.id)
        self.assertEqual(len(delete_audits), 2)
        delete_by_action = {a.action: a for a in delete_audits}
        self.assertEqual(set(delete_by_action.keys()), {'catalogue.game_created', 'catalogue.game_deleted'})
        self.assertEqual(delete_by_action['catalogue.game_deleted'].old_values['slug'], 'unused-temp-game')

        # 2. GamePlatform association blocks permanent deletion
        gp_game = create_game(name='GP Blocked Game', slug='gp-blocked-game', actor_user_id=actor.id)
        with self.session.begin_nested():
            plat = Platform(name='Xbox', slug='xbox-block')
            self.session.add(plat)
            self.session.flush()
            self.session.add(GamePlatform(game_id=gp_game.id, platform_id=plat.id))
            self.session.flush()

        with self.assertRaises(GameDependencyError) as gp_err:
            delete_game(gp_game.id, actor_user_id=actor.id)
        self.assertIn('GamePlatform', str(gp_err.exception))
        self.assertEqual(get_game(gp_game.id).id, gp_game.id)

        # 3. GameListingField record blocks permanent deletion
        field_game = create_game(name='Field Blocked Game', slug='field-blocked-game', actor_user_id=actor.id)
        with self.session.begin_nested():
            self.session.add(
                GameListingField(
                    game_id=field_game.id,
                    scope=FieldScope.GAME,
                    field_key='region_code',
                    label='Region',
                    field_type=FieldType.TEXT,
                )
            )
            self.session.flush()

        with self.assertRaises(GameDependencyError) as field_err:
            delete_game(field_game.id, actor_user_id=actor.id)
        self.assertIn('GameListingField', str(field_err.exception))
        self.assertEqual(get_game(field_game.id).id, field_game.id)

        # 4. Unflushed in-session GamePlatform/GameListingField in caller session also blocks delete_game
        pending_check_game = create_game(name='Pending Dep Game', slug='pending-dep-game', actor_user_id=actor.id)
        caller_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(caller_session.close)
        pending_plat = Platform(name='Unflushed Plat', slug='unflushed-plat')
        caller_session.add(pending_plat)
        caller_session.flush()
        unflushed_gp = GamePlatform(game_id=pending_check_game.id, platform_id=pending_plat.id)
        caller_session.add(unflushed_gp)
        with self.assertRaises(GameDependencyError):
            delete_game(pending_check_game.id, actor_user_id=actor.id, session=caller_session)
        self.assertIn(unflushed_gp, caller_session.new)
        caller_session.rollback()

        # 5. Published configuration snapshot attached via GamePlatform blocks delete_game cleanly
        pub_game = create_game(name='Published Blocked Game', slug='pub-blocked-game', actor_user_id=actor.id)
        with self.session.begin_nested():
            pub_plat = Platform(name='Switch', slug='switch-block')
            self.session.add(pub_plat)
            self.session.flush()
            pub_gp = GamePlatform(
                game_id=pub_game.id,
                platform_id=pub_plat.id,
                current_config_version=1,
                published_revision=1,
            )
            self.session.add(pub_gp)
            self.session.flush()
            pub_cfg = GamePlatformConfigVersion(
                game_platform_id=pub_gp.id,
                version_number=1,
                draft_revision_at_publish=1,
                schema_snapshot={'version': 1, 'fields': []},
                schema_hash=hashlib.sha256(b'pub-block-v1').hexdigest(),
            )
            self.session.add(pub_cfg)
            self.session.flush()
        with self.assertRaises(GameDependencyError):
            delete_game(pub_game.id, actor_user_id=actor.id)
        self.assertEqual(get_game(pub_game.id).id, pub_game.id)
        self.assertIsNotNone(self.session.get(GamePlatformConfigVersion, pub_cfg.id))

    def test_transaction_ownership_caller_rollback_and_isolation(self):
        actor = self._create_actor('tx_owner')

        # 1. Caller-owned session executing full lifecycle (create, get, list, update,
        #    set_game_active, delete) MUST NOT call begin_nested(), commit(), rollback(), or close().
        #    Outer rollback removes both Game mutations and all AuditLog rows atomically.
        caller_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(caller_session.close)

        with (
            patch.object(caller_session, 'begin_nested', side_effect=AssertionError("Must not call begin_nested")),
            patch.object(caller_session, 'commit', side_effect=AssertionError("Must not commit caller session")),
            patch.object(caller_session, 'rollback', side_effect=AssertionError("Must not rollback caller session")),
            patch.object(caller_session, 'close', side_effect=AssertionError("Must not close caller session")),
        ):
            created = create_game(
                name='Rollback Game',
                slug='rollback-game',
                actor_user_id=actor.id,
                session=caller_session,
            )
            self.assertTrue(caller_session.is_active)
            self.assertTrue(caller_session.in_transaction())
            self.assertEqual(get_game(created.id, session=caller_session).slug, 'rollback-game')
            self.assertGreaterEqual(list_games(search='Rollback Game', session=caller_session).total, 1)

            updated = update_game(
                created.id,
                description='Pending outer tx commit',
                actor_user_id=actor.id,
                session=caller_session,
            )
            self.assertEqual(updated.description, 'Pending outer tx commit')

            deactivated = set_game_active(
                created.id,
                False,
                actor_user_id=actor.id,
                session=caller_session,
            )
            self.assertFalse(deactivated.is_active)

            delete_game(
                created.id,
                actor_user_id=actor.id,
                session=caller_session,
            )
            with self.assertRaises(GameNotFoundError):
                get_game(created.id, session=caller_session)
            self.assertEqual(len(self._get_game_audits(created.id, session=caller_session)), 4)

        # Caller outer rollback removes BOTH Game mutation and all 4 AuditLog entries
        caller_session.rollback()
        with self.assertRaises(GameNotFoundError):
            get_game(created.id, session=self.session)
        self.assertEqual(len(self._get_game_audits(created.id, session=self.session)), 0)

        # 2. Caller-owned session WITH unrelated pending ORM changes:
        #    - Pre-write failure does not flush unrelated pending objects.
        #    - Successful service write flushes caller unit of work atomically within caller's
        #      uncommitted outer transaction, and outer rollback removes everything together.
        pending_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(pending_session.close)

        persisted_target = create_game(
            name='Target Keep',
            slug='target-keep',
            actor_user_id=actor.id,
            session=pending_session,
        )
        unrelated_pending_platform = Platform(
            name='Caller Pending Platform',
            slug='caller-pending-platform',
        )
        pending_session.add(unrelated_pending_platform)
        self.assertIn(unrelated_pending_platform, pending_session.new)

        # Pre-write failure (duplicate conflict) leaves unrelated_pending_platform unflushed in .new!
        with self.assertRaises(GameConflictError):
            create_game(
                name='Target Keep',
                slug='target-keep-dup',
                actor_user_id=actor.id,
                session=pending_session,
            )
        self.assertIn(unrelated_pending_platform, pending_session.new)
        self.assertTrue(pending_session.in_transaction())

        # Audit failure inside create_game, update_game, and set_game_active leaves NO orphan Game or AuditLog
        games_before = list_games(session=pending_session).total
        audits_before = len(self._get_game_audits(persisted_target.id, session=pending_session))
        self.assertIn(unrelated_pending_platform, pending_session.new)

        with patch(
            'app.services.catalogue.game_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError("Simulated audit write failure"),
        ):
            with self.assertRaises(GamePersistenceError):
                create_game(
                    name='Aborted Audit Game',
                    slug='aborted-audit-game',
                    actor_user_id=actor.id,
                    session=pending_session,
                )
            with self.assertRaises(GamePersistenceError):
                update_game(
                    persisted_target.id,
                    name='Should Revert Name',
                    actor_user_id=actor.id,
                    session=pending_session,
                )
            with self.assertRaises(GamePersistenceError):
                set_game_active(
                    persisted_target.id,
                    False,
                    actor_user_id=actor.id,
                    session=pending_session,
                )

        # Audit failure inside delete_game preserves persisted_target & creates no delete audit
        with patch(
            'app.services.catalogue.game_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError("Simulated delete audit failure"),
        ):
            with self.assertRaises(GamePersistenceError):
                delete_game(
                    persisted_target.id,
                    actor_user_id=actor.id,
                    session=pending_session,
                )

        self.assertIn(unrelated_pending_platform, pending_session.new)
        self.assertEqual(list_games(session=pending_session).total, games_before)
        target_after_failures = get_game(persisted_target.id, session=pending_session)
        self.assertEqual(target_after_failures.name, 'Target Keep')
        self.assertTrue(target_after_failures.is_active)
        self.assertEqual(len(self._get_game_audits(persisted_target.id, session=pending_session)), audits_before)

        # Successful write in pending_session flushes unrelated pending Platform via unrestricted flush
        # into the same uncommitted outer transaction (before caller commit!).
        flushed_with_game = create_game(
            name='Flushes Pending Companion',
            slug='flushes-pending-companion',
            actor_user_id=actor.id,
            session=pending_session,
        )
        self.assertNotIn(unrelated_pending_platform, pending_session.new)
        self.assertIsNotNone(
            pending_session.execute(
                select(Platform).where(Platform.slug == 'caller-pending-platform')
            ).scalar_one_or_none()
        )
        self.assertEqual(get_game(flushed_with_game.id, session=pending_session).slug, 'flushes-pending-companion')

        # Caller commit persists unrelated pending Platform, persisted_target, flushed_with_game & audit atomically.
        pending_session.commit()
        verified_plat = self.session.execute(
            select(Platform).where(Platform.slug == 'caller-pending-platform')
        ).scalar_one_or_none()
        self.assertIsNotNone(verified_plat)
        self.assertEqual(get_game(persisted_target.id, session=self.session).slug, 'target-keep')
        self.assertEqual(len(self._get_game_audits(flushed_with_game.id)), 1)

        # 3. Standalone service operations (session=None) commit, close sessions, and keep audit atomic
        with patch.object(Session, 'close', autospec=True, wraps=Session.close) as close_spy:
            standalone = create_game(
                name='Standalone Committed',
                slug='standalone-committed',
                actor_user_id=actor.id,
                session=None,
            )
            self.assertGreaterEqual(close_spy.call_count, 1)

        standalone_upd = update_game(
            standalone.id,
            description='Standalone updated',
            actor_user_id=actor.id,
            session=None,
        )
        standalone_deact = set_game_active(
            standalone.id,
            False,
            actor_user_id=actor.id,
            session=None,
        )
        self.assertEqual(standalone_upd.description, 'Standalone updated')
        self.assertFalse(standalone_deact.is_active)
        self.assertEqual(len(self._get_game_audits(standalone.id)), 3)
        delete_game(standalone.id, actor_user_id=actor.id, session=None)
        with self.assertRaises(GameNotFoundError):
            get_game(standalone.id, session=None)
        self.assertEqual(len(self._get_game_audits(standalone.id)), 4)

    def test_real_audit_flush_failure_atomicity_and_caller_rollback_contract(self):
        # Use non-existent actor_user_id to force a real DB FK IntegrityError inside
        # record_audit_event()'s flush() when persisting the audit row.
        missing_actor_id = uuid.uuid4()
        base_game = create_game(name='Audit Fail Base', slug='audit-fail-base')

        # 1. Standalone create/update/set_game_active/delete automatically roll back & close session
        with patch.object(Session, 'close', autospec=True, wraps=Session.close) as close_spy:
            with self.assertRaises(GamePersistenceError):
                create_game(
                    name='Standalone Fail Create',
                    slug='standalone-fail-create',
                    actor_user_id=missing_actor_id,
                    session=None,
                )
            self.assertGreaterEqual(close_spy.call_count, 1)
        self.assertEqual(list_games(search='standalone-fail-create').total, 0)

        with self.assertRaises(GamePersistenceError):
            update_game(
                base_game.id,
                name='Standalone Should Rollback',
                actor_user_id=missing_actor_id,
                session=None,
            )
        with self.assertRaises(GamePersistenceError):
            set_game_active(
                base_game.id,
                False,
                actor_user_id=missing_actor_id,
                session=None,
            )
        with self.assertRaises(GamePersistenceError):
            delete_game(
                base_game.id,
                actor_user_id=missing_actor_id,
                session=None,
            )
        refreshed_base = get_game(base_game.id)
        self.assertEqual(refreshed_base.name, 'Audit Fail Base')
        self.assertTrue(refreshed_base.is_active)
        self.assertEqual(len(self._get_game_audits(base_game.id)), 1)

        # 2. Caller-owned session: real DB flush failure propagates cleanly (not PendingRollbackError),
        #    service never rolls back or closes caller session, transaction requires caller rollback,
        #    and caller outer rollback restores state cleanly for all 4 write operations.
        for op_name in ('create', 'update', 'status', 'delete'):
            fail_session = Session(bind=self.connection, expire_on_commit=False)
            try:
                with patch.object(
                    fail_session,
                    'rollback',
                    side_effect=AssertionError("Service must not call rollback on caller session"),
                ):
                    with self.assertRaises(GamePersistenceError):
                        if op_name == 'create':
                            create_game(
                                name=f'Caller Fail {op_name}',
                                slug=f'caller-fail-{op_name}',
                                actor_user_id=missing_actor_id,
                                session=fail_session,
                            )
                        elif op_name == 'update':
                            update_game(
                                base_game.id,
                                name='Caller Should Rollback',
                                actor_user_id=missing_actor_id,
                                session=fail_session,
                            )
                        elif op_name == 'status':
                            set_game_active(
                                base_game.id,
                                False,
                                actor_user_id=missing_actor_id,
                                session=fail_session,
                            )
                        else:
                            delete_game(
                                base_game.id,
                                actor_user_id=missing_actor_id,
                                session=fail_session,
                            )

                # Confirm failed SQL flush marked caller's transaction rollback-required
                tx = fail_session.get_transaction()
                self.assertIsNotNone(tx)
                self.assertFalse(tx.is_active)
                with self.assertRaises(PendingRollbackError):
                    fail_session.execute(select(Game.id).limit(1))
            finally:
                fail_session.rollback()
                fail_session.close()

        after_caller_rollbacks = get_game(base_game.id)
        self.assertEqual(after_caller_rollbacks.name, 'Audit Fail Base')
        self.assertTrue(after_caller_rollbacks.is_active)
        self.assertEqual(len(self._get_game_audits(base_game.id)), 1)
        self.assertEqual(list_games(search='caller-fail-create').total, 0)

    def test_persistence_error_translation(self):
        # Simulated SQLAlchemyError on read -> GamePersistenceError
        with patch.object(
            Session,
            'execute',
            side_effect=OperationalError('SELECT 1', {}, Exception('db down')),
        ):
            with self.assertRaises(GamePersistenceError):
                get_game(uuid.uuid4())
            with self.assertRaises(GamePersistenceError):
                list_games()

        # Simulated unexpected IntegrityError (not unique name/slug) -> GamePersistenceError on create
        with patch.object(
            Session,
            'flush',
            side_effect=IntegrityError('INSERT', {}, Exception('unexpected fk')),
        ):
            with self.assertRaises(GamePersistenceError):
                create_game(name='Err Game', slug='err-game')

        # Simulated FK IntegrityError race on delete -> GameDependencyError
        target = create_game(name='Race Delete', slug='race-delete')
        with patch(
            'app.services.catalogue.game_service.record_audit_event',
            side_effect=IntegrityError('DELETE', {}, Exception('fk restrict')),
        ):
            with self.assertRaises(GameDependencyError):
                delete_game(target.id)

        # Simulated non-IntegrityError SQLAlchemyError on update -> GamePersistenceError
        with patch.object(
            Session,
            'flush',
            side_effect=OperationalError('UPDATE', {}, Exception('connection lost')),
        ):
            with self.assertRaises(GamePersistenceError):
                update_game(target.id, name='Should Fail')
            with self.assertRaises(GamePersistenceError):
                set_game_active(target.id, False)


class PlatformServiceTests(BaseCatalogueServiceTestCase):
    """Comprehensive tests for Phase 3A Platform catalogue service operations."""

    def _get_platform_audits(
        self,
        platform_id: uuid.UUID,
        *,
        session: Session | None = None,
    ) -> list[AuditLog]:
        active = session or self.session
        with active.no_autoflush:
            return list(
                active.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.resource_type == 'platform',
                        AuditLog.resource_id == str(platform_id),
                    )
                    .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
                ).scalars().all()
            )

    def test_create_platform_success_normalization_bounds_and_snapshot(self):
        actor = self._create_actor('plat_creator')
        snapshot = create_platform(
            name='  PlayStation 5  ',
            slug='  PLAYSTATION-5  ',
            description='  Sony console ecosystem  ',
            display_order=4,
            actor_user_id=actor.id,
        )

        self.assertIsInstance(snapshot, PlatformSnapshot)
        self.assertIsInstance(snapshot.id, uuid.UUID)
        self.assertEqual(snapshot.name, 'PlayStation 5')
        self.assertEqual(snapshot.slug, 'playstation-5')
        self.assertEqual(snapshot.description, 'Sony console ecosystem')
        self.assertTrue(snapshot.is_active)
        self.assertEqual(snapshot.display_order, 4)
        self.assertIsNotNone(snapshot.created_at.tzinfo)
        self.assertIsNotNone(snapshot.updated_at.tzinfo)

        with self.assertRaises(FrozenInstanceError):
            snapshot.name = 'Mutated'  # type: ignore[misc]
        self.assertFalse(hasattr(snapshot, 'game_platforms'))

        audits = self._get_platform_audits(snapshot.id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, 'catalogue.platform_created')
        self.assertEqual(audits[0].actor_user_id, actor.id)
        self.assertEqual(audits[0].resource_type, 'platform')
        self.assertEqual(audits[0].resource_id, str(snapshot.id))
        self.assertEqual(audits[0].new_values['slug'], 'playstation-5')
        self.assertEqual(audits[0].new_values['is_active'], True)
        self.assertEqual(audits[0].event_metadata, {'slug': 'playstation-5', 'name': 'PlayStation 5'})

        # Default display_order=0, is_active=True, and max lengths (name=100, slug=64, description=5000)
        max_snap = create_platform(
            name='P' * 100,
            slug='s' * 64,
            description='d' * 5000,
        )
        self.assertEqual(max_snap.display_order, 0)
        self.assertTrue(max_snap.is_active)
        self.assertEqual(len(max_snap.name), 100)
        self.assertEqual(len(max_snap.slug), 64)
        self.assertEqual(len(max_snap.description), 5000)

    def test_platform_duplicate_name_and_slug_rejected_case_insensitively(self):
        create_platform(name='Steam PC', slug='steam-pc')

        with self.assertRaises(PlatformConflictError) as ctx_name:
            create_platform(name='  STEAM PC  ', slug='steam-pc-alt')
        self.assertIn('name', str(ctx_name.exception).lower())

        with self.assertRaises(PlatformConflictError) as ctx_slug:
            create_platform(name='Steam Alt', slug='  STEAM-PC  ')
        self.assertIn('slug', str(ctx_slug.exception).lower())

    def test_platform_invalid_inputs_rejected_strictly(self):
        invalid_create_cases = [
            {'name': '', 'slug': 'valid-slug'},
            {'name': '   ', 'slug': 'valid-slug'},
            {'name': None, 'slug': 'valid-slug'},
            {'name': 123, 'slug': 'valid-slug'},
            {'name': 'p' * 101, 'slug': 'valid-slug'},
            {'name': 'Valid', 'slug': ''},
            {'name': 'Valid', 'slug': 'bad_slug'},
            {'name': 'Valid', 'slug': '-leading-hyphen'},
            {'name': 'Valid', 'slug': 'bad--hyphen'},
            {'name': 'Valid', 'slug': 's' * 65},
            {'name': 'Valid', 'slug': 'valid', 'display_order': -1},
            {'name': 'Valid', 'slug': 'valid', 'display_order': True},
            {'name': 'Valid', 'slug': 'valid', 'display_order': '1'},
            {'name': 'Valid', 'slug': 'valid', 'description': 999},
            {'name': 'Valid', 'slug': 'valid', 'description': 'd' * 5001},
            {'name': 'Valid', 'slug': 'valid', 'actor_user_id': 'not-a-uuid'},
        ]
        for kwargs in invalid_create_cases:
            with self.assertRaises(PlatformValidationError):
                create_platform(**kwargs)

        with self.assertRaises(TypeError):
            create_platform(name='Valid', slug='valid', session='not-a-session')  # type: ignore[arg-type]

        for bad_id in ('not-a-uuid', '', 123, None):
            with self.assertRaises(PlatformValidationError):
                get_platform(bad_id)  # type: ignore[arg-type]

        for bad_list_kwargs in (
            {'page': 0},
            {'page': True},
            {'per_page': 0},
            {'per_page': 101},
            {'per_page': False},
            {'is_active': 'true'},
            {'is_active': 1},
            {'search': 123},
            {'search': 's' * 256},
        ):
            with self.assertRaises(PlatformValidationError):
                list_platforms(**bad_list_kwargs)

    def test_get_platform_by_uuid_and_missing_platform_error(self):
        created = create_platform(name='Xbox Series', slug='xbox-series')

        self.assertEqual(get_platform(created.id), created)
        self.assertEqual(get_platform(str(created.id)), created)

        missing_id = uuid.uuid4()
        for fn in (
            lambda: get_platform(missing_id),
            lambda: update_platform(missing_id, name='Missing'),
            lambda: set_platform_active(missing_id, False),
            lambda: delete_platform(missing_id),
        ):
            with self.assertRaises(PlatformNotFoundError):
                fn()

    def test_list_platforms_pagination_search_escaping_and_deterministic_ordering(self):
        empty_res = list_platforms(search='nonexistent-platform')
        self.assertEqual(empty_res.total, 0)
        self.assertEqual(empty_res.total_pages, 0)
        self.assertEqual(empty_res.items, ())

        p_b = create_platform(name='Bravo Platform', slug='bravo-plat', display_order=10)
        p_a1 = create_platform(name=r'Alpha%_\Console', slug='alpha-console', display_order=5)
        p_a2 = create_platform(name='alpha_plain', slug='alpha-plain', display_order=5)
        p_c = create_platform(name='Charlie Inactive', slug='charlie-inactive', display_order=1)
        set_platform_active(p_c.id, False)

        page1 = list_platforms(page=1, per_page=2)
        page2 = list_platforms(page=2, per_page=2)
        empty_page = list_platforms(page=3, per_page=2)

        self.assertIsInstance(page1, PlatformListResult)
        self.assertEqual(page1.total, 4)
        self.assertEqual(page1.page, 1)
        self.assertEqual(page1.per_page, 2)
        self.assertEqual(page1.total_pages, 2)
        self.assertEqual(len(page1.items), 2)
        self.assertEqual(len(page2.items), 2)
        self.assertEqual(empty_page.items, ())

        ids_p1 = {item.id for item in page1.items}
        ids_p2 = {item.id for item in page2.items}
        self.assertEqual(len(ids_p1 & ids_p2), 0)
        self.assertEqual(ids_p1 | ids_p2, {p_a1.id, p_a2.id, p_b.id, p_c.id})

        active_only = list_platforms(is_active=True)
        self.assertEqual(active_only.total, 3)
        self.assertTrue(all(item.is_active for item in active_only.items))

        inactive_only = list_platforms(is_active=False)
        self.assertEqual([item.id for item in inactive_only.items], [p_c.id])

        # Literal wildcard & backslash escaping via escape_like_pattern
        wildcard_res = list_platforms(search=r'%_\ ')
        self.assertEqual([item.id for item in wildcard_res.items], [p_a1.id])
        backslash_res = list_platforms(search='\\')
        self.assertEqual([item.id for item in backslash_res.items], [p_a1.id])
        ci_name = list_platforms(search='ALPHA_PLAIN')
        self.assertEqual([item.id for item in ci_name.items], [p_a2.id])
        ci_slug = list_platforms(search='BRAVO-PLAT')
        self.assertEqual([item.id for item in ci_slug.items], [p_b.id])

        # Remainder total_pages and deterministic UUID tie-breaking
        t1 = create_platform(name='SameOrderPlat', slug='same-order-plat-1', display_order=20)
        self.assertEqual(list_platforms(page=1, per_page=2).total_pages, 3)
        t2 = create_platform(name='SameOrderPlatTwo', slug='same-order-plat-2', display_order=20)
        rep1 = list_platforms(search='SameOrderPlat')
        rep2 = list_platforms(search='SameOrderPlat')
        self.assertEqual(rep1.items, rep2.items)
        self.assertEqual([item.id for item in rep1.items], [t1.id, t2.id])

    def test_update_platform_partial_nullable_clearing_conflicts_and_noop_audit(self):
        actor = self._create_actor('plat_editor')
        other = create_platform(name='Other Platform', slug='other-platform')
        plat = create_platform(
            name='Nintendo Switch',
            slug='nintendo-switch',
            description='Hybrid console',
            display_order=2,
            actor_user_id=actor.id,
        )

        # Partial update modifying only name & display_order preserves slug & description
        updated = update_platform(
            plat.id,
            name='  Nintendo Switch 2  ',
            display_order=8,
            actor_user_id=actor.id,
        )
        self.assertEqual(updated.name, 'Nintendo Switch 2')
        self.assertEqual(updated.slug, 'nintendo-switch')
        self.assertEqual(updated.description, 'Hybrid console')
        self.assertEqual(updated.display_order, 8)

        audits = self._get_platform_audits(plat.id)
        by_action = {a.action: a for a in audits}
        self.assertEqual(set(by_action.keys()), {'catalogue.platform_created', 'catalogue.platform_updated'})
        upd_audit = by_action['catalogue.platform_updated']
        self.assertEqual(upd_audit.old_values, {'name': 'Nintendo Switch', 'display_order': 2})
        self.assertEqual(upd_audit.new_values, {'name': 'Nintendo Switch 2', 'display_order': 8})
        self.assertEqual(upd_audit.event_metadata, {'changed_fields': ['display_order', 'name']})

        # Explicit None clears nullable description while omitted fields stay intact
        cleared = update_platform(plat.id, description=None, actor_user_id=actor.id)
        self.assertIsNone(cleared.description)
        self.assertEqual(cleared.name, 'Nintendo Switch 2')

        # Conflicts against other platform rejected cleanly
        with self.assertRaises(PlatformConflictError):
            update_platform(plat.id, name='OTHER PLATFORM')
        with self.assertRaises(PlatformConflictError):
            update_platform(plat.id, slug='other-platform')
        self.assertEqual(get_platform(other.id).slug, 'other-platform')

        # Missing update args rejected
        with self.assertRaises(PlatformValidationError):
            update_platform(plat.id)

        # Self-case rename succeeds cleanly without conflict
        recased = update_platform(plat.id, name='nintendo switch 2', actor_user_id=actor.id)
        self.assertEqual(recased.name, 'nintendo switch 2')

        # No-op update emits NO redundant audit event
        audit_count_before = len(self._get_platform_audits(plat.id))
        noop = update_platform(
            plat.id,
            name='nintendo switch 2',
            description='   ',
            display_order=8,
            actor_user_id=actor.id,
        )
        self.assertEqual(noop.name, 'nintendo switch 2')
        self.assertEqual(len(self._get_platform_audits(plat.id)), audit_count_before)

    def test_set_platform_active_transitions_noop_and_preserves_associations(self):
        actor = self._create_actor('plat_status_admin')
        snap = create_platform(name='Battle.net', slug='battlenet', actor_user_id=actor.id)
        game_snap = create_game(name='Diablo IV', slug='diablo-iv', actor_user_id=actor.id)

        with self.session.begin_nested():
            gp = GamePlatform(
                game_id=game_snap.id,
                platform_id=snap.id,
                current_config_version=1,
                published_revision=1,
            )
            self.session.add(gp)
            self.session.flush()
            cfg = GamePlatformConfigVersion(
                game_platform_id=gp.id,
                version_number=1,
                draft_revision_at_publish=1,
                schema_snapshot={'version': 1, 'fields': []},
                schema_hash=hashlib.sha256(b'd4-bnet-v1').hexdigest(),
            )
            self.session.add(cfg)
            self.session.flush()
        gp_id, cfg_id = gp.id, cfg.id

        for bad_active in (1, 0, 'true', 'false', None):
            with self.assertRaises(PlatformValidationError):
                set_platform_active(snap.id, bad_active)  # type: ignore[arg-type]

        # Deactivate -> preserves GamePlatform & ConfigVersion, emits status audit
        deactivated = set_platform_active(snap.id, False, actor_user_id=actor.id)
        self.assertFalse(deactivated.is_active)
        self.assertIsNotNone(self.session.get(GamePlatform, gp_id))
        self.assertIsNotNone(self.session.get(GamePlatformConfigVersion, cfg_id))

        audits_after_deact = self._get_platform_audits(snap.id)
        self.assertEqual(len(audits_after_deact), 2)
        status_audits = [a for a in audits_after_deact if a.action == 'catalogue.platform_status_changed']
        self.assertEqual(len(status_audits), 1)
        self.assertEqual(status_audits[0].old_values, {'is_active': True})
        self.assertEqual(status_audits[0].new_values, {'is_active': False})
        self.assertEqual(status_audits[0].event_metadata, {'slug': 'battlenet'})

        # Repeated False -> False emits NO extra audit
        noop_deact = set_platform_active(snap.id, False, actor_user_id=actor.id)
        self.assertFalse(noop_deact.is_active)
        self.assertEqual(len(self._get_platform_audits(snap.id)), 2)

        # Reactivate -> restores active status without touching GamePlatform or ConfigVersion
        reactivated = set_platform_active(snap.id, True, actor_user_id=actor.id)
        self.assertTrue(reactivated.is_active)
        self.assertIsNotNone(self.session.get(GamePlatform, gp_id))
        self.assertIsNotNone(self.session.get(GamePlatformConfigVersion, cfg_id))
        audits_after_react = self._get_platform_audits(snap.id)
        self.assertEqual(len(audits_after_react), 3)
        self.assertTrue(
            any(
                a.action == 'catalogue.platform_status_changed'
                and a.old_values == {'is_active': False}
                and a.new_values == {'is_active': True}
                for a in audits_after_react
            )
        )

    def test_delete_platform_unused_succeeds_and_dependencies_block_deletion(self):
        actor = self._create_actor('plat_deleter')
        unused = create_platform(name='Unused Temp Plat', slug='unused-temp-plat', actor_user_id=actor.id)
        delete_platform(unused.id, actor_user_id=actor.id)
        with self.assertRaises(PlatformNotFoundError):
            get_platform(unused.id)

        delete_audits = self._get_platform_audits(unused.id)
        self.assertEqual(len(delete_audits), 2)
        delete_by_action = {a.action: a for a in delete_audits}
        self.assertEqual(set(delete_by_action.keys()), {'catalogue.platform_created', 'catalogue.platform_deleted'})
        self.assertEqual(delete_by_action['catalogue.platform_deleted'].old_values['slug'], 'unused-temp-plat')

        # Inactive persisted GamePlatform STILL blocks permanent deletion
        linked_game = create_game(name='Linked Game', slug='linked-game', actor_user_id=actor.id)
        inactive_gp_plat = create_platform(name='Inactive Assoc Plat', slug='inactive-assoc-plat', actor_user_id=actor.id)
        with self.session.begin_nested():
            self.session.add(
                GamePlatform(
                    game_id=linked_game.id,
                    platform_id=inactive_gp_plat.id,
                    is_active=False,
                )
            )
            self.session.flush()

        with self.assertRaises(PlatformDependencyError) as dep_err:
            delete_platform(inactive_gp_plat.id, actor_user_id=actor.id)
        self.assertIn('deactivate', str(dep_err.exception).lower())
        self.assertEqual(get_platform(inactive_gp_plat.id).id, inactive_gp_plat.id)

        # Pending in-session GamePlatform (by platform_id, string UUID, AND relationship) blocks delete_platform
        # under no_autoflush without prematurely flushing pending objects (including unrelated pending objects).
        pending_plat = create_platform(name='Pending Assoc Plat', slug='pending-assoc-plat', actor_user_id=actor.id)
        caller_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(caller_session.close)
        unrelated_pending_game = Game(name='Unflushed Check Game', slug='unflushed-check-game')
        unflushed_gp = GamePlatform(game_id=linked_game.id, platform_id=str(pending_plat.id))
        caller_session.add_all([unrelated_pending_game, unflushed_gp])
        with self.assertRaises(PlatformDependencyError):
            delete_platform(pending_plat.id, actor_user_id=actor.id, session=caller_session)
        self.assertIn(unflushed_gp, caller_session.new)
        self.assertIn(unrelated_pending_game, caller_session.new)
        caller_session.rollback()

        rel_plat = create_platform(name='Rel Assoc Plat', slug='rel-assoc-plat', actor_user_id=actor.id)
        rel_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(rel_session.close)
        rel_plat_orm = rel_session.get(Platform, rel_plat.id)
        rel_gp = GamePlatform(game_id=linked_game.id, platform=rel_plat_orm)
        rel_unrelated = Game(name='Unflushed Rel Game', slug='unflushed-rel-game')
        rel_session.add_all([rel_unrelated, rel_gp])
        with self.assertRaises(PlatformDependencyError):
            delete_platform(rel_plat.id, actor_user_id=actor.id, session=rel_session)
        self.assertIn(rel_gp, rel_session.new)
        self.assertIn(rel_unrelated, rel_session.new)
        rel_session.rollback()

        # Dirty persistent GamePlatform reassigned via platform_id (with old relationship still cached)
        # blocks deletion of the new target Platform under no_autoflush.
        src_plat = create_platform(name='Dirty Source Plat', slug='dirty-src-plat', actor_user_id=actor.id)
        dirty_fk_target = create_platform(name='Dirty FK Target', slug='dirty-fk-target', actor_user_id=actor.id)
        dirty_rel_target = create_platform(name='Dirty Rel Target', slug='dirty-rel-target', actor_user_id=actor.id)

        dirty_fk_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(dirty_fk_session.close)
        persisted_gp_fk = GamePlatform(game_id=linked_game.id, platform_id=src_plat.id)
        dirty_fk_session.add(persisted_gp_fk)
        dirty_fk_session.flush()
        # Ensure old relationship is loaded cleanly before mutating only platform_id
        _ = persisted_gp_fk.platform
        dirty_fk_session.commit()

        dirty_fk_session.begin()
        unrelated_dirty_fk_game = Game(name='Unflushed Dirty FK Game', slug='unflushed-dirty-fk-game')
        dirty_fk_session.add(unrelated_dirty_fk_game)
        persisted_gp_fk.platform_id = str(dirty_fk_target.id)
        self.assertIn(persisted_gp_fk, dirty_fk_session.dirty)
        with self.assertRaises(PlatformDependencyError):
            delete_platform(dirty_fk_target.id, actor_user_id=actor.id, session=dirty_fk_session)
        self.assertIn(persisted_gp_fk, dirty_fk_session.dirty)
        self.assertIn(unrelated_dirty_fk_game, dirty_fk_session.new)
        dirty_fk_session.rollback()

        # Dirty persistent GamePlatform reassigned via relationship (with old platform_id still cached)
        # blocks deletion of the new target Platform under no_autoflush.
        dirty_rel_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(dirty_rel_session.close)
        gp_to_move = dirty_rel_session.execute(
            select(GamePlatform).where(GamePlatform.id == persisted_gp_fk.id)
        ).scalar_one()
        target_orm = dirty_rel_session.execute(
            select(Platform).where(Platform.id == dirty_rel_target.id)
        ).scalar_one()
        unrelated_dirty_rel_game = Game(name='Unflushed Dirty Rel Game', slug='unflushed-dirty-rel-game')
        dirty_rel_session.add(unrelated_dirty_rel_game)
        gp_to_move.platform = target_orm
        self.assertIn(gp_to_move, dirty_rel_session.dirty)
        with self.assertRaises(PlatformDependencyError):
            delete_platform(dirty_rel_target.id, actor_user_id=actor.id, session=dirty_rel_session)
        self.assertIn(gp_to_move, dirty_rel_session.dirty)
        self.assertIn(unrelated_dirty_rel_game, dirty_rel_session.new)
        dirty_rel_session.rollback()

        # Persistent GamePlatform scheduled for deletion in session.deleted does NOT block
        # deleting the Platform when no other dependencies remain.
        del_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(del_session.close)
        gp_scheduled = del_session.execute(
            select(GamePlatform).where(GamePlatform.id == persisted_gp_fk.id)
        ).scalar_one()
        del_session.delete(gp_scheduled)
        self.assertIn(gp_scheduled, del_session.deleted)
        delete_platform(src_plat.id, actor_user_id=actor.id, session=del_session)
        del_session.commit()
        with self.assertRaises(PlatformNotFoundError):
            get_platform(src_plat.id)
        self.assertIsNone(self.session.get(GamePlatform, persisted_gp_fk.id))

    def test_platform_transaction_ownership_audit_atomicity_and_persistence_errors(self):
        actor = self._create_actor('plat_tx_owner')

        # 1. Caller-owned session full CRUD + outer rollback atomicity
        caller_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(caller_session.close)

        with (
            patch.object(caller_session, 'begin_nested', side_effect=AssertionError("Must not call begin_nested")),
            patch.object(caller_session, 'commit', side_effect=AssertionError("Must not commit caller session")),
            patch.object(caller_session, 'rollback', side_effect=AssertionError("Must not rollback caller session")),
            patch.object(caller_session, 'close', side_effect=AssertionError("Must not close caller session")),
        ):
            created = create_platform(
                name='Rollback Plat',
                slug='rollback-plat',
                actor_user_id=actor.id,
                session=caller_session,
            )
            self.assertTrue(caller_session.is_active)
            self.assertTrue(caller_session.in_transaction())
            update_platform(created.id, description='Updated in tx', actor_user_id=actor.id, session=caller_session)
            set_platform_active(created.id, False, actor_user_id=actor.id, session=caller_session)
            delete_platform(created.id, actor_user_id=actor.id, session=caller_session)
            self.assertEqual(len(self._get_platform_audits(created.id, session=caller_session)), 4)

        caller_session.rollback()
        with self.assertRaises(PlatformNotFoundError):
            get_platform(created.id, session=self.session)
        self.assertEqual(len(self._get_platform_audits(created.id, session=self.session)), 0)

        # 2. Caller session with unrelated pending ORM Game + audit failures
        pending_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(pending_session.close)

        target_plat = create_platform(name='Target Plat', slug='target-plat', actor_user_id=actor.id, session=pending_session)
        unrelated_game = Game(name='Unrelated Pending Game', slug='unrelated-pending-game')
        pending_session.add(unrelated_game)

        with self.assertRaises(PlatformConflictError):
            create_platform(name='Target Plat', slug='target-plat-dup', session=pending_session)
        self.assertIn(unrelated_game, pending_session.new)

        with patch(
            'app.services.catalogue.platform_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError("Simulated platform audit failure"),
        ):
            with self.assertRaises(PlatformPersistenceError):
                create_platform(name='Aborted Plat', slug='aborted-plat', session=pending_session)
            with self.assertRaises(PlatformPersistenceError):
                update_platform(target_plat.id, name='Should Revert', session=pending_session)
            with self.assertRaises(PlatformPersistenceError):
                set_platform_active(target_plat.id, False, session=pending_session)
            with self.assertRaises(PlatformPersistenceError):
                delete_platform(target_plat.id, session=pending_session)

        self.assertIn(unrelated_game, pending_session.new)
        self.assertEqual(get_platform(target_plat.id, session=pending_session).name, 'Target Plat')

        # 3. Standalone commit & Session close + real DB FK audit flush failure atomicity
        missing_actor_id = uuid.uuid4()
        with patch.object(Session, 'close', autospec=True, wraps=Session.close) as close_spy:
            standalone = create_platform(
                name='Standalone Plat',
                slug='standalone-plat',
                actor_user_id=actor.id,
                session=None,
            )
            self.assertGreaterEqual(close_spy.call_count, 1)

        with patch.object(Session, 'close', autospec=True, wraps=Session.close) as close_spy:
            with self.assertRaises(PlatformPersistenceError):
                create_platform(
                    name='Standalone Fail Plat',
                    slug='standalone-fail-plat',
                    actor_user_id=missing_actor_id,
                    session=None,
                )
            self.assertGreaterEqual(close_spy.call_count, 1)
        self.assertEqual(list_platforms(search='standalone-fail-plat').total, 0)

        # Caller real flush failure requires caller rollback and preserves atomicity
        for op_name in ('create', 'update', 'status', 'delete'):
            fail_session = Session(bind=self.connection, expire_on_commit=False)
            try:
                with self.assertRaises(PlatformPersistenceError):
                    if op_name == 'create':
                        create_platform(
                            name=f'Caller Fail {op_name}',
                            slug=f'caller-fail-plat-{op_name}',
                            actor_user_id=missing_actor_id,
                            session=fail_session,
                        )
                    elif op_name == 'update':
                        update_platform(
                            standalone.id,
                            name='Should Rollback',
                            actor_user_id=missing_actor_id,
                            session=fail_session,
                        )
                    elif op_name == 'status':
                        set_platform_active(
                            standalone.id,
                            False,
                            actor_user_id=missing_actor_id,
                            session=fail_session,
                        )
                    else:
                        delete_platform(
                            standalone.id,
                            actor_user_id=missing_actor_id,
                            session=fail_session,
                        )
                with self.assertRaises(PendingRollbackError):
                    fail_session.execute(select(Platform.id).limit(1))
            finally:
                fail_session.rollback()
                fail_session.close()

        self.assertEqual(get_platform(standalone.id).name, 'Standalone Plat')
        self.assertTrue(get_platform(standalone.id).is_active)
        self.assertEqual(len(self._get_platform_audits(standalone.id)), 1)

        # Unexpected SQLAlchemyError / FK IntegrityError translations
        with patch.object(
            Session,
            'execute',
            side_effect=OperationalError('SELECT 1', {}, Exception('db down')),
        ):
            with self.assertRaises(PlatformPersistenceError):
                get_platform(uuid.uuid4())
            with self.assertRaises(PlatformPersistenceError):
                list_platforms()

        with patch(
            'app.services.catalogue.platform_service.record_audit_event',
            side_effect=IntegrityError('DELETE', {}, Exception('fk restrict')),
        ):
            with self.assertRaises(PlatformDependencyError):
                delete_platform(standalone.id)


class GamePlatformServiceTests(BaseCatalogueServiceTestCase):
    """Comprehensive tests for Increment 3 GamePlatform association management."""

    def _get_gp_audits(
        self,
        gp_id: uuid.UUID,
        *,
        session: Session | None = None,
    ) -> list[AuditLog]:
        active = session or self.session
        with active.no_autoflush:
            return list(
                active.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.resource_type == 'game_platform',
                        AuditLog.resource_id == str(gp_id),
                    )
                    .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
                )
                .scalars()
                .all()
            )

    def _seed_game_and_platform(
        self,
        *,
        game_name: str = 'Valorant',
        game_slug: str = 'valorant',
        platform_name: str = 'PC Windows',
        platform_slug: str = 'pc-windows',
        game_active: bool = True,
        platform_active: bool = True,
    ) -> tuple[GameSnapshot, PlatformSnapshot]:
        game = create_game(game_name, game_slug, session=self.session)
        if not game_active:
            game = set_game_active(game.id, False, session=self.session)
        platform = create_platform(platform_name, platform_slug, session=self.session)
        if not platform_active:
            platform = set_platform_active(platform.id, False, session=self.session)
        return game, platform

    def test_create_get_and_validation_rules(self):
        actor = self._create_actor()
        game, platform = self._seed_game_and_platform()

        created = create_game_platform(
            str(game.id),
            str(platform.id),
            display_order=7,
            actor_user_id=str(actor.id),
            session=self.session,
        )
        self.assertIsInstance(created, GamePlatformSnapshot)
        self.assertEqual(created.game_id, game.id)
        self.assertEqual(created.platform_id, platform.id)
        self.assertTrue(created.is_active)
        self.assertEqual(created.display_order, 7)
        self.assertEqual(created.current_config_version, 0)
        self.assertEqual(created.draft_revision, 1)
        self.assertIsNone(created.published_revision)
        self.assertIsNotNone(created.created_at.tzinfo)
        self.assertIsNotNone(created.updated_at.tzinfo)
        with self.assertRaises(FrozenInstanceError):
            created.display_order = 99  # type: ignore[misc]

        fetched = get_game_platform(str(created.id), session=self.session)
        self.assertEqual(fetched, created)

        audits = self._get_gp_audits(created.id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, 'catalogue.game_platform_created')
        self.assertEqual(audits[0].actor_user_id, actor.id)
        self.assertEqual(
            audits[0].event_metadata,
            {'game_id': str(game.id), 'platform_id': str(platform.id)},
        )
        self.assertEqual(audits[0].new_values['draft_revision'], 1)
        self.assertIsNone(audits[0].new_values['published_revision'])

        # Missing parents & bad inputs
        with self.assertRaises(GameNotFoundError):
            create_game_platform(uuid.uuid4(), platform.id, session=self.session)
        with self.assertRaises(PlatformNotFoundError):
            create_game_platform(game.id, uuid.uuid4(), session=self.session)
        with self.assertRaises(GamePlatformNotFoundError):
            get_game_platform(uuid.uuid4(), session=self.session)

        for bad_uuid in ('not-a-uuid', '', None, 123):
            with self.assertRaises(GamePlatformValidationError):
                create_game_platform(bad_uuid, platform.id, session=self.session)  # type: ignore[arg-type]
            with self.assertRaises(GamePlatformValidationError):
                create_game_platform(game.id, bad_uuid, session=self.session)  # type: ignore[arg-type]
            with self.assertRaises(GamePlatformValidationError):
                get_game_platform(bad_uuid, session=self.session)  # type: ignore[arg-type]

        for bad_order in (-1, True, '1', None):
            with self.assertRaises(GamePlatformValidationError):
                create_game_platform(
                    game.id,
                    platform.id,
                    display_order=bad_order,  # type: ignore[arg-type]
                    session=self.session,
                )
        with self.assertRaises(GamePlatformValidationError):
            create_game_platform(
                game.id,
                platform.id,
                is_active='yes',  # type: ignore[arg-type]
                session=self.session,
            )

    def test_inactive_parents_and_duplicate_pair_conflicts(self):
        active_game, active_platform = self._seed_game_and_platform()
        inactive_game, inactive_platform = self._seed_game_and_platform(
            game_name='CS2',
            game_slug='cs2',
            platform_name='Xbox Series',
            platform_slug='xbox-series',
            game_active=False,
            platform_active=False,
        )

        with self.assertRaises(GamePlatformConflictError):
            create_game_platform(inactive_game.id, active_platform.id, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            create_game_platform(active_game.id, inactive_platform.id, session=self.session)

        # Persisted duplicate pair blocked
        create_game_platform(active_game.id, active_platform.id, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            create_game_platform(active_game.id, active_platform.id, session=self.session)

        # Unflushed in-session duplicate (added via relationship) blocked without autoflush
        g2 = create_game('Apex Legends', 'apex-legends', session=self.session)
        p2 = create_platform('PlayStation 5', 'ps5', session=self.session)
        g2_row = self.session.execute(select(Game).where(Game.id == g2.id)).scalar_one()
        p2_row = self.session.execute(select(Platform).where(Platform.id == p2.id)).scalar_one()
        pending_gp = GamePlatform(game=g2_row, platform=p2_row)
        self.session.add(pending_gp)
        with self.assertRaises(GamePlatformConflictError):
            create_game_platform(g2.id, p2.id, session=self.session)
        self.session.expunge(pending_gp)

    def test_list_game_platforms_filtering_search_and_pagination(self):
        g_val = create_game('Valorant 100%', 'valorant-pct', session=self.session)
        g_lol = create_game('League_of_Legends', 'league-of-legends', session=self.session)
        p_pc = create_platform('PC_Steam', 'pc-steam', session=self.session)
        p_ps = create_platform('PS5 Console\\Pro', 'ps5-console', session=self.session)

        gp_val_pc = create_game_platform(
            g_val.id, p_pc.id, display_order=20, session=self.session
        )
        gp_val_ps = create_game_platform(
            g_val.id, p_ps.id, display_order=5, is_active=False, session=self.session
        )
        gp_lol_pc = create_game_platform(
            g_lol.id, p_pc.id, display_order=10, session=self.session
        )

        # Mark gp_lol_pc as published directly via ORM for filter test
        lol_pc_row = self.session.execute(
            select(GamePlatform).where(GamePlatform.id == gp_lol_pc.id)
        ).scalar_one()
        lol_pc_row.current_config_version = 1
        lol_pc_row.published_revision = 1
        self.session.flush()

        # Filter by game_id & deterministic display_order ordering
        by_game = list_game_platforms(game_id=g_val.id, session=self.session)
        self.assertIsInstance(by_game, GamePlatformListResult)
        self.assertEqual([item.id for item in by_game.items], [gp_val_ps.id, gp_val_pc.id])
        self.assertEqual(by_game.total, 2)
        self.assertEqual(by_game.total_pages, 1)

        # Filter by platform_id, is_active, has_published
        by_plat = list_game_platforms(platform_id=p_pc.id, session=self.session)
        self.assertEqual([item.id for item in by_plat.items], [gp_lol_pc.id, gp_val_pc.id])

        inactive_res = list_game_platforms(is_active=False, session=self.session)
        self.assertEqual([item.id for item in inactive_res.items], [gp_val_ps.id])

        pub_res = list_game_platforms(has_published=True, session=self.session)
        self.assertEqual([item.id for item in pub_res.items], [gp_lol_pc.id])
        unpub_res = list_game_platforms(has_published=False, session=self.session)
        self.assertEqual({item.id for item in unpub_res.items}, {gp_val_ps.id, gp_val_pc.id})

        # Wildcard-escaped search across game & platform name/slug
        pct_res = list_game_platforms(search='100%', session=self.session)
        self.assertEqual({item.id for item in pct_res.items}, {gp_val_ps.id, gp_val_pc.id})

        underscore_res = list_game_platforms(search='PC_Steam', session=self.session)
        self.assertEqual({item.id for item in underscore_res.items}, {gp_lol_pc.id, gp_val_pc.id})

        slash_res = list_game_platforms(search='Console\\Pro', session=self.session)
        self.assertEqual([item.id for item in slash_res.items], [gp_val_ps.id])

        blank_search = list_game_platforms(search='   ', session=self.session)
        self.assertEqual(blank_search.total, 3)

        # Pagination
        p1 = list_game_platforms(page=1, per_page=2, session=self.session)
        p2 = list_game_platforms(page=2, per_page=2, session=self.session)
        p3 = list_game_platforms(page=3, per_page=2, session=self.session)
        self.assertEqual(p1.total, 3)
        self.assertEqual(p1.total_pages, 2)
        self.assertEqual([item.id for item in p1.items], [gp_val_ps.id, gp_lol_pc.id])
        self.assertEqual([item.id for item in p2.items], [gp_val_pc.id])
        self.assertEqual(p3.items, ())

        # Filter/pagination validation errors
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(page=0, session=self.session)
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(per_page=101, session=self.session)
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(game_id='bad-uuid', session=self.session)
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(is_active='true', session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(has_published=1, session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(search=123, session=self.session)  # type: ignore[arg-type]

    def test_update_display_order_noop_and_system_field_protection(self):
        actor = self._create_actor()
        game, platform = self._seed_game_and_platform()
        gp = create_game_platform(game.id, platform.id, display_order=3, session=self.session)

        updated = update_game_platform(
            gp.id,
            display_order=12,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertEqual(updated.display_order, 12)
        self.assertEqual(updated.current_config_version, 0)
        self.assertEqual(updated.draft_revision, 1)
        self.assertIsNone(updated.published_revision)

        # No-op suppresses duplicate audit entry
        same = update_game_platform(gp.id, display_order=12, session=self.session)
        self.assertEqual(same.display_order, 12)

        audits = self._get_gp_audits(gp.id)
        self.assertEqual(len(audits), 2)
        updated_audits = [a for a in audits if a.action == 'catalogue.game_platform_updated']
        self.assertEqual(len(updated_audits), 1)
        self.assertEqual(updated_audits[0].old_values, {'display_order': 3})
        self.assertEqual(updated_audits[0].new_values, {'display_order': 12})
        self.assertEqual(updated_audits[0].event_metadata['changed_fields'], ['display_order'])

        # Validation & protected system fields
        with self.assertRaises(GamePlatformValidationError):
            update_game_platform(gp.id, session=self.session)
        with self.assertRaises(TypeError):
            update_game_platform(gp.id, current_config_version=5, session=self.session)  # type: ignore[call-arg]
        with self.assertRaises(GamePlatformNotFoundError):
            update_game_platform(uuid.uuid4(), display_order=1, session=self.session)

    def test_set_active_lifecycle_preserves_attached_records(self):
        actor = self._create_actor()
        game, platform = self._seed_game_and_platform()
        gp = create_game_platform(game.id, platform.id, session=self.session)

        attached_field = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp.id,
            scope=FieldScope.GAME_PLATFORM,
            field_key='riot_tag',
            label='Riot Tag',
            field_type=FieldType.TEXT,
        )
        self.session.add(attached_field)
        self.session.flush()

        deactivated = set_game_platform_active(
            gp.id, False, actor_user_id=actor.id, session=self.session
        )
        self.assertFalse(deactivated.is_active)
        self.assertCountEqual(
            [a.action for a in self._get_gp_audits(gp.id)],
            [
                'catalogue.game_platform_created',
                'catalogue.game_platform_deactivated',
            ],
        )

        # Repeated False is a no-op
        set_game_platform_active(gp.id, False, actor_user_id=actor.id, session=self.session)
        self.assertEqual(len(self._get_gp_audits(gp.id)), 2)

        reactivated = set_game_platform_active(
            gp.id, True, actor_user_id=actor.id, session=self.session
        )
        self.assertTrue(reactivated.is_active)

        # Attached child preserved intact
        still_there = self.session.execute(
            select(GameListingField).where(GameListingField.id == attached_field.id)
        ).scalar_one_or_none()
        self.assertIsNotNone(still_there)

        audits = self._get_gp_audits(gp.id)
        self.assertCountEqual(
            [a.action for a in audits],
            [
                'catalogue.game_platform_created',
                'catalogue.game_platform_deactivated',
                'catalogue.game_platform_activated',
            ],
        )

        with self.assertRaises(GamePlatformValidationError):
            set_game_platform_active(gp.id, 'no', session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GamePlatformNotFoundError):
            set_game_platform_active(uuid.uuid4(), False, session=self.session)

    def test_game_platform_activation_requires_active_game_and_platform(self):
        actor = self._create_actor('gp_parent_rules')
        game, platform = self._seed_game_and_platform(
            game_name='Activation Rule Game',
            game_slug='activation-rule-game',
            platform_name='Activation Rule Plat',
            platform_slug='activation-rule-plat',
        )
        gp = create_game_platform(
            game.id, platform.id, actor_user_id=actor.id, session=self.session
        )
        self.assertTrue(gp.is_active)

        # Deactivating parent Game does NOT auto-deactivate GamePlatform
        set_game_active(game.id, False, actor_user_id=actor.id, session=self.session)
        self.assertTrue(get_game_platform(gp.id, session=self.session).is_active)

        # Calling activate when Game is inactive rejects even if GP was already active
        with self.assertRaises(GamePlatformConflictError):
            set_game_platform_active(gp.id, True, actor_user_id=actor.id, session=self.session)

        # Deactivating GP while parent Game is inactive succeeds cleanly
        deactivated = set_game_platform_active(
            gp.id, False, actor_user_id=actor.id, session=self.session
        )
        self.assertFalse(deactivated.is_active)

        # Reactivating GP while parent Game is inactive is rejected
        with self.assertRaises(GamePlatformConflictError):
            set_game_platform_active(gp.id, True, actor_user_id=actor.id, session=self.session)
        self.assertFalse(get_game_platform(gp.id, session=self.session).is_active)

        # Reactivate Game, then deactivate Platform -> still rejected on Platform inactivity
        set_game_active(game.id, True, actor_user_id=actor.id, session=self.session)
        set_platform_active(platform.id, False, actor_user_id=actor.id, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            set_game_platform_active(gp.id, True, actor_user_id=actor.id, session=self.session)
        self.assertFalse(get_game_platform(gp.id, session=self.session).is_active)

        # Reactivate Platform -> now both parents are active, GP activation succeeds
        set_platform_active(platform.id, True, actor_user_id=actor.id, session=self.session)
        reactivated = set_game_platform_active(
            gp.id, True, actor_user_id=actor.id, session=self.session
        )
        self.assertTrue(reactivated.is_active)

        # Deactivating Platform does NOT auto-deactivate GP; reactivating Platform keeps GP active
        set_platform_active(platform.id, False, actor_user_id=actor.id, session=self.session)
        self.assertTrue(get_game_platform(gp.id, session=self.session).is_active)
        set_platform_active(platform.id, True, actor_user_id=actor.id, session=self.session)
        self.assertTrue(get_game_platform(gp.id, session=self.session).is_active)

    def test_modular_package_structure_and_direct_imports(self):
        from app.services.catalogue import game_platform_service, game_service, platform_service

        self.assertIs(game_service.create_game, create_game)
        self.assertIs(game_service.get_game, get_game)
        self.assertIs(game_service.list_games, list_games)
        self.assertIs(game_service.update_game, update_game)
        self.assertIs(game_service.set_game_active, set_game_active)
        self.assertIs(game_service.delete_game, delete_game)

        self.assertIs(platform_service.create_platform, create_platform)
        self.assertIs(platform_service.get_platform, get_platform)
        self.assertIs(platform_service.list_platforms, list_platforms)
        self.assertIs(platform_service.update_platform, update_platform)
        self.assertIs(platform_service.set_platform_active, set_platform_active)
        self.assertIs(platform_service.delete_platform, delete_platform)

        self.assertIs(game_platform_service.create_game_platform, create_game_platform)
        self.assertIs(game_platform_service.get_game_platform, get_game_platform)
        self.assertIs(game_platform_service.list_game_platforms, list_game_platforms)
        self.assertIs(game_platform_service.update_game_platform, update_game_platform)
        self.assertIs(game_platform_service.set_game_platform_active, set_game_platform_active)
        self.assertIs(game_platform_service.delete_game_platform, delete_game_platform)

    def test_delete_game_platform_draft_and_published_or_child_blocks(self):
        actor = self._create_actor()
        game, platform = self._seed_game_and_platform()

        # 1. Clean draft association can be deleted
        draft_gp = create_game_platform(game.id, platform.id, session=self.session)
        delete_game_platform(draft_gp.id, actor_user_id=actor.id, session=self.session)
        with self.assertRaises(GamePlatformNotFoundError):
            get_game_platform(draft_gp.id, session=self.session)
        del_audits = self._get_gp_audits(draft_gp.id)
        self.assertEqual(
            sorted(a.action for a in del_audits),
            ['catalogue.game_platform_created', 'catalogue.game_platform_deleted'],
        )

        # 2. Published history blocks deletion
        pub_gp = create_game_platform(game.id, platform.id, session=self.session)
        pub_row = self.session.execute(
            select(GamePlatform).where(GamePlatform.id == pub_gp.id)
        ).scalar_one()
        config_ver = GamePlatformConfigVersion(
            id=uuid.uuid4(),
            game_platform_id=pub_row.id,
            version_number=1,
            draft_revision_at_publish=1,
            schema_snapshot={'fields': []},
            schema_hash=hashlib.sha256(b'{}').hexdigest(),
        )
        self.session.add(config_ver)
        self.session.flush()
        with self.assertRaises(GamePlatformDependencyError):
            delete_game_platform(pub_gp.id, session=self.session)

        # 3. Persisted field, field override, and option override each block deletion
        common_field = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=None,
            scope=FieldScope.GAME,
            field_key='rank_tier',
            label='Rank Tier',
            field_type=FieldType.SELECT,
        )
        self.session.add(common_field)
        self.session.flush()

        p2 = create_platform('PS5', 'ps5', session=self.session)
        gp_field = create_game_platform(game.id, p2.id, session=self.session)
        pf = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp_field.id,
            scope=FieldScope.GAME_PLATFORM,
            field_key='psn_id',
            label='PSN ID',
            field_type=FieldType.TEXT,
        )
        self.session.add(pf)
        self.session.flush()
        with self.assertRaises(GamePlatformDependencyError):
            delete_game_platform(gp_field.id, session=self.session)

        # Scheduled deletion of persisted draft field unblocks deletion
        self.session.delete(pf)
        delete_game_platform(gp_field.id, session=self.session)

        # Field override & option override block deletion
        p3 = create_platform('Xbox', 'xbox', session=self.session)
        gp_ovr = create_game_platform(game.id, p3.id, session=self.session)
        fo = GamePlatformFieldOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp_ovr.id,
            field_id=common_field.id,
            parent_scope=FieldScope.GAME,
            label_override='Xbox Rank Tier',
        )
        self.session.add(fo)
        self.session.flush()
        with self.assertRaises(GamePlatformDependencyError):
            delete_game_platform(gp_ovr.id, session=self.session)
        self.session.delete(fo)
        self.session.flush()

        oo = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp_ovr.id,
            field_id=common_field.id,
            parent_scope=FieldScope.GAME,
            option_id=None,
            added_option_value='onyx',
            added_option_label='Onyx',
            added_display_order=0,
        )
        self.session.add(oo)
        self.session.flush()
        with self.assertRaises(GamePlatformDependencyError):
            delete_game_platform(gp_ovr.id, session=self.session)

    def test_delete_in_session_pending_dirty_and_no_autoflush(self):
        game, platform = self._seed_game_and_platform()
        gp = create_game_platform(game.id, platform.id, session=self.session)
        gp_row = self.session.execute(
            select(GamePlatform).where(GamePlatform.id == gp.id)
        ).scalar_one()

        unrelated_game = Game(
            id=uuid.uuid4(),
            name='Unrelated Unflushed',
            slug='unrelated-unflushed',
        )
        self.session.add(unrelated_game)

        # Pending child added via relationship in session.new
        pending_field = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform=gp_row,
            scope=FieldScope.GAME_PLATFORM,
            field_key='pending_rel',
            label='Pending Rel',
            field_type=FieldType.TEXT,
        )
        self.session.add(pending_field)
        with self.assertRaises(GamePlatformDependencyError):
            delete_game_platform(gp.id, session=self.session)
        # Unrelated pending object was NOT autoflushed
        self.assertIn(unrelated_game, self.session.new)
        pending_field.game_platform = None
        self.session.expunge(pending_field)
        self.session.expunge(unrelated_game)

        # Dirty persistent field reparented via game_platform_id without flush
        p2 = create_platform('Switch', 'switch', session=self.session)
        gp2 = create_game_platform(game.id, p2.id, session=self.session)
        dirty_field = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp2.id,
            scope=FieldScope.GAME_PLATFORM,
            field_key='dirty_fk',
            label='Dirty FK',
            field_type=FieldType.TEXT,
        )
        self.session.add(dirty_field)
        self.session.flush()
        dirty_field.game_platform_id = gp.id
        with self.assertRaises(GamePlatformDependencyError):
            delete_game_platform(gp.id, session=self.session)

    def test_transaction_ownership_audit_atomicity_and_persistence_errors(self):
        actor = self._create_actor('gp_tx_owner')
        g_standalone = create_game('Standalone GP Game', 'standalone-gp-game')
        p_standalone = create_platform('Standalone GP Plat', 'standalone-gp-plat')
        standalone = create_game_platform(
            g_standalone.id, p_standalone.id, display_order=4, actor_user_id=actor.id
        )
        self.assertEqual(get_game_platform(standalone.id).display_order, 4)

        # Standalone rollback on audit FK failure preserves original state
        missing_actor_id = uuid.uuid4()
        with patch.object(Session, 'close', autospec=True, wraps=Session.close) as close_spy:
            with self.assertRaises(GamePlatformPersistenceError):
                update_game_platform(
                    standalone.id,
                    display_order=99,
                    actor_user_id=missing_actor_id,
                )
            self.assertGreaterEqual(close_spy.call_count, 1)
        self.assertEqual(get_game_platform(standalone.id).display_order, 4)

        with self.assertRaises(GamePlatformPersistenceError):
            set_game_platform_active(
                standalone.id, False, actor_user_id=missing_actor_id
            )
        self.assertTrue(get_game_platform(standalone.id).is_active)

        with self.assertRaises(GamePlatformPersistenceError):
            delete_game_platform(standalone.id, actor_user_id=missing_actor_id)
        self.assertTrue(get_game_platform(standalone.id).is_active)

        # Standalone failed create does not leave orphan row
        g2 = create_game('Standalone Fail Game', 'standalone-fail-game')
        p2 = create_platform('Standalone Fail Plat', 'standalone-fail-plat')
        with self.assertRaises(GamePlatformPersistenceError):
            create_game_platform(g2.id, p2.id, actor_user_id=missing_actor_id)
        self.assertEqual(
            list_game_platforms(game_id=g2.id, platform_id=p2.id).total, 0
        )

        # 2. Caller-owned Session stays open, never calls begin_nested/commit/rollback/close,
        # and participates atomically in caller outer rollback
        caller_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(caller_session.close)
        with (
            patch.object(
                caller_session,
                'begin_nested',
                side_effect=AssertionError("Must not call begin_nested"),
            ),
            patch.object(
                caller_session,
                'commit',
                side_effect=AssertionError("Must not commit caller session"),
            ),
            patch.object(
                caller_session,
                'rollback',
                side_effect=AssertionError("Must not rollback caller session"),
            ),
            patch.object(
                caller_session,
                'close',
                side_effect=AssertionError("Must not close caller session"),
            ),
        ):
            gp_caller = create_game_platform(
                g2.id,
                p2.id,
                display_order=2,
                actor_user_id=actor.id,
                session=caller_session,
            )
            update_game_platform(
                gp_caller.id,
                display_order=8,
                actor_user_id=actor.id,
                session=caller_session,
            )
            set_game_platform_active(
                gp_caller.id,
                False,
                actor_user_id=actor.id,
                session=caller_session,
            )
            delete_game_platform(
                gp_caller.id,
                actor_user_id=actor.id,
                session=caller_session,
            )
            self.assertEqual(
                len(self._get_gp_audits(gp_caller.id, session=caller_session)), 4
            )
        caller_session.rollback()
        with self.assertRaises(GamePlatformNotFoundError):
            get_game_platform(gp_caller.id, session=self.session)
        self.assertEqual(
            len(self._get_gp_audits(gp_caller.id, session=self.session)), 0
        )

        # 3. AuditLoggingServiceError before flush expunges/restores cleanly
        err_session = Session(bind=self.connection, expire_on_commit=False)
        self.addCleanup(err_session.close)
        unrelated_game = Game(name='GP Err Unrelated', slug='gp-err-unrelated')
        err_session.add(unrelated_game)
        with patch(
            'app.services.catalogue.game_platform_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError('audit failed'),
        ):
            with self.assertRaises(GamePlatformPersistenceError):
                create_game_platform(g2.id, p2.id, session=err_session)
            self.assertEqual([obj for obj in err_session.new if isinstance(obj, GamePlatform)], [])
            self.assertIn(unrelated_game, err_session.new)

            with self.assertRaises(GamePlatformPersistenceError):
                update_game_platform(
                    standalone.id, display_order=50, session=err_session
                )
            err_row = err_session.execute(
                select(GamePlatform).where(GamePlatform.id == standalone.id)
            ).scalar_one()
            self.assertEqual(err_row.display_order, 4)

            with self.assertRaises(GamePlatformPersistenceError):
                set_game_platform_active(
                    standalone.id, False, session=err_session
                )
            self.assertTrue(err_row.is_active)

            with self.assertRaises(GamePlatformPersistenceError):
                delete_game_platform(standalone.id, session=err_session)
        err_session.rollback()

        # 4. Caller real flush failure requires caller rollback and preserves atomicity
        fail_session = Session(bind=self.connection, expire_on_commit=False)
        try:
            with self.assertRaises(GamePlatformPersistenceError):
                create_game_platform(
                    g2.id, p2.id, actor_user_id=missing_actor_id, session=fail_session
                )
            tx = fail_session.get_transaction()
            self.assertIsNotNone(tx)
            self.assertFalse(tx.is_active)
            with self.assertRaises(PendingRollbackError):
                fail_session.execute(select(GamePlatform.id).limit(1))
        finally:
            fail_session.rollback()
            fail_session.close()
        self.assertEqual(
            list_game_platforms(game_id=g2.id, platform_id=p2.id).total, 0
        )

        # 5. Persistence / Integrity / Immutability translations
        with patch.object(
            Session,
            'execute',
            side_effect=OperationalError('SELECT 1', {}, Exception('db down')),
        ):
            with self.assertRaises(GamePlatformPersistenceError):
                get_game_platform(uuid.uuid4())
            with self.assertRaises(GamePlatformPersistenceError):
                list_game_platforms()

        with patch(
            'app.services.catalogue.game_platform_service.record_audit_event',
            side_effect=IntegrityError('DELETE', {}, Exception('fk restrict')),
        ):
            with self.assertRaises(GamePlatformDependencyError):
                delete_game_platform(standalone.id)

    def _require_postgres_disposable_or_test(self) -> str:
        if not self.is_postgresql:
            self.skipTest(
                "PostgreSQL-only concurrency test requires PostgreSQL row locks and MVCC."
            )
        current_db = self.session.execute(text("SELECT current_database();")).scalar_one()
        allowed_prefixes = ('ggx_cat_', 'ggx_disposable_', 'ggx_models_')
        if current_db in ('ggx_dev', 'postgres', 'template0', 'template1') or not (
            current_db == 'ggx_test' or current_db.startswith(allowed_prefixes)
        ):
            raise RuntimeError(f"SAFETY ERROR: Unexpected PostgreSQL database '{current_db}'.")
        return current_db

    def _cleanup_committed_gp_graph(
        self,
        *,
        gp_ids: tuple[uuid.UUID, ...] = (),
        game_ids: tuple[uuid.UUID, ...] = (),
        platform_ids: tuple[uuid.UUID, ...] = (),
    ) -> None:
        cleanup_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            for gp_id in gp_ids:
                if (
                    cleanup_session.execute(
                        select(GamePlatform.id).where(GamePlatform.id == gp_id)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_game_platform(gp_id, session=cleanup_session)
            for game_id in game_ids:
                if (
                    cleanup_session.execute(
                        select(Game.id).where(Game.id == game_id)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_game(game_id, session=cleanup_session)
            for platform_id in platform_ids:
                if (
                    cleanup_session.execute(
                        select(Platform.id).where(Platform.id == platform_id)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_platform(platform_id, session=cleanup_session)
            cleanup_session.commit()
        finally:
            cleanup_session.close()

    def _wait_until_blocked_by(
        self,
        *,
        blocked_pid: int,
        blocking_pid: int,
        timeout_seconds: float = 3.0,
    ) -> None:
        deadline = time.monotonic() + timeout_seconds
        with self._real_engine.connect() as observer:
            while time.monotonic() < deadline:
                blocking_pids = observer.execute(
                    text("SELECT pg_blocking_pids(:pid);"),
                    {'pid': blocked_pid},
                ).scalar_one()
                if blocking_pid in (blocking_pids or ()):
                    return
                time.sleep(0.01)
        self.fail(
            f"Timed out waiting for PostgreSQL backend pid={blocked_pid} "
            f"to block on lock held by pid={blocking_pid}."
        )

    def _verify_parent_deactivation_blocks_activation(
        self,
        *,
        target_kind: str,
    ) -> None:
        self._require_postgres_disposable_or_test()
        suffix = uuid.uuid4().hex[:8]
        setup_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            actor = self._create_actor(f'pg_conc_{target_kind}_{suffix}', session=setup_session)
            game = create_game(
                f'PG Conc {target_kind} Game {suffix}',
                f'pg-conc-{target_kind}-game-{suffix}',
                actor_user_id=actor.id,
                session=setup_session,
            )
            platform = create_platform(
                f'PG Conc {target_kind} Plat {suffix}',
                f'pg-conc-{target_kind}-plat-{suffix}',
                actor_user_id=actor.id,
                session=setup_session,
            )
            gp = create_game_platform(
                game.id,
                platform.id,
                is_active=False,
                actor_user_id=actor.id,
                session=setup_session,
            )
            setup_session.commit()
        finally:
            setup_session.close()

        parent_loaded_ready = threading.Event()
        parent_deactivated_ready = threading.Event()
        activation_started = threading.Event()
        worker_state: dict[str, object] = {}

        def _worker():
            # Worker thread exclusively creates, owns, uses, rolls back, and closes Session A.
            with self.app.app_context():
                session_a = Session(bind=self._real_engine, expire_on_commit=False)
                try:
                    caller_pid = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                    if target_kind == 'game':
                        stale_parent = session_a.execute(
                            select(Game).where(Game.id == game.id)
                        ).scalar_one()
                    else:
                        stale_parent = session_a.execute(
                            select(Platform).where(Platform.id == platform.id)
                        ).scalar_one()

                    worker_state['caller_pid'] = caller_pid
                    worker_state['initial_parent_active'] = bool(stale_parent.is_active)
                    parent_loaded_ready.set()

                    if not parent_deactivated_ready.wait(timeout=3.0):
                        worker_state['exc'] = TimeoutError(
                            "Timed out waiting for main thread parent deactivation."
                        )
                        return

                    activation_started.set()
                    try:
                        set_game_platform_active(
                            gp.id, True, actor_user_id=actor.id, session=session_a
                        )
                    except BaseException as exc:
                        worker_state['exc'] = exc
                    worker_state['refreshed_parent_active'] = bool(stale_parent.is_active)
                    session_a.rollback()
                    worker_state['post_gp_active'] = get_game_platform(
                        gp.id, session=session_a
                    ).is_active
                    worker_state['gp_audit_actions'] = [
                        a.action for a in self._get_gp_audits(gp.id, session=session_a)
                    ]
                except BaseException as exc:
                    worker_state.setdefault('exc', exc)
                finally:
                    if session_a.in_transaction():
                        session_a.rollback()
                    session_a.close()

        worker = threading.Thread(target=_worker)
        # Main thread exclusively creates, owns, commits/rolls back, and closes Session B.
        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            worker.start()
            self.assertTrue(parent_loaded_ready.wait(timeout=3.0))
            self.assertTrue(worker_state.get('initial_parent_active'))

            competing_pid = session_b.execute(text("SELECT pg_backend_pid();")).scalar_one()
            caller_pid = worker_state['caller_pid']
            self.assertIsInstance(caller_pid, int)
            self.assertNotEqual(caller_pid, competing_pid)

            # Session B deactivates the parent, flushes, and keeps its transaction open.
            if target_kind == 'game':
                set_game_active(game.id, False, actor_user_id=actor.id, session=session_b)
            else:
                set_platform_active(
                    platform.id, False, actor_user_id=actor.id, session=session_b
                )

            parent_deactivated_ready.set()
            self.assertTrue(activation_started.wait(timeout=3.0))
            self._wait_until_blocked_by(
                blocked_pid=int(caller_pid),
                blocking_pid=int(competing_pid),
            )
            self.assertTrue(worker.is_alive())

            session_b.commit()
            worker.join(timeout=5.0)
            self.assertFalse(worker.is_alive())

            self.assertIsInstance(worker_state.get('exc'), GamePlatformConflictError)
            self.assertIs(worker_state.get('refreshed_parent_active'), False)
            self.assertIs(worker_state.get('post_gp_active'), False)
            self.assertEqual(
                worker_state.get('gp_audit_actions'),
                ['catalogue.game_platform_created'],
            )
        finally:
            parent_deactivated_ready.set()
            if worker.is_alive():
                if session_b.in_transaction():
                    session_b.rollback()
                worker.join(timeout=2.0)
            elif session_b.in_transaction():
                session_b.rollback()
            session_b.close()
            self._cleanup_committed_gp_graph(
                gp_ids=(gp.id,),
                game_ids=(game.id,),
                platform_ids=(platform.id,),
            )

    def test_postgres_concurrency_a_parent_game_deactivation_blocks_activation(self):
        self._verify_parent_deactivation_blocks_activation(target_kind='game')

    def test_postgres_concurrency_b_parent_platform_deactivation_blocks_activation(self):
        self._verify_parent_deactivation_blocks_activation(target_kind='platform')

    def test_postgres_concurrency_c_activation_succeeds_when_both_parents_active(self):
        self._require_postgres_disposable_or_test()
        suffix = uuid.uuid4().hex[:8]
        setup_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            actor = self._create_actor(f'pg_conc_c_{suffix}', session=setup_session)
            game = create_game(
                f'PG TestC Game {suffix}',
                f'pg-testc-game-{suffix}',
                actor_user_id=actor.id,
                session=setup_session,
            )
            platform = create_platform(
                f'PG TestC Plat {suffix}',
                f'pg-testc-plat-{suffix}',
                actor_user_id=actor.id,
                session=setup_session,
            )
            gp = create_game_platform(
                game.id,
                platform.id,
                is_active=False,
                actor_user_id=actor.id,
                session=setup_session,
            )
            setup_session.commit()
        finally:
            setup_session.close()

        act_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            activated = set_game_platform_active(
                gp.id,
                True,
                actor_user_id=actor.id,
                session=act_session,
            )
            self.assertTrue(activated.is_active)
            act_session.commit()

            self.assertTrue(get_game_platform(gp.id, session=act_session).is_active)
            audits = self._get_gp_audits(gp.id, session=act_session)
            self.assertEqual(
                [a.action for a in audits],
                ['catalogue.game_platform_created', 'catalogue.game_platform_activated'],
            )
            self.assertEqual(audits[1].actor_user_id, actor.id)
            self.assertEqual(audits[1].old_values, {'is_active': False})
            self.assertEqual(audits[1].new_values, {'is_active': True})
        finally:
            if act_session.in_transaction():
                act_session.rollback()
            act_session.close()
            self._cleanup_committed_gp_graph(
                gp_ids=(gp.id,),
                game_ids=(game.id,),
                platform_ids=(platform.id,),
            )

    def test_postgres_concurrency_d_already_loaded_gp_state_refreshed(self):
        self._require_postgres_disposable_or_test()
        suffix = uuid.uuid4().hex[:8]
        setup_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            game = create_game(
                f'PG TestD Game {suffix}',
                f'pg-testd-game-{suffix}',
                session=setup_session,
            )
            platform = create_platform(
                f'PG TestD Plat {suffix}',
                f'pg-testd-plat-{suffix}',
                session=setup_session,
            )
            gp = create_game_platform(
                game.id,
                platform.id,
                display_order=1,
                is_active=False,
                session=setup_session,
            )
            setup_session.commit()
        finally:
            setup_session.close()

        stale_session = Session(bind=self._real_engine, expire_on_commit=False)
        other_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            # Session A loads stale GamePlatform into identity map before Session B modifies it.
            stale_gp = stale_session.execute(
                select(GamePlatform).where(GamePlatform.id == gp.id)
            ).scalar_one()
            self.assertEqual(stale_gp.display_order, 1)
            self.assertFalse(stale_gp.is_active)
            self.assertEqual(stale_gp.current_config_version, 0)
            self.assertEqual(stale_gp.draft_revision, 1)
            self.assertIsNone(stale_gp.published_revision)

            # Session B updates display_order -> 9 and commits, then activates GP and commits.
            update_game_platform(gp.id, display_order=9, session=other_session)
            other_session.commit()
            set_game_platform_active(gp.id, True, session=other_session)
            other_session.commit()

            # Session A sets display_order=1; populate_existing=True refreshes stale_gp
            # so 9 -> 1 is detected as a real update (not skipped as a false no-op),
            # while caller-owned transaction stays open/uncommitted and unrelated fields match.
            updated = update_game_platform(gp.id, display_order=1, session=stale_session)
            self.assertTrue(stale_session.in_transaction())
            self.assertEqual(updated.display_order, 1)
            self.assertTrue(stale_gp.is_active)
            self.assertTrue(updated.is_active)
            self.assertEqual(updated.current_config_version, 0)
            self.assertEqual(updated.draft_revision, 1)
            self.assertIsNone(updated.published_revision)
            stale_session.commit()

            self.assertEqual(get_game_platform(gp.id, session=other_session).display_order, 1)
            audits = self._get_gp_audits(gp.id, session=other_session)
            self.assertCountEqual(
                [a.action for a in audits],
                [
                    'catalogue.game_platform_created',
                    'catalogue.game_platform_updated',
                    'catalogue.game_platform_activated',
                    'catalogue.game_platform_updated',
                ],
            )
            update_audits = [
                (a.old_values, a.new_values)
                for a in audits
                if a.action == 'catalogue.game_platform_updated'
            ]
            self.assertCountEqual(
                update_audits,
                [
                    ({'display_order': 1}, {'display_order': 9}),
                    ({'display_order': 9}, {'display_order': 1}),
                ],
            )
        finally:
            if stale_session.in_transaction():
                stale_session.rollback()
            if other_session.in_transaction():
                other_session.rollback()
            stale_session.close()
            other_session.close()
            self._cleanup_committed_gp_graph(
                gp_ids=(gp.id,),
                game_ids=(game.id,),
                platform_ids=(platform.id,),
            )

    def test_postgres_concurrency_e_runtime_lock_ordering(self):
        self._require_postgres_disposable_or_test()
        suffix = uuid.uuid4().hex[:8]
        setup_session = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            game = create_game(
                f'PG TestE Game {suffix}',
                f'pg-teste-game-{suffix}',
                session=setup_session,
            )
            platform = create_platform(
                f'PG TestE Plat {suffix}',
                f'pg-teste-plat-{suffix}',
                session=setup_session,
            )
            gp = create_game_platform(
                game.id,
                platform.id,
                display_order=1,
                is_active=True,
                session=setup_session,
            )
            setup_session.commit()
        finally:
            setup_session.close()

        # Verify runtime SQL `SELECT ... FOR UPDATE` execution order together with
        # cumulative relation-level `RowShareLock` acquisitions observed in `pg_locks`.
        # Note: PostgreSQL relation-level `RowShareLock` entries demonstrate table-level
        # lock acquisition order across statements; uncontended row-level tuple locks are
        # stored in tuple headers rather than persistent `pg_locks` rows, while row-level
        # blocking contention on target parent rows is tested directly in Tests A and B.
        with self._real_engine.connect() as lock_conn:
            lock_pid = lock_conn.execute(text("SELECT pg_backend_pid();")).scalar_one()
            lock_conn.commit()
            lock_session = Session(bind=lock_conn, expire_on_commit=False)
            sql_for_update_order: list[str] = []
            relation_lock_progression: list[set[str]] = []

            def _capture_runtime_sql_order(_conn, _cursor, statement, _parameters, _context, _executemany):
                upper_sql = statement.upper()
                if 'FOR UPDATE' in upper_sql and 'SELECT ' in upper_sql:
                    match = re.search(
                        r'\bFROM\s+(games|platforms|game_platforms)\b',
                        statement,
                        re.IGNORECASE,
                    )
                    if match is not None:
                        sql_for_update_order.append(match.group(1).lower())

            def _capture_relation_locks(_conn, _cursor, statement, _parameters, _context, _executemany):
                upper_sql = statement.upper()
                if 'FOR UPDATE' in upper_sql and 'SELECT ' in upper_sql:
                    with self._real_engine.connect() as observer:
                        held_relations = {
                            row[0]
                            for row in observer.execute(
                                text(
                                    "SELECT DISTINCT c.relname "
                                    "FROM pg_locks l "
                                    "JOIN pg_class c ON c.oid = l.relation "
                                    "WHERE l.pid = :pid "
                                    "AND l.locktype = 'relation' "
                                    "AND l.mode = 'RowShareLock' "
                                    "AND c.relname IN ('games', 'platforms', 'game_platforms');"
                                ),
                                {'pid': lock_pid},
                            ).fetchall()
                        }
                    relation_lock_progression.append(held_relations)

            event.listen(self._real_engine, 'before_cursor_execute', _capture_runtime_sql_order)
            event.listen(self._real_engine, 'after_cursor_execute', _capture_relation_locks)
            try:
                sql_for_update_order.clear()
                relation_lock_progression.clear()
                update_game_platform(gp.id, display_order=5, session=lock_session)
                self.assertEqual(sql_for_update_order, ['games', 'game_platforms'])
                self.assertEqual(
                    relation_lock_progression,
                    [{'games'}, {'games', 'game_platforms'}],
                )
                lock_session.commit()

                sql_for_update_order.clear()
                relation_lock_progression.clear()
                set_game_platform_active(gp.id, False, session=lock_session)
                self.assertEqual(sql_for_update_order, ['games', 'game_platforms'])
                self.assertEqual(
                    relation_lock_progression,
                    [{'games'}, {'games', 'game_platforms'}],
                )
                lock_session.commit()

                sql_for_update_order.clear()
                relation_lock_progression.clear()
                set_game_platform_active(gp.id, True, session=lock_session)
                self.assertEqual(
                    sql_for_update_order,
                    ['games', 'platforms', 'game_platforms'],
                )
                self.assertEqual(
                    relation_lock_progression,
                    [
                        {'games'},
                        {'games', 'platforms'},
                        {'games', 'platforms', 'game_platforms'},
                    ],
                )
                lock_session.commit()

                sql_for_update_order.clear()
                relation_lock_progression.clear()
                delete_game_platform(gp.id, session=lock_session)
                self.assertEqual(sql_for_update_order, ['games', 'game_platforms'])
                self.assertEqual(
                    relation_lock_progression,
                    [{'games'}, {'games', 'game_platforms'}],
                )
                lock_session.commit()
            finally:
                event.remove(self._real_engine, 'before_cursor_execute', _capture_runtime_sql_order)
                event.remove(self._real_engine, 'after_cursor_execute', _capture_relation_locks)
                if lock_session.in_transaction():
                    lock_session.rollback()
                lock_session.close()
        self._cleanup_committed_gp_graph(
            gp_ids=(gp.id,),
            game_ids=(game.id,),
            platform_ids=(platform.id,),
        )


if __name__ == '__main__':
    unittest.main(verbosity=2)
