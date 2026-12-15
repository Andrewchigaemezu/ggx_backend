"""
Focused tests for GGX Phase 3C Increment 1 catalogue read-service additions:
- `list_game_platform_config_versions()` (lightweight summary DTOs, pagination, ordering, isolation)
- `list_game_platforms(..., require_active_parents=...)` SQL parent-activity filtering
- `get_game(..., active_only=...)`, `get_platform(..., active_only=...)`,
  and `get_game_platform(..., public_only=...)` safeguards

Database safety policy:
- Runs on isolated in-memory SQLite when `TEST_DATABASE_URL` is unset.
- When `TEST_DATABASE_URL` is set, permits ONLY approved disposable PostgreSQL
  databases (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) verified at Alembic
  revision `d8b4e2a19f03`. Protected databases (`ggx_dev`, `ggx_test`, `postgres`,
  `template0`, `template1`) are strictly rejected before engine initialization.
"""
from dataclasses import FrozenInstanceError
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import event, select, text, update
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401
from app.models import FieldType, Game, GameListingField, GamePlatform, Platform
from app.services.catalogue import (
    GameNotFoundError,
    GamePlatformConfigVersionListResult,
    GamePlatformConfigVersionSummary,
    GamePlatformNotFoundError,
    GamePlatformValidationError,
    GameValidationError,
    PlatformNotFoundError,
    PlatformValidationError,
    SchemaResolverValidationError,
    create_game,
    create_game_listing_field,
    create_game_platform,
    create_platform,
    get_game,
    get_game_platform,
    get_platform,
    list_game_platform_config_versions,
    list_game_platforms,
    publish_game_platform_config,
    set_game_active,
    set_game_platform_active,
    set_platform_active,
)

EXPECTED_CATALOGUE_MIGRATION_REVISION = 'd8b4e2a19f03'
_PROTECTED_PG_DATABASES = frozenset({
    'ggx_dev',
    'ggx_test',
    'postgres',
    'template0',
    'template1',
})
_ALLOWED_DISPOSABLE_PREFIXES = ('ggx_cat_', 'ggx_disposable_', 'ggx_models_')


def _normalize_postgres_url(raw_url: str) -> str:
    if raw_url.startswith('postgres://'):
        return raw_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if raw_url.startswith('postgresql://') and not raw_url.startswith('postgresql+psycopg://'):
        return raw_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    return raw_url


def _assert_disposable_pg_database(db_name: str, *, context: str) -> None:
    normalized = (db_name or '').strip()
    if normalized in _PROTECTED_PG_DATABASES:
        raise RuntimeError(
            f"SAFETY ERROR ({context}): Protected database '{normalized}' is prohibited."
        )
    if not normalized.startswith(_ALLOWED_DISPOSABLE_PREFIXES):
        raise RuntimeError(
            f"SAFETY ERROR ({context}): PostgreSQL database '{normalized}' is not an "
            "approved disposable database."
        )


def _require_postgres_disposable() -> str:
    raw_url = (os.getenv('TEST_DATABASE_URL') or '').strip()
    dev_db_url = (os.getenv('DATABASE_URL') or '').strip()
    if not raw_url:
        raise RuntimeError("TEST_DATABASE_URL must be set for PostgreSQL execution.")
    if dev_db_url and raw_url == dev_db_url:
        raise RuntimeError("SAFETY ERROR: TEST_DATABASE_URL must not match DATABASE_URL.")
    parsed = urlparse(raw_url)
    if not parsed.scheme.startswith('postgresql') and not parsed.scheme.startswith('postgres'):
        raise RuntimeError(f"SAFETY ERROR: Invalid scheme '{parsed.scheme}'.")
    target_db = parsed.path.lstrip('/')
    _assert_disposable_pg_database(target_db, context='TEST_DATABASE_URL')
    return _normalize_postgres_url(raw_url)


class BaseCatalogueReadAdditionsTestCase(unittest.TestCase):
    """Dual SQLite / disposable PostgreSQL isolated test harness."""

    app = None
    _real_engine = None
    is_postgresql = False

    @classmethod
    def setUpClass(cls):
        test_db_url = os.getenv('TEST_DATABASE_URL')
        if test_db_url and test_db_url.strip():
            db_uri = _require_postgres_disposable()
            cls.is_postgresql = True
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
                    _assert_disposable_pg_database(
                        current_db,
                        context='SELECT current_database()',
                    )
                    rev = conn.execute(
                        text("SELECT version_num FROM alembic_version;")
                    ).scalar_one_or_none()
                    if rev != EXPECTED_CATALOGUE_MIGRATION_REVISION:
                        raise RuntimeError(
                            f"{current_db} Alembic revision is '{rev}', expected "
                            f"'{EXPECTED_CATALOGUE_MIGRATION_REVISION}'."
                        )
            else:
                @event.listens_for(cls._real_engine, 'connect')
                def _setup_sqlite(dbapi_connection, _connection_record):
                    dbapi_connection.isolation_level = None
                    cursor = dbapi_connection.cursor()
                    cursor.execute("PRAGMA foreign_keys=ON")
                    cursor.close()
                    dbapi_connection.create_function(
                        'split_part',
                        3,
                        lambda s, d, i: (
                            None
                            if s is None
                            else (s.split(d)[int(i) - 1] if 0 <= int(i) - 1 < len(s.split(d)) else "")
                        ),
                    )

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
            if (
                (bind is bound_connection or bind is None)
                and 'join_transaction_mode' not in kwargs
            ):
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


class TestConfigVersionHistoryListing(BaseCatalogueReadAdditionsTestCase):
    """Tests for `list_game_platform_config_versions()`."""

    def test_empty_single_multiple_descending_pagination_and_isolation(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'Hist G {tag}', f'hist-g-{tag}', session=self.session)
        p1 = create_platform(f'Hist P1 {tag}', f'hist-p1-{tag}', session=self.session)
        p2 = create_platform(f'Hist P2 {tag}', f'hist-p2-{tag}', session=self.session)
        gp1 = create_game_platform(game.id, p1.id, session=self.session)
        gp2 = create_game_platform(game.id, p2.id, session=self.session)

        # Validation & not-found checks
        with self.assertRaises(SchemaResolverValidationError):
            list_game_platform_config_versions('bad-uuid', session=self.session)
        for bad_page in (0, -1, True, '1'):
            with self.assertRaises(SchemaResolverValidationError):
                list_game_platform_config_versions(gp1.id, page=bad_page, session=self.session)  # type: ignore[arg-type]
        for bad_per_page in (0, -1, 101, False, '20'):
            with self.assertRaises(SchemaResolverValidationError):
                list_game_platform_config_versions(gp1.id, per_page=bad_per_page, session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GamePlatformNotFoundError):
            list_game_platform_config_versions(uuid.uuid4(), session=self.session)

        # Empty version history
        empty_res = list_game_platform_config_versions(gp1.id, session=self.session)
        self.assertIsInstance(empty_res, GamePlatformConfigVersionListResult)
        self.assertEqual(empty_res.items, ())
        self.assertEqual(empty_res.total, 0)
        self.assertEqual(empty_res.page, 1)
        self.assertEqual(empty_res.per_page, 20)
        self.assertEqual(empty_res.total_pages, 0)

        # Create common field -> publish v1 on BOTH gp1 and gp2
        create_game_listing_field(game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        self.session.flush()
        pub_gp1_v1 = publish_game_platform_config(gp1.id, session=self.session)
        publish_game_platform_config(gp2.id, session=self.session)

        # Single version on gp1 (no cross-GP leakage from gp2)
        one_res = list_game_platform_config_versions(gp1.id, session=self.session)
        self.assertEqual(one_res.total, 1)
        self.assertEqual(one_res.total_pages, 1)
        self.assertEqual(len(one_res.items), 1)
        summary = one_res.items[0]
        self.assertIsInstance(summary, GamePlatformConfigVersionSummary)
        self.assertFalse(hasattr(summary, 'schema_snapshot'))
        with self.assertRaises(FrozenInstanceError):
            summary.version_number = 99  # type: ignore[misc]
        self.assertEqual(summary.id, pub_gp1_v1.config_version_id)
        self.assertEqual(summary.game_platform_id, gp1.id)
        self.assertEqual(summary.version_number, 1)
        self.assertEqual(summary.draft_revision_at_publish, pub_gp1_v1.draft_revision)
        self.assertEqual(summary.schema_hash, pub_gp1_v1.schema_hash)
        self.assertIsNotNone(summary.created_at)
        self.assertIsNone(summary.created_by)

        # Add v2 & v3 exclusively on gp1
        create_game_listing_field(game.id, 'server', 'Server', FieldType.TEXT, game_platform_id=gp1.id, session=self.session)
        publish_game_platform_config(gp1.id, session=self.session)
        create_game_listing_field(game.id, 'rank', 'Rank', FieldType.TEXT, game_platform_id=gp1.id, session=self.session)
        publish_game_platform_config(gp1.id, session=self.session)

        # Capture executed SQL to prove schema_snapshot is NOT fetched & no FOR UPDATE is used
        executed_sql: list[str] = []

        def _capture_sql(conn, cursor, statement, parameters, context, executemany):
            executed_sql.append(statement.lower())

        event.listen(self.connection, 'before_cursor_execute', _capture_sql)
        self.addCleanup(event.remove, self.connection, 'before_cursor_execute', _capture_sql)

        # Page 1 (per_page=2) -> [3, 2]
        page1 = list_game_platform_config_versions(gp1.id, page=1, per_page=2, session=self.session)
        self.assertEqual([i.version_number for i in page1.items], [3, 2])
        self.assertEqual(page1.total, 3)
        self.assertEqual(page1.page, 1)
        self.assertEqual(page1.per_page, 2)
        self.assertEqual(page1.total_pages, 2)

        # Page 2 (per_page=2) -> [1]
        page2 = list_game_platform_config_versions(gp1.id, page=2, per_page=2, session=self.session)
        self.assertEqual([i.version_number for i in page2.items], [1])
        self.assertEqual(page2.total, 3)

        # Page 3 (beyond end) -> []
        page3 = list_game_platform_config_versions(gp1.id, page=3, per_page=2, session=self.session)
        self.assertEqual(page3.items, ())
        self.assertEqual(page3.total, 3)

        # gp2 still sees only its own version v1
        gp2_hist = list_game_platform_config_versions(gp2.id, session=self.session)
        self.assertEqual([i.version_number for i in gp2_hist.items], [1])
        self.assertEqual(gp2_hist.total, 1)

        for stmt in executed_sql:
            self.assertNotIn('schema_snapshot', stmt)
            self.assertNotIn('for update', stmt)

    def test_caller_session_ownership_and_standalone_lifecycle(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'Own G {tag}', f'own-g-{tag}', session=self.session)
        plat = create_platform(f'Own P {tag}', f'own-p-{tag}', session=self.session)
        gp = create_game_platform(game.id, plat.id, session=self.session)
        create_game_listing_field(game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        publish_game_platform_config(gp.id, session=self.session)
        self.session.commit()

        # Caller-owned Session with pending object: no autoflush, commit, rollback, close, begin_nested
        caller = Session(bind=self.connection, join_transaction_mode='create_savepoint')
        self.addCleanup(caller.close)
        pending_game = Game(name=f'Pending {tag}', slug=f'pend-{tag}')
        caller.add(pending_game)

        with (
            patch.object(caller, 'flush', side_effect=AssertionError("flush forbidden")),
            patch.object(caller, 'commit', side_effect=AssertionError("commit forbidden")),
            patch.object(caller, 'rollback', side_effect=AssertionError("rollback forbidden")),
            patch.object(caller, 'close', side_effect=AssertionError("close forbidden")),
            patch.object(caller, 'begin_nested', side_effect=AssertionError("begin_nested forbidden")),
        ):
            res = list_game_platform_config_versions(gp.id, session=caller)
        self.assertEqual(res.total, 1)
        self.assertIn(pending_game, caller.new)

        # Standalone session closes cleanly
        orig_close = Session.close
        closed: list[Session] = []

        def _spy_close(s):
            closed.append(s)
            return orig_close(s)

        with patch.object(Session, 'close', _spy_close):
            standalone_res = list_game_platform_config_versions(gp.id)
        self.assertEqual(standalone_res.total, 1)
        self.assertEqual(len(closed), 1)


class TestPublicCatalogueReadSafeguards(BaseCatalogueReadAdditionsTestCase):
    """Tests for `require_active_parents` and public single-item safeguards."""

    def test_list_game_platforms_require_active_parents_and_defaults(self):
        tag = uuid.uuid4().hex[:8]
        active_game = create_game(f'ActG {tag}', f'actg-{tag}', session=self.session)
        inactive_game = create_game(f'InactG {tag}', f'inactg-{tag}', session=self.session)
        active_plat = create_platform(f'ActP {tag}', f'actp-{tag}', session=self.session)
        inactive_plat = create_platform(f'InactP {tag}', f'inactp-{tag}', session=self.session)

        # Unpublished active association with active parents
        p_unpub = create_platform(f'UnpubP {tag}', f'unpubp-{tag}', session=self.session)
        gp_unpub = create_game_platform(active_game.id, p_unpub.id, display_order=4, session=self.session)

        gp_ok = create_game_platform(active_game.id, active_plat.id, display_order=1, session=self.session)
        gp_inact_assoc = create_game_platform(active_game.id, create_platform(f'SubP {tag}', f'subp-{tag}', session=self.session).id, display_order=2, session=self.session)
        gp_inact_game = create_game_platform(inactive_game.id, active_plat.id, display_order=3, session=self.session)
        gp_inact_plat = create_game_platform(active_game.id, inactive_plat.id, display_order=5, session=self.session)

        # Add valid common fields so published GP creation passes, then publish all except gp_unpub.
        create_game_listing_field(active_game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        create_game_listing_field(inactive_game.id, 'ign2', 'IGN2', FieldType.TEXT, session=self.session)
        self.session.flush()
        for gp in (gp_ok, gp_inact_assoc, gp_inact_game, gp_inact_plat):
            publish_game_platform_config(gp.id, session=self.session)

        # Deactivate one association, one parent Game, and one parent Platform.
        set_game_platform_active(gp_inact_assoc.id, False, session=self.session)
        set_game_active(inactive_game.id, False, session=self.session)
        set_platform_active(inactive_plat.id, False, session=self.session)
        self.session.flush()

        # Invalid type validation
        with self.assertRaises(GamePlatformValidationError):
            list_game_platforms(require_active_parents='true', session=self.session)  # type: ignore[arg-type]

        # Default behavior (require_active_parents=False): active gp_inact_game & gp_inact_plat still appear
        default_res = list_game_platforms(
            is_active=True,
            has_published=True,
            search=tag,
            session=self.session,
        )
        self.assertEqual(
            {item.id for item in default_res.items},
            {gp_ok.id, gp_inact_game.id, gp_inact_plat.id},
        )
        self.assertEqual(default_res.total, 3)

        # Public filtering with require_active_parents=True and has_published=True
        pub_res = list_game_platforms(
            has_published=True,
            require_active_parents=True,
            search=tag,
            session=self.session,
        )
        self.assertEqual([item.id for item in pub_res.items], [gp_ok.id])
        self.assertEqual(pub_res.total, 1)
        self.assertEqual(pub_res.total_pages, 1)

        # require_active_parents=True without has_published=True includes unpublished gp_unpub,
        # while still excluding gp_inact_assoc, gp_inact_game, gp_inact_plat.
        active_only_res = list_game_platforms(
            require_active_parents=True,
            search=tag,
            session=self.session,
        )
        self.assertEqual(
            {item.id for item in active_only_res.items},
            {gp_ok.id, gp_unpub.id},
        )
        self.assertEqual(active_only_res.total, 2)

    def test_single_item_public_read_safeguards_and_admin_defaults(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'SG {tag}', f'sg-{tag}', session=self.session)
        inact_game = create_game(f'InactSG {tag}', f'inactsg-{tag}', session=self.session)
        plat = create_platform(f'SP {tag}', f'sp-{tag}', session=self.session)
        inact_plat = create_platform(f'InactSP {tag}', f'inactsp-{tag}', session=self.session)

        gp_ok = create_game_platform(game.id, plat.id, session=self.session)
        gp_unpub = create_game_platform(game.id, create_platform(f'SP2 {tag}', f'sp2-{tag}', session=self.session).id, session=self.session)
        gp_inact_assoc = create_game_platform(game.id, create_platform(f'SP3 {tag}', f'sp3-{tag}', session=self.session).id, session=self.session)
        gp_inact_g = create_game_platform(inact_game.id, plat.id, session=self.session)
        gp_inact_p = create_game_platform(game.id, inact_plat.id, session=self.session)

        create_game_listing_field(game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        create_game_listing_field(inact_game.id, 'ign2', 'IGN2', FieldType.TEXT, session=self.session)
        self.session.flush()
        for gp in (gp_ok, gp_inact_assoc, gp_inact_g, gp_inact_p):
            publish_game_platform_config(gp.id, session=self.session)

        set_game_platform_active(gp_inact_assoc.id, False, session=self.session)
        set_game_active(inact_game.id, False, session=self.session)
        set_platform_active(inact_plat.id, False, session=self.session)
        self.session.flush()

        # Type validation
        with self.assertRaises(GameValidationError):
            get_game(game.id, active_only='yes', session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(PlatformValidationError):
            get_platform(plat.id, active_only=1, session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GamePlatformValidationError):
            get_game_platform(gp_ok.id, public_only='true', session=self.session)  # type: ignore[arg-type]

        # Active records succeed in both modes
        self.assertEqual(get_game(game.id, active_only=True, session=self.session).id, game.id)
        self.assertEqual(get_platform(plat.id, active_only=True, session=self.session).id, plat.id)
        self.assertEqual(get_game_platform(gp_ok.id, public_only=True, session=self.session).id, gp_ok.id)

        # Inactive Game & Platform still readable via default/admin calls, blocked via active_only=True
        self.assertFalse(get_game(inact_game.id, session=self.session).is_active)
        with self.assertRaises(GameNotFoundError):
            get_game(inact_game.id, active_only=True, session=self.session)

        self.assertFalse(get_platform(inact_plat.id, session=self.session).is_active)
        with self.assertRaises(PlatformNotFoundError):
            get_platform(inact_plat.id, active_only=True, session=self.session)

        # All 4 disallowed GamePlatform states still readable via default/admin calls,
        # but raise GamePlatformNotFoundError when public_only=True.
        for blocked_gp in (gp_inact_assoc, gp_unpub, gp_inact_g, gp_inact_p):
            self.assertEqual(get_game_platform(blocked_gp.id, session=self.session).id, blocked_gp.id)
            with self.assertRaises(GamePlatformNotFoundError):
                get_game_platform(blocked_gp.id, public_only=True, session=self.session)

    def test_consistent_publication_filter_uses_current_config_version(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'PubC {tag}', f'pubc-{tag}', session=self.session)
        p_pub = create_platform(f'PCPub {tag}', f'pcpub-{tag}', session=self.session)
        p_unpub = create_platform(f'PCUnp {tag}', f'pcunp-{tag}', session=self.session)
        p_inconsistent = create_platform(f'PCInc {tag}', f'pcinc-{tag}', session=self.session)

        gp_pub = create_game_platform(game.id, p_pub.id, display_order=1, session=self.session)
        gp_unpub = create_game_platform(game.id, p_unpub.id, display_order=2, session=self.session)
        gp_inconsistent = create_game_platform(
            game.id, p_inconsistent.id, display_order=3, session=self.session
        )

        create_game_listing_field(game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        self.session.flush()
        publish_game_platform_config(gp_pub.id, session=self.session)

        # Simulate inconsistent row: published_revision != None while current_config_version == 0.
        self.session.execute(
            update(GamePlatform)
            .where(GamePlatform.id == gp_inconsistent.id)
            .values(published_revision=1, current_config_version=0)
        )
        self.session.expire_all()

        # 1 & 2 & 3 & 4: has_published=True and public_only=True match identically on current_config_version > 0.
        pub_list = list_game_platforms(
            has_published=True,
            require_active_parents=True,
            search=tag,
            session=self.session,
        )
        self.assertEqual([item.id for item in pub_list.items], [gp_pub.id])
        self.assertEqual(pub_list.total, 1)

        # Admin unfiltered has_published=True also includes only current_config_version > 0.
        admin_pub_list = list_game_platforms(
            has_published=True,
            search=tag,
            session=self.session,
        )
        self.assertEqual([item.id for item in admin_pub_list.items], [gp_pub.id])

        # has_published=False includes both gp_unpub and gp_inconsistent (both current_config_version == 0).
        unpub_list = list_game_platforms(
            has_published=False,
            search=tag,
            session=self.session,
        )
        self.assertEqual(
            {item.id for item in unpub_list.items},
            {gp_unpub.id, gp_inconsistent.id},
        )
        self.assertEqual(unpub_list.total, 2)

        # Single-item public read exposes gp_pub, hides gp_unpub and gp_inconsistent.
        self.assertEqual(get_game_platform(gp_pub.id, public_only=True, session=self.session).id, gp_pub.id)
        with self.assertRaises(GamePlatformNotFoundError):
            get_game_platform(gp_unpub.id, public_only=True, session=self.session)
        with self.assertRaises(GamePlatformNotFoundError):
            get_game_platform(gp_inconsistent.id, public_only=True, session=self.session)

        # 5: Default administrative list and get remain unaffected and expose all 3 records.
        all_list = list_game_platforms(search=tag, session=self.session)
        self.assertEqual(
            {item.id for item in all_list.items},
            {gp_pub.id, gp_unpub.id, gp_inconsistent.id},
        )
        inc_admin = get_game_platform(gp_inconsistent.id, session=self.session)
        self.assertEqual(inc_admin.published_revision, 1)
        self.assertEqual(inc_admin.current_config_version, 0)


if __name__ == '__main__':
    unittest.main()
