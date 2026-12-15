"""
Unit, validation, audit, transaction-ownership, and PostgreSQL concurrency tests
for GGX Phase 3A Game Platform Field Override Management Service
(`app/services/catalogue/field_override_service.py`).

Database safety policy:
- When `TEST_DATABASE_URL` is unset, runs on isolated in-memory SQLite with
  `PRAGMA foreign_keys=ON` and outer-transaction/savepoint rollback.
- When `TEST_DATABASE_URL` is set, ONLY explicitly approved disposable
  PostgreSQL databases (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) are
  permitted. Protected databases (`ggx_dev`, `ggx_test`, `postgres`, `template0`,
  `template1`) are strictly rejected before any engine creation.
"""
from dataclasses import FrozenInstanceError
from datetime import date, datetime, timezone
from decimal import Decimal
import os
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import delete, event, inspect, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401
from app.models import (
    AuditLog,
    FieldScope,
    FieldType,
    Game,
    GameListingField,
    GamePlatform,
    GamePlatformFieldOverride,
    Platform,
    User,
)
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    authorize_first_publication,
)
from app.services.audit_logging import AuditLoggingValidationError
from app.services.catalogue import (
    GameListingFieldNotFoundError,
    GamePlatformFieldOverrideConflictError,
    GamePlatformFieldOverrideDependencyError,
    GamePlatformFieldOverrideListResult,
    GamePlatformFieldOverrideNotFoundError,
    GamePlatformFieldOverridePersistenceError,
    GamePlatformFieldOverrideServiceError,
    GamePlatformFieldOverrideSnapshot,
    GamePlatformFieldOverrideValidationError,
    GamePlatformNotFoundError,
    create_game,
    create_game_listing_field,
    create_game_platform,
    create_game_platform_field_override,
    create_platform,
    delete_game_platform_field_override,
    get_game_platform_field_override,
    list_game_platform_field_overrides,
    update_game_listing_field,
    update_game_platform_field_override,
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


class BaseFieldOverrideServiceTestCase(unittest.TestCase):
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

    def _new_caller_session(self) -> Session:
        caller = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        self.addCleanup(caller.close)
        return caller

    def _seed_catalogue_context(self):
        suffix = uuid.uuid4().hex[:8]
        game = create_game(f'Test Game {suffix}', f'game-{suffix}', session=self.session)
        plat_a = create_platform(f'Platform A {suffix}', f'plat-a-{suffix}', session=self.session)
        plat_b = create_platform(f'Platform B {suffix}', f'plat-b-{suffix}', session=self.session)
        gp_a = create_game_platform(game.id, plat_a.id, session=self.session)
        gp_b = create_game_platform(game.id, plat_b.id, session=self.session)
        text_field = create_game_listing_field(
            game.id,
            f'ign_{suffix}',
            'In-Game Name',
            FieldType.TEXT,
            help_text='Default IGN help',
            placeholder='Enter IGN',
            min_length=2,
            max_length=20,
            session=self.session,
        )
        self.session.flush()
        return game, gp_a, gp_b, text_field


class TestFieldOverrideServiceCRUDAndValidation(BaseFieldOverrideServiceTestCase):
    def test_create_get_update_delete_lifecycle_and_audit_logging(self):
        game, gp_a, gp_b, text_field = self._seed_catalogue_context()
        rev_before_a = self.session.get(GamePlatform, gp_a.id).draft_revision
        rev_before_b = self.session.get(GamePlatform, gp_b.id).draft_revision

        created = create_game_platform_field_override(
            gp_a.id,
            text_field.id,
            label_override='  PSN Online ID  ',
            help_text_override='  Enter PSN handle  ',
            placeholder_override='  psn_handle  ',
            is_required_override=True,
            is_active_override=False,
            display_order_override=5,
            min_length_override=4,
            max_length_override=16,
            regex_pattern_override=r'^[a-zA-Z0-9_-]+$',
            session=self.session,
        )
        self.assertIsInstance(created, GamePlatformFieldOverrideSnapshot)
        with self.assertRaises(FrozenInstanceError):
            created.label_override = 'mutated'  # type: ignore[misc]

        self.assertEqual(created.game_id, game.id)
        self.assertEqual(created.game_platform_id, gp_a.id)
        self.assertEqual(created.field_id, text_field.id)
        self.assertEqual(created.parent_scope, FieldScope.GAME)
        self.assertEqual(created.label_override, 'PSN Online ID')
        self.assertEqual(created.help_text_override, 'Enter PSN handle')
        self.assertFalse(created.clear_help_text)
        self.assertEqual(created.placeholder_override, 'psn_handle')
        self.assertFalse(created.clear_placeholder)
        self.assertTrue(created.is_required_override)
        self.assertFalse(created.is_active_override)
        self.assertEqual(created.display_order_override, 5)
        self.assertEqual(created.min_length_override, 4)
        self.assertEqual(created.max_length_override, 16)
        self.assertEqual(created.regex_pattern_override, r'^[a-zA-Z0-9_-]+$')
        self.assertFalse(created.is_published)

        # Only owning GamePlatform revision increments
        self.assertEqual(self.session.get(GamePlatform, gp_a.id).draft_revision, rev_before_a + 1)
        self.assertEqual(self.session.get(GamePlatform, gp_b.id).draft_revision, rev_before_b)

        # Retrieve
        fetched = get_game_platform_field_override(created.id, session=self.session)
        self.assertEqual(fetched, created)

        # No-op update emits no audit and does not bump draft_revision
        noop = update_game_platform_field_override(
            created.id,
            label_override='PSN Online ID',
            display_order_override=5,
            session=self.session,
        )
        self.assertEqual(noop, created)
        self.assertEqual(self.session.get(GamePlatform, gp_a.id).draft_revision, rev_before_a + 1)

        # Real update: switch help_text & placeholder to clear flags, clear label back to None
        updated = update_game_platform_field_override(
            created.id,
            label_override=None,
            help_text_override=None,
            clear_help_text=True,
            placeholder_override='   ',
            clear_placeholder=True,
            min_length_override=None,
            session=self.session,
        )
        self.assertIsNone(updated.label_override)
        self.assertIsNone(updated.help_text_override)
        self.assertTrue(updated.clear_help_text)
        self.assertIsNone(updated.placeholder_override)
        self.assertTrue(updated.clear_placeholder)
        self.assertIsNone(updated.min_length_override)
        self.assertEqual(self.session.get(GamePlatform, gp_a.id).draft_revision, rev_before_a + 2)

        # Delete draft override succeeds
        delete_game_platform_field_override(created.id, session=self.session)
        self.assertEqual(self.session.get(GamePlatform, gp_a.id).draft_revision, rev_before_a + 3)
        with self.assertRaises(GamePlatformFieldOverrideNotFoundError):
            get_game_platform_field_override(created.id, session=self.session)

        audit_actions = list(
            self.session.execute(
                select(AuditLog.action)
                .where(
                    AuditLog.resource_type == 'game_platform_field_override',
                    AuditLog.resource_id == str(created.id),
                )
                .order_by(AuditLog.created_at.asc())
            ).scalars().all()
        )
        self.assertEqual(
            audit_actions,
            [
                'catalogue.game_platform_field_override_created',
                'catalogue.game_platform_field_override_updated',
                'catalogue.game_platform_field_override_deleted',
            ],
        )

    def test_all_typed_validation_overrides_across_field_types(self):
        game, gp_a, _, _ = self._seed_catalogue_context()
        num_field = create_game_listing_field(
            game.id,
            'level',
            'Level',
            FieldType.NUMBER,
            min_value=Decimal('1.0000'),
            max_value=Decimal('100.0000'),
            allow_decimal=False,
            session=self.session,
        )
        date_field = create_game_listing_field(
            game.id,
            'created_on',
            'Created Date',
            FieldType.DATE,
            min_date=date(2020, 1, 1),
            max_date=date(2026, 12, 31),
            session=self.session,
        )
        ms_field = create_game_listing_field(
            game.id,
            'badges',
            'Badges',
            FieldType.MULTI_SELECT,
            min_selections=1,
            max_selections=5,
            session=self.session,
        )
        bool_field = create_game_listing_field(
            game.id,
            'verified',
            'Verified',
            FieldType.BOOLEAN,
            session=self.session,
        )

        ov_num = create_game_platform_field_override(
            gp_a.id,
            num_field.id,
            min_value_override='5.50',
            max_value_override=Decimal('90.25'),
            allow_decimal_override=True,
            session=self.session,
        )
        self.assertEqual(ov_num.min_value_override, Decimal('5.5000'))
        self.assertEqual(ov_num.max_value_override, Decimal('90.2500'))
        self.assertTrue(ov_num.allow_decimal_override)
        # Re-updating with Decimal('5.5') produces no-op diff
        self.assertEqual(
            update_game_platform_field_override(
                ov_num.id, min_value_override=Decimal('5.5'), session=self.session
            ),
            ov_num,
        )

        ov_date = create_game_platform_field_override(
            gp_a.id,
            date_field.id,
            min_date_override=date(2022, 1, 1),
            max_date_override=date(2025, 12, 31),
            session=self.session,
        )
        self.assertEqual(ov_date.min_date_override, date(2022, 1, 1))
        self.assertEqual(ov_date.max_date_override, date(2025, 12, 31))

        ov_ms = create_game_platform_field_override(
            gp_a.id,
            ms_field.id,
            min_selections_override=2,
            max_selections_override=4,
            session=self.session,
        )
        self.assertEqual(ov_ms.min_selections_override, 2)
        self.assertEqual(ov_ms.max_selections_override, 4)

        ov_bool = create_game_platform_field_override(
            gp_a.id,
            bool_field.id,
            is_required_override=True,
            session=self.session,
        )
        self.assertTrue(ov_bool.is_required_override)

    def test_scope_ownership_uniqueness_and_validation_rejections(self):
        game, gp_a, _, text_field = self._seed_catalogue_context()
        other_game = create_game('Other Game', 'other-game', session=self.session)
        other_plat = create_platform('Switch', 'switch', session=self.session)
        other_gp = create_game_platform(other_game.id, other_plat.id, session=self.session)

        plat_field = create_game_listing_field(
            game.id,
            'platform_only',
            'Platform Only',
            FieldType.TEXT,
            game_platform_id=gp_a.id,
            session=self.session,
        )
        num_field = create_game_listing_field(
            game.id,
            'num_val',
            'Num',
            FieldType.NUMBER,
            min_value=10,
            max_value=50,
            session=self.session,
        )

        # 1. Platform-specific field rejected
        with self.assertRaises(GamePlatformFieldOverrideConflictError):
            create_game_platform_field_override(gp_a.id, plat_field.id, label_override='Bad', session=self.session)

        # 2. Cross-game GP/field rejected
        with self.assertRaises(GamePlatformFieldOverrideConflictError):
            create_game_platform_field_override(other_gp.id, text_field.id, label_override='Cross', session=self.session)

        # 3. Missing parents
        with self.assertRaises(GamePlatformNotFoundError):
            create_game_platform_field_override(uuid.uuid4(), text_field.id, session=self.session)
        with self.assertRaises(GameListingFieldNotFoundError):
            create_game_platform_field_override(gp_a.id, uuid.uuid4(), session=self.session)

        # 4. Text & clear-flag exclusivity rejections
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(gp_a.id, text_field.id, label_override='   ', session=self.session)
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(gp_a.id, text_field.id, placeholder_override='x' * 161, session=self.session)
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(gp_a.id, text_field.id, help_text_override='x' * 5001, session=self.session)
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(
                gp_a.id, text_field.id, clear_help_text=True, help_text_override='conflict', session=self.session
            )
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(
                gp_a.id, text_field.id, clear_placeholder=True, placeholder_override='conflict', session=self.session
            )

        # 5. Incompatible type and inverted effective min/max ranges
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(gp_a.id, num_field.id, min_length_override=2, session=self.session)
        # Base max_length=20, override min_length=25 -> effective min > base max
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(gp_a.id, text_field.id, min_length_override=25, session=self.session)
        # Base max_value=50, override min_value=60 -> effective min > base max
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            create_game_platform_field_override(gp_a.id, num_field.id, min_value_override=60, session=self.session)

        # 6. Update clear-exclusivity against already persisted text
        ov = create_game_platform_field_override(
            gp_a.id, text_field.id, help_text_override='Hint', placeholder_override='Place', session=self.session
        )
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            update_game_platform_field_override(ov.id, clear_help_text=True, session=self.session)
        with self.assertRaises(GamePlatformFieldOverrideValidationError):
            update_game_platform_field_override(ov.id, clear_placeholder=True, session=self.session)

        # 7. Duplicate override on same (gp_id, field_id)
        with self.assertRaises(GamePlatformFieldOverrideConflictError):
            create_game_platform_field_override(gp_a.id, text_field.id, label_override='Dup', session=self.session)

    def test_list_filtering_search_escaping_and_ordering(self):
        game, gp_a, gp_b, text_field = self._seed_catalogue_context()
        f2 = create_game_listing_field(game.id, 'alpha_key', 'Alpha Field', FieldType.TEXT, display_order=10, session=self.session)
        f3 = create_game_listing_field(game.id, 'zeta_key', 'Zeta Field', FieldType.TEXT, display_order=20, session=self.session)

        ov1 = create_game_platform_field_override(
            gp_a.id, text_field.id, label_override='100%_Match\\Key', display_order_override=5, is_active_override=False, session=self.session
        )
        ov2 = create_game_platform_field_override(
            gp_a.id, f2.id, display_order_override=None, is_required_override=True, session=self.session
        )
        ov3 = create_game_platform_field_override(
            gp_b.id, f3.id, display_order_override=1, session=self.session
        )

        # Ordering for gp_a: ov1 (display_order_override=5) before ov2 (coalesce None -> f2.display_order=10)
        res_a = list_game_platform_field_overrides(game_platform_id=gp_a.id, session=self.session)
        self.assertIsInstance(res_a, GamePlatformFieldOverrideListResult)
        self.assertEqual([item.id for item in res_a.items], [ov1.id, ov2.id])

        # Search wildcard escaping + search matching base field_key
        self.assertEqual(
            [i.id for i in list_game_platform_field_overrides(search='100%_Match\\', session=self.session).items],
            [ov1.id],
        )
        self.assertEqual(
            [i.id for i in list_game_platform_field_overrides(search='alpha_key', session=self.session).items],
            [ov2.id],
        )
        self.assertEqual(
            [i.id for i in list_game_platform_field_overrides(is_active_override=False, session=self.session).items],
            [ov1.id],
        )
        self.assertEqual(
            [i.id for i in list_game_platform_field_overrides(is_required_override=True, session=self.session).items],
            [ov2.id],
        )
        self.assertEqual(list_game_platform_field_overrides(is_published=True, session=self.session).total, 0)

    def test_published_deletion_blocked_and_caller_session_preserved(self):
        _, gp_a, _, text_field = self._seed_catalogue_context()
        ov = create_game_platform_field_override(gp_a.id, text_field.id, label_override='Pub', session=self.session)

        # Standalone/caller session checks before publish
        caller = self._new_caller_session()
        unrelated = create_game('Unrelated', 'unrelated-persist', session=caller)
        with patch(
            'app.services.catalogue.field_override_service.record_audit_event',
            side_effect=AuditLoggingValidationError("bad audit input"),
        ):
            with self.assertRaises(AuditLoggingValidationError):
                update_game_platform_field_override(ov.id, label_override='Should Revert', session=caller)
        self.assertEqual(caller.get(GamePlatformFieldOverride, ov.id).label_override, 'Pub')
        self.assertIsNotNone(caller.get(Game, unrelated.id))

        # Mark published
        ov_row = self.session.get(GamePlatformFieldOverride, ov.id)
        now = datetime.now(timezone.utc)
        with authorize_first_publication(self.session, ov_row, now):
            ov_row.first_published_at = now
            self.session.flush()

        with self.assertRaises(GamePlatformFieldOverrideDependencyError):
            delete_game_platform_field_override(ov.id, session=self.session)

        # Still allows editing override fields after publication
        updated = update_game_platform_field_override(ov.id, is_active_override=False, session=self.session)
        self.assertFalse(updated.is_active_override)


class TestFieldOverridePostgreSQLConcurrency(unittest.TestCase):
    """PostgreSQL-only two-session locking & populate_existing verification."""

    app = None
    _real_engine = None

    @classmethod
    def setUpClass(cls):
        raw_url = os.getenv('TEST_DATABASE_URL')
        if not raw_url or not raw_url.strip():
            cls._real_engine = None
            return
        db_uri = _require_postgres_disposable()
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = db_uri
        app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
        app.config['TESTING'] = True
        db.init_app(app)
        with app.app_context():
            cls._real_engine = db.engine
            with cls._real_engine.connect() as conn:
                current_db = conn.execute(text("SELECT current_database();")).scalar_one()
                _assert_disposable_pg_database(current_db, context='SELECT current_database()')
                rev = conn.execute(text("SELECT version_num FROM alembic_version;")).scalar_one_or_none()
                if rev != EXPECTED_CATALOGUE_MIGRATION_REVISION:
                    raise RuntimeError(f"Unexpected Alembic revision '{rev}'.")
        cls.app = app

    @classmethod
    def tearDownClass(cls):
        if cls.app is not None:
            with cls.app.app_context():
                db.session.remove()
                if cls._real_engine is not None:
                    cls._real_engine.dispose()

    def _wait_until_blocked_by(self, blocking_pid: int, waiting_pid: int, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._real_engine.connect() as probe:
                pids = probe.execute(
                    text("SELECT pg_blocking_pids(:pid);"),
                    {'pid': waiting_pid},
                ).scalar_one()
            if blocking_pid in (pids or ()):
                return
            time.sleep(0.02)
        raise AssertionError(f"PID {waiting_pid} did not block on PID {blocking_pid}.")

    def test_concurrent_field_narrowing_blocks_stale_override_create_on_postgres(self):
        if self._real_engine is None:
            self.skipTest("PostgreSQL concurrency test requires disposable TEST_DATABASE_URL.")

        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)

        cleanup = {'game_id': None, 'plat_id': None, 'gp_id': None, 'field_id': None, 'override_ids': []}
        setup_s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            suffix = uuid.uuid4().hex[:8]
            game = create_game(f'Conc Game {suffix}', f'conc-g-{suffix}', session=setup_s)
            plat = create_platform(f'Conc Plat {suffix}', f'conc-p-{suffix}', session=setup_s)
            gp = create_game_platform(game.id, plat.id, session=setup_s)
            field = create_game_listing_field(
                game.id, f'conc_f_{suffix}', 'Conc', FieldType.TEXT, max_length=50, session=setup_s
            )
            setup_s.commit()
            cleanup['game_id'] = game.id
            cleanup['plat_id'] = plat.id
            cleanup['gp_id'] = gp.id
            cleanup['field_id'] = field.id
        finally:
            setup_s.close()

        def _cleanup_pg():
            cs = Session(bind=self._real_engine)
            try:
                cs.execute(delete(GamePlatformFieldOverride).where(GamePlatformFieldOverride.game_platform_id == cleanup['gp_id']))
                cs.execute(delete(GameListingField).where(GameListingField.id == cleanup['field_id']))
                cs.execute(delete(GamePlatform).where(GamePlatform.id == cleanup['gp_id']))
                cs.execute(delete(Platform).where(Platform.id == cleanup['plat_id']))
                cs.execute(delete(Game).where(Game.id == cleanup['game_id']))
                cs.commit()
            finally:
                cs.close()

        self.addCleanup(_cleanup_pg)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                worker_pid.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                # Preload stale field (max_length=50) into Session A identity map
                loaded = session_a.get(GameListingField, cleanup['field_id'])
                assert loaded is not None and loaded.max_length == 50
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Timed out waiting for main thread.")
                # Attempt override min_length_override=30 after main thread narrows field max_length=20
                create_game_platform_field_override(
                    cleanup['gp_id'],
                    cleanup['field_id'],
                    min_length_override=30,
                    session=session_a,
                )
                session_a.commit()
            except BaseException as exc:
                worker_errors.append(exc)
                session_a.rollback()
            finally:
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(select(Game).where(Game.id == cleanup['game_id']).with_for_update()).scalar_one()
            update_game_listing_field(cleanup['field_id'], max_length=20, session=session_b)
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], GamePlatformFieldOverrideValidationError)


if __name__ == '__main__':
    unittest.main()
