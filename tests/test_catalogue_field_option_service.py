"""
Unit, exception-attribution, audit, transaction-ownership, and PostgreSQL
concurrency tests for GGX Phase 3A Game Listing Field Option Management Service
(`app/services/catalogue/field_option_service.py`).

Database safety policy:
- When `TEST_DATABASE_URL` is unset, tests run against isolated in-memory SQLite
  with `PRAGMA foreign_keys=ON` and outer-transaction/savepoint rollback.
- When `TEST_DATABASE_URL` is set, ONLY explicitly approved disposable
  PostgreSQL databases (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) are
  permitted. Protected databases (`ggx_dev`, `ggx_test`, `postgres`, `template0`,
  `template1`) are strictly rejected before any Flask app initialization,
  engine creation, or database operation proceeds.
"""
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import hashlib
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
from sqlalchemy.exc import IntegrityError, OperationalError, PendingRollbackError
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401 - register all SQLAlchemy models on db.metadata
from app.models import (
    AuditLog,
    FieldScope,
    FieldType,
    Game,
    GameListingField,
    GameListingFieldOption,
    GamePlatform,
    GamePlatformConfigVersion,
    GamePlatformFieldOptionOverride,
    Platform,
    User,
)
from app.models._catalogue_utils import (
    CatalogueImmutabilityError,
    authorize_first_publication,
)
from app.services.audit_logging import (
    AuditLoggingPersistenceError,
    AuditLoggingServiceError,
    AuditLoggingValidationError,
    SensitiveAuditDataError,
)
from app.services.catalogue import (
    GameListingFieldNotFoundError,
    GameListingFieldOptionConflictError,
    GameListingFieldOptionDependencyError,
    GameListingFieldOptionListResult,
    GameListingFieldOptionNotFoundError,
    GameListingFieldOptionPersistenceError,
    GameListingFieldOptionServiceError,
    GameListingFieldOptionSnapshot,
    GameListingFieldOptionValidationError,
    create_game_listing_field_option,
    delete_game_listing_field_option,
    get_game_listing_field_option,
    list_game_listing_field_options,
    set_game_listing_field_option_active,
    update_game_listing_field_option,
)
from app.services.catalogue.common import MAX_PER_PAGE
from app.services.catalogue.field_service import delete_game_listing_field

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
            f"SAFETY ERROR ({context}): Protected database '{normalized}' is strictly "
            "prohibited for catalogue field option service tests."
        )
    if not normalized.startswith(_ALLOWED_DISPOSABLE_PREFIXES):
        raise RuntimeError(
            f"SAFETY ERROR ({context}): PostgreSQL database '{normalized}' is not an "
            "approved disposable database (allowed prefixes: ggx_cat_*, "
            "ggx_disposable_*, ggx_models_*)."
        )


def _require_postgres_disposable() -> str:
    raw_url = (os.getenv('TEST_DATABASE_URL') or '').strip()
    dev_db_url = (os.getenv('DATABASE_URL') or '').strip()
    if not raw_url:
        raise RuntimeError(
            "TEST_DATABASE_URL must be set to an approved disposable PostgreSQL database."
        )
    if dev_db_url and raw_url == dev_db_url:
        raise RuntimeError(
            "SAFETY ERROR: TEST_DATABASE_URL must never match DATABASE_URL."
        )
    parsed = urlparse(raw_url)
    if not parsed.scheme.startswith('postgresql') and not parsed.scheme.startswith('postgres'):
        raise RuntimeError(
            f"SAFETY ERROR: Invalid PostgreSQL TEST_DATABASE_URL scheme '{parsed.scheme}'."
        )
    target_db = parsed.path.lstrip('/')
    _assert_disposable_pg_database(target_db, context='TEST_DATABASE_URL')
    return _normalize_postgres_url(raw_url)


class BaseCatalogueFieldOptionServiceTestCase(unittest.TestCase):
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

    def _create_actor(
        self,
        suffix: str = 'admin',
        *,
        session: Session | None = None,
    ) -> User:
        target = session or self.session
        unique = f"{suffix}_{uuid.uuid4().hex[:8]}"
        user = User(
            email=f'{unique}@example.com',
            username=unique,
            password_hash='scrypt:32768:8:1$testsalt$testhash',
            first_name='Catalogue',
            last_name='Admin',
        )
        if session is not None:
            target.add(user)
            target.flush()
        else:
            with target.begin_nested():
                target.add(user)
                target.flush()
        return user

    def _create_game(
        self,
        *,
        name: str | None = None,
        slug: str | None = None,
        is_active: bool = True,
        session: Session | None = None,
    ) -> Game:
        target = session or self.session
        suffix = uuid.uuid4().hex[:8]
        game = Game(
            id=uuid.uuid4(),
            name=name or f'Game {suffix}',
            slug=slug or f'game-{suffix}',
            is_active=is_active,
            display_order=0,
        )
        target.add(game)
        target.flush()
        return game

    def _create_platform(
        self,
        *,
        name: str | None = None,
        slug: str | None = None,
        is_active: bool = True,
        session: Session | None = None,
    ) -> Platform:
        target = session or self.session
        suffix = uuid.uuid4().hex[:8]
        platform = Platform(
            id=uuid.uuid4(),
            name=name or f'Platform {suffix}',
            slug=slug or f'platform-{suffix}',
            is_active=is_active,
            display_order=0,
        )
        target.add(platform)
        target.flush()
        return platform

    def _create_gp(
        self,
        game: Game,
        platform: Platform,
        *,
        draft_revision: int = 1,
        is_active: bool = True,
        session: Session | None = None,
    ) -> GamePlatform:
        target = session or self.session
        gp = GamePlatform(
            id=uuid.uuid4(),
            game_id=game.id,
            platform_id=platform.id,
            is_active=is_active,
            current_config_version=0,
            draft_revision=draft_revision,
        )
        target.add(gp)
        target.flush()
        return gp

    def _create_field(
        self,
        game: Game,
        *,
        game_platform: GamePlatform | None = None,
        field_key: str | None = None,
        field_type: str = FieldType.SELECT,
        label: str = 'Region',
        is_active: bool = True,
        session: Session | None = None,
    ) -> GameListingField:
        target = session or self.session
        suffix = uuid.uuid4().hex[:8]
        field = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=game_platform.id if game_platform is not None else None,
            scope=FieldScope.GAME_PLATFORM if game_platform is not None else FieldScope.GAME,
            field_key=field_key or f'field_{suffix}',
            label=label,
            field_type=field_type,
            is_active=is_active,
            display_order=0,
        )
        target.add(field)
        target.flush()
        return field

    def _create_option_row(
        self,
        field: GameListingField,
        *,
        option_value: str | None = None,
        option_label: str = 'North America',
        display_order: int = 0,
        is_active: bool = True,
        session: Session | None = None,
    ) -> GameListingFieldOption:
        target = session or self.session
        suffix = uuid.uuid4().hex[:8]
        opt = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=field.id,
            option_value=option_value or f'opt_{suffix}',
            option_label=option_label,
            display_order=display_order,
            is_active=is_active,
        )
        target.add(opt)
        target.flush()
        return opt

    def _publish_option(
        self,
        option: GameListingFieldOption,
        *,
        session: Session | None = None,
    ) -> datetime:
        target = session or self.session
        pub_ts = datetime.now(timezone.utc)
        with authorize_first_publication(target, [option], pub_ts):
            option.first_published_at = pub_ts
            target.flush()
        return pub_ts

    def _get_option_audits(
        self,
        option_id: uuid.UUID,
        *,
        session: Session | None = None,
    ) -> list[AuditLog]:
        active = session or self.session
        with active.no_autoflush:
            return list(
                active.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.resource_type == 'game_listing_field_option',
                        AuditLog.resource_id == str(option_id),
                    )
                    .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
                ).scalars().all()
            )


class TestDatabaseSafetyGuards(unittest.TestCase):
    """Section 16 — Explicit database safety guard verification without running against protected DBs."""

    def test_protected_databases_are_strictly_rejected(self):
        for db_name in ('ggx_test', 'ggx_dev', 'postgres', 'template0', 'template1'):
            with self.subTest(db_name=db_name):
                with self.assertRaises(RuntimeError) as ctx:
                    _assert_disposable_pg_database(db_name, context='guard_test')
                self.assertIn('SAFETY ERROR', str(ctx.exception))

        for bad_name in ('', 'ggx_other', 'custom_db', 'test_ggx_cat'):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(RuntimeError):
                    _assert_disposable_pg_database(bad_name, context='guard_test')

    def test_require_postgres_disposable_rejects_ggx_test_url(self):
        with patch.dict(
            os.environ,
            {
                'TEST_DATABASE_URL': 'postgresql+psycopg://user:pass@localhost:5432/ggx_test',
                'DATABASE_URL': 'postgresql+psycopg://user:pass@localhost:5432/ggx_dev',
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                _require_postgres_disposable()
            self.assertIn('ggx_test', str(ctx.exception))

    def test_allowed_disposable_prefixes_pass(self):
        for ok_name in ('ggx_cat_reg_verify', 'ggx_disposable_123', 'ggx_models_test'):
            _assert_disposable_pg_database(ok_name, context='guard_test')


class TestCatalogueFieldOptionService(BaseCatalogueFieldOptionServiceTestCase):
    """Sections 15A–15J unit and integration tests."""

    # ------------------------------------------------------------------
    # 15A. Creation & Validation
    # ------------------------------------------------------------------

    def test_create_common_and_platform_specific_options_and_audit(self):
        with self.session.begin_nested():
            actor = self._create_actor()
            game = self._create_game()
            p1 = self._create_platform(name='PC', slug='pc')
            p2 = self._create_platform(name='PS5', slug='ps5')
            gp1 = self._create_gp(game, p1, draft_revision=2)
            gp2 = self._create_gp(game, p2, draft_revision=5)
            common_select = self._create_field(
                game,
                field_key='region_code',
                field_type=FieldType.SELECT,
            )
            gp_multi = self._create_field(
                game,
                game_platform=gp1,
                field_key='pc_mods',
                field_type=FieldType.MULTI_SELECT,
            )
        self.session.commit()

        common_snap = create_game_listing_field_option(
            common_select.id,
            '  NA_EAST  ',
            '  North America East  ',
            display_order=3,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertIsInstance(common_snap, GameListingFieldOptionSnapshot)
        self.assertEqual(common_snap.field_id, common_select.id)
        self.assertEqual(common_snap.game_id, game.id)
        self.assertIsNone(common_snap.game_platform_id)
        self.assertEqual(common_snap.scope, FieldScope.GAME)
        self.assertEqual(common_snap.option_value, 'na_east')
        self.assertEqual(common_snap.option_label, 'North America East')
        self.assertEqual(common_snap.display_order, 3)
        self.assertTrue(common_snap.is_active)
        self.assertFalse(common_snap.is_published)
        self.assertIsNone(common_snap.first_published_at)
        with self.assertRaises(FrozenInstanceError):
            common_snap.option_label = 'mutated'  # type: ignore[misc]

        self.session.refresh(gp1)
        self.session.refresh(gp2)
        self.assertEqual(gp1.draft_revision, 3)
        self.assertEqual(gp2.draft_revision, 6)

        audits = self._get_option_audits(common_snap.id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, 'catalogue.game_listing_field_option_created')
        self.assertEqual(audits[0].actor_user_id, actor.id)
        self.assertEqual(audits[0].new_values['option_value'], 'na_east')
        self.assertEqual(
            set(audits[0].event_metadata['affected_game_platform_ids']),
            {str(gp1.id), str(gp2.id)},
        )

        # Platform-specific field increments only its owning GamePlatform.
        plat_snap = create_game_listing_field_option(
            str(gp_multi.id),
            'steam_workshop',
            'Steam Workshop',
            actor_user_id=str(actor.id),
            session=self.session,
        )
        self.assertEqual(plat_snap.scope, FieldScope.GAME_PLATFORM)
        self.assertEqual(plat_snap.game_platform_id, gp1.id)
        self.session.refresh(gp1)
        self.session.refresh(gp2)
        self.assertEqual(gp1.draft_revision, 4)
        self.assertEqual(gp2.draft_revision, 6)

    def test_create_rejects_non_option_field_types_and_missing_field(self):
        with self.session.begin_nested():
            game = self._create_game()
            text_field = self._create_field(game, field_key='title', field_type=FieldType.TEXT)
            num_field = self._create_field(game, field_key='level', field_type=FieldType.NUMBER)
            bool_field = self._create_field(game, field_key='ranked', field_type=FieldType.BOOLEAN)
        self.session.commit()

        for non_option in (text_field, num_field, bool_field):
            with self.subTest(field_type=non_option.field_type):
                with self.assertRaises(GameListingFieldOptionConflictError):
                    create_game_listing_field_option(
                        non_option.id,
                        'valid_opt',
                        'Valid Option',
                        session=self.session,
                    )

        with self.assertRaises(GameListingFieldNotFoundError):
            create_game_listing_field_option(
                uuid.uuid4(),
                'valid_opt',
                'Valid Option',
                session=self.session,
            )

    def test_create_input_validation_errors(self):
        with self.session.begin_nested():
            game = self._create_game()
            field = self._create_field(game, field_type=FieldType.SELECT)
        self.session.commit()

        with self.assertRaises(GameListingFieldOptionValidationError):
            create_game_listing_field_option('not-a-uuid', 'pc', 'PC', session=self.session)
        with self.assertRaises(GameListingFieldOptionValidationError):
            create_game_listing_field_option(
                field.id,
                'pc',
                'PC',
                actor_user_id='bad-uuid',
                session=self.session,
            )

        for bad_value in ('', '   ', '1invalid', 'bad-dash', 'bad space', 'a' * 65, None, 123):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(GameListingFieldOptionValidationError):
                    create_game_listing_field_option(
                        field.id,
                        bad_value,  # type: ignore[arg-type]
                        'Label',
                        session=self.session,
                    )

        for bad_label in ('', '   ', 'x' * 121, None, 42):
            with self.subTest(bad_label=bad_label):
                with self.assertRaises(GameListingFieldOptionValidationError):
                    create_game_listing_field_option(
                        field.id,
                        'valid_val',
                        bad_label,  # type: ignore[arg-type]
                        session=self.session,
                    )

        for bad_order in (-1, True, False, '0', 1.5, None):
            with self.subTest(bad_order=bad_order):
                with self.assertRaises(GameListingFieldOptionValidationError):
                    create_game_listing_field_option(
                        field.id,
                        'valid_val',
                        'Valid Label',
                        display_order=bad_order,  # type: ignore[arg-type]
                        session=self.session,
                    )

    # ------------------------------------------------------------------
    # 15B. Intra-Field Uniqueness & Common vs Mode B Cross-Mode Uniqueness
    # ------------------------------------------------------------------

    def test_duplicate_option_value_same_field_rejected_different_fields_allowed(self):
        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat)
            f1 = self._create_field(game, field_key='server_one', field_type=FieldType.SELECT)
            f2 = self._create_field(game, field_key='server_two', field_type=FieldType.SELECT)
            gp_f = self._create_field(
                game,
                game_platform=gp,
                field_key='server_one',
                field_type=FieldType.SELECT,
            )
        self.session.commit()

        create_game_listing_field_option(f1.id, 'eu_west', 'EU West', session=self.session)
        with self.assertRaises(GameListingFieldOptionConflictError):
            create_game_listing_field_option(f1.id, '  EU_WEST ', 'Duplicate', session=self.session)

        # Same option_value across different fields is allowed.
        s2 = create_game_listing_field_option(f2.id, 'eu_west', 'EU West F2', session=self.session)
        s3 = create_game_listing_field_option(gp_f.id, 'eu_west', 'EU West GP', session=self.session)
        self.assertEqual(s2.option_value, 'eu_west')
        self.assertEqual(s3.option_value, 'eu_west')

    def test_common_field_option_value_blocks_collision_with_mode_b_overrides(self):
        with self.session.begin_nested():
            game = self._create_game()
            p1 = self._create_platform(name='P1', slug='p1')
            p2 = self._create_platform(name='P2', slug='p2')
            gp1 = self._create_gp(game, p1)
            gp2 = self._create_gp(game, p2)
            common_f = self._create_field(game, field_key='tier', field_type=FieldType.SELECT)
            persisted_mode_b = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=gp2.id,
                field_id=common_f.id,
                option_id=None,
                added_option_value='mythic_tier',
                added_option_label='Mythic Tier',
            )
            self.session.add(persisted_mode_b)
            self.session.flush()
        self.session.commit()

        # 1. Collides with persisted Mode B override on any associated platform.
        with self.assertRaises(GameListingFieldOptionConflictError):
            create_game_listing_field_option(
                common_f.id,
                'MYTHIC_TIER',
                'Mythic',
                session=self.session,
            )

        # 2. Collides with pending unsaved (session.new) Mode B override in caller session.
        pending_mode_b = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp1.id,
            field_id=common_f.id,
            option_id=None,
            added_option_value='pending_plat_tier',
            added_option_label='Pending Tier',
        )
        self.session.add(pending_mode_b)
        with self.assertRaises(GameListingFieldOptionConflictError):
            create_game_listing_field_option(
                common_f.id,
                'pending_plat_tier',
                'Pending Tier',
                session=self.session,
            )
        self.session.expunge(pending_mode_b)

        # 3. Collides with dirty Mode B override whose added_option_value was changed in session.
        persisted_mode_b.added_option_value = 'dirty_reassigned_val'
        with self.assertRaises(GameListingFieldOptionConflictError):
            create_game_listing_field_option(
                common_f.id,
                'dirty_reassigned_val',
                'Dirty Reassigned',
                session=self.session,
            )
        # Reassigned away from old value -> old value no longer collides.
        created_ok = create_game_listing_field_option(
            common_f.id,
            'mythic_tier',
            'Mythic Now Free',
            session=self.session,
        )
        self.assertEqual(created_ok.option_value, 'mythic_tier')

        # 4. Mode B override scheduled for deletion does NOT block creation.
        self.session.delete(persisted_mode_b)
        created_after_del = create_game_listing_field_option(
            common_f.id,
            'dirty_reassigned_val',
            'Allowed When Deleted',
            session=self.session,
        )
        self.assertEqual(created_after_del.option_value, 'dirty_reassigned_val')

    # ------------------------------------------------------------------
    # 15C. Retrieval & Listing / Filtering / Search / Pagination
    # ------------------------------------------------------------------

    def test_get_and_list_options_filters_search_ordering_pagination(self):
        with self.session.begin_nested():
            g1 = self._create_game(name='Game One', slug='g1')
            g2 = self._create_game(name='Game Two', slug='g2')
            plat = self._create_platform()
            gp1 = self._create_gp(g1, plat)
            f_common = self._create_field(g1, field_key='f_common', field_type=FieldType.SELECT)
            f_plat = self._create_field(
                g1,
                game_platform=gp1,
                field_key='f_plat',
                field_type=FieldType.MULTI_SELECT,
            )
            f_other_game = self._create_field(g2, field_key='f_other', field_type=FieldType.SELECT)

            o_pub = self._create_option_row(
                f_common,
                option_value='pub_100_pct',
                option_label='100% Bonus_Win\\Rate',
                display_order=2,
                is_active=True,
            )
            o_beta = self._create_option_row(
                f_common,
                option_value='beta_opt',
                option_label='beta Option',
                display_order=1,
                is_active=True,
            )
            o_alpha = self._create_option_row(
                f_common,
                option_value='alpha_opt',
                option_label='Alpha Option',
                display_order=1,
                is_active=False,
            )
            o_plat = self._create_option_row(
                f_plat,
                option_value='plat_only',
                option_label='Platform Exclusive',
                display_order=0,
                is_active=True,
            )
            o_g2 = self._create_option_row(
                f_other_game,
                option_value='other_game',
                option_label='Other Game',
                display_order=0,
                is_active=True,
            )
            self._publish_option(o_pub)
        self.session.commit()

        # get_game_listing_field_option (UUID and string UUID)
        fetched = get_game_listing_field_option(o_pub.id, session=self.session)
        fetched_str = get_game_listing_field_option(str(o_pub.id), session=self.session)
        self.assertEqual(fetched, fetched_str)
        self.assertEqual(fetched.option_value, 'pub_100_pct')
        self.assertTrue(fetched.is_published)
        self.assertIsNotNone(fetched.first_published_at)

        with self.assertRaises(GameListingFieldOptionNotFoundError):
            get_game_listing_field_option(uuid.uuid4(), session=self.session)
        with self.assertRaises(GameListingFieldOptionValidationError):
            get_game_listing_field_option('invalid-uuid', session=self.session)

        # Deterministic ordering within field: display_order ASC, option_value ASC, id ASC
        res_field = list_game_listing_field_options(field_id=f_common.id, session=self.session)
        self.assertIsInstance(res_field, GameListingFieldOptionListResult)
        self.assertEqual(
            [item.id for item in res_field.items],
            [o_alpha.id, o_beta.id, o_pub.id],
        )

        # game_id without field_id spans common + platform-specific fields in g1
        res_g1 = list_game_listing_field_options(game_id=g1.id, session=self.session)
        self.assertEqual(res_g1.total, 4)
        self.assertEqual(
            {item.id for item in res_g1.items},
            {o_plat.id, o_alpha.id, o_beta.id, o_pub.id},
        )

        # game_platform_id filter targets platform-specific field options only (not inherited common options)
        res_gp1 = list_game_listing_field_options(game_platform_id=gp1.id, session=self.session)
        self.assertEqual([item.id for item in res_gp1.items], [o_plat.id])
        self.assertTrue(all(item.scope == FieldScope.GAME_PLATFORM for item in res_gp1.items))

        # is_active and is_published filters
        res_inactive = list_game_listing_field_options(
            field_id=f_common.id,
            is_active=False,
            session=self.session,
        )
        self.assertEqual([item.id for item in res_inactive.items], [o_alpha.id])

        res_pub = list_game_listing_field_options(
            game_id=g1.id,
            is_published=True,
            session=self.session,
        )
        self.assertEqual([item.id for item in res_pub.items], [o_pub.id])

        res_unpub = list_game_listing_field_options(
            field_id=f_common.id,
            is_published=False,
            session=self.session,
        )
        self.assertEqual({item.id for item in res_unpub.items}, {o_alpha.id, o_beta.id})

        # Search escaping for %, _, and \
        for term in ('100%', 'Bonus_Win', '\\Rate', 'pub_100_pct'):
            with self.subTest(search_term=term):
                res_search = list_game_listing_field_options(
                    game_id=g1.id,
                    search=term,
                    session=self.session,
                )
                self.assertEqual([item.id for item in res_search.items], [o_pub.id])

        # Pagination
        p1_res = list_game_listing_field_options(
            field_id=f_common.id,
            page=1,
            per_page=2,
            session=self.session,
        )
        self.assertEqual(p1_res.total, 3)
        self.assertEqual(p1_res.total_pages, 2)
        self.assertEqual([i.id for i in p1_res.items], [o_alpha.id, o_beta.id])

        p2_res = list_game_listing_field_options(
            field_id=f_common.id,
            page=2,
            per_page=2,
            session=self.session,
        )
        self.assertEqual([i.id for i in p2_res.items], [o_pub.id])

        empty_res = list_game_listing_field_options(
            field_id=uuid.uuid4(),
            page=1,
            per_page=20,
            session=self.session,
        )
        self.assertEqual(empty_res.total, 0)
        self.assertEqual(empty_res.total_pages, 0)
        self.assertEqual(empty_res.items, ())

        beyond_res = list_game_listing_field_options(
            field_id=f_common.id,
            page=3,
            per_page=2,
            session=self.session,
        )
        self.assertEqual(beyond_res.total, 3)
        self.assertEqual(beyond_res.total_pages, 2)
        self.assertEqual(beyond_res.items, ())

    def test_list_order_uses_display_order_option_value_id_not_label(self):
        with self.session.begin_nested():
            game = self._create_game()
            f1 = self._create_field(game, field_key='f_ord_1', field_type=FieldType.SELECT)
            f2 = self._create_field(game, field_key='f_ord_2', field_type=FieldType.SELECT)

            # Higher display_order must sort after lower display_order even if option_value starts with 'a'.
            o_order2 = self._create_option_row(
                f1,
                option_value='aaa_order2',
                option_label='AAA Label',
                display_order=2,
            )
            # Equal display_order=1: MUST sort by option_value ('aaa_val' < 'zzz_val'), NOT option_label ('Zebra' > 'Alpha').
            o_val_first = self._create_option_row(
                f1,
                option_value='aaa_val',
                option_label='Zebra Label',
                display_order=1,
            )
            o_val_second = self._create_option_row(
                f1,
                option_value='zzz_val',
                option_label='Alpha Label',
                display_order=1,
            )
            # Deterministic UUID tie-breaker across fields when display_order=5 and option_value='tie_opt' match.
            low_uuid, high_uuid = sorted([uuid.uuid4(), uuid.uuid4()])
            o_tie_high = GameListingFieldOption(
                id=high_uuid,
                field_id=f1.id,
                option_value='tie_opt',
                option_label='AAA Tie High UUID',
                display_order=5,
                is_active=True,
            )
            o_tie_low = GameListingFieldOption(
                id=low_uuid,
                field_id=f2.id,
                option_value='tie_opt',
                option_label='ZZZ Tie Low UUID',
                display_order=5,
                is_active=True,
            )
            self.session.add_all([o_tie_high, o_tie_low])
            self.session.flush()
        self.session.commit()

        res_f1 = list_game_listing_field_options(field_id=f1.id, session=self.session)
        self.assertEqual(
            [item.id for item in res_f1.items],
            [o_val_first.id, o_val_second.id, o_order2.id, o_tie_high.id],
        )

        res_game = list_game_listing_field_options(game_id=game.id, session=self.session)
        self.assertEqual(
            [item.id for item in res_game.items],
            [o_val_first.id, o_val_second.id, o_order2.id, o_tie_low.id, o_tie_high.id],
        )

        # Validation errors on list parameters
        for bad_kwargs in (
            {'page': 0},
            {'per_page': 0},
            {'per_page': MAX_PER_PAGE + 1},
            {'is_active': 'true'},
            {'is_published': 1},
            {'field_id': 'bad'},
            {'game_id': 'bad'},
            {'game_platform_id': 'bad'},
            {'search': 123},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(GameListingFieldOptionValidationError):
                    list_game_listing_field_options(session=self.session, **bad_kwargs)

    # ------------------------------------------------------------------
    # 15D. Partial Updates & Publication Immutability
    # ------------------------------------------------------------------

    def test_update_draft_partial_noop_cross_mode_and_published_immutability(self):
        with self.session.begin_nested():
            actor = self._create_actor()
            game = self._create_game()
            p1 = self._create_platform(name='P1', slug='p1-upd')
            p2 = self._create_platform(name='P2 Inactive', slug='p2-upd')
            gp = self._create_gp(game, p1, draft_revision=1, is_active=True)
            gp_inactive = self._create_gp(game, p2, draft_revision=4, is_active=False)
            field = self._create_field(game, field_key='mode', field_type=FieldType.SELECT)
            draft_opt = self._create_option_row(
                field,
                option_value='draft_val',
                option_label='Draft Label',
                display_order=1,
            )
            other_opt = self._create_option_row(
                field,
                option_value='existing_other',
                option_label='Existing Other',
                display_order=3,
            )
            pub_opt = self._create_option_row(
                field,
                option_value='pub_val',
                option_label='Pub Label',
                display_order=2,
            )
            snapshot_payload = {'version': 1, 'options': [{'value': 'pub_val', 'label': 'Pub Label'}]}
            cfg_ver = GamePlatformConfigVersion(
                id=uuid.uuid4(),
                game_platform_id=gp.id,
                version_number=1,
                draft_revision_at_publish=1,
                schema_snapshot=snapshot_payload,
                schema_hash=hashlib.sha256(b'opt-snap-v1').hexdigest(),
            )
            gp.current_config_version = 1
            gp.published_revision = 1
            mode_b = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=gp.id,
                field_id=field.id,
                option_id=None,
                added_option_value='mode_b_reserved',
                added_option_label='Mode B',
            )
            self.session.add_all([cfg_ver, mode_b])
            self.session.flush()
            self._publish_option(pub_opt)
        self.session.commit()

        # No-op update does NOT increment draft_revision or emit audit.
        noop_snap = update_game_listing_field_option(
            draft_opt.id,
            option_value='  DRAFT_VAL ',
            option_label=' Draft Label ',
            display_order=1,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertEqual(noop_snap.option_value, 'draft_val')
        self.session.refresh(gp)
        self.session.refresh(gp_inactive)
        self.assertEqual(gp.draft_revision, 1)
        self.assertEqual(gp_inactive.draft_revision, 4)
        self.assertEqual(len(self._get_option_audits(draft_opt.id)), 0)

        # Intra-field duplicate option_value on update is rejected.
        with self.assertRaises(GameListingFieldOptionConflictError):
            update_game_listing_field_option(
                draft_opt.id,
                option_value=other_opt.option_value,
                session=self.session,
            )

        # Renaming draft_opt to Mode B reserved value is blocked.
        with self.assertRaises(GameListingFieldOptionConflictError):
            update_game_listing_field_option(
                draft_opt.id,
                option_value='mode_b_reserved',
                session=self.session,
            )

        # Valid draft update of value, label, display_order increments active AND inactive GPs.
        updated = update_game_listing_field_option(
            draft_opt.id,
            option_value='renamed_draft',
            option_label='Renamed Draft',
            display_order=9,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertEqual(updated.option_value, 'renamed_draft')
        self.assertEqual(updated.option_label, 'Renamed Draft')
        self.assertEqual(updated.display_order, 9)
        self.session.refresh(gp)
        self.session.refresh(gp_inactive)
        self.assertEqual(gp.draft_revision, 2)
        self.assertEqual(gp_inactive.draft_revision, 5)
        audits = self._get_option_audits(draft_opt.id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, 'catalogue.game_listing_field_option_updated')
        self.assertEqual(
            audits[0].old_values,
            {'option_value': 'draft_val', 'option_label': 'Draft Label', 'display_order': 1},
        )
        self.assertEqual(
            audits[0].new_values,
            {'option_value': 'renamed_draft', 'option_label': 'Renamed Draft', 'display_order': 9},
        )

        # Published option: changing option_value raises ConflictError and preserves DB state.
        with self.assertRaises(GameListingFieldOptionConflictError):
            update_game_listing_field_option(
                pub_opt.id,
                option_value='changed_pub_val',
                option_label='New Label Should Rollback In Memory',
                session=self.session,
            )
        self.session.refresh(pub_opt)
        self.session.refresh(gp)
        self.assertEqual(pub_opt.option_value, 'pub_val')
        self.assertEqual(pub_opt.option_label, 'Pub Label')
        self.assertEqual(gp.draft_revision, 2)

        # Published option: passing same option_value + new label/display_order succeeds as draft edit
        # and does NOT mutate historical GamePlatformConfigVersion snapshot.
        pub_updated = update_game_listing_field_option(
            pub_opt.id,
            option_value='pub_val',
            option_label='Updated Pub Label',
            display_order=7,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertEqual(pub_updated.option_value, 'pub_val')
        self.assertEqual(pub_updated.option_label, 'Updated Pub Label')
        self.assertEqual(pub_updated.display_order, 7)
        self.session.refresh(gp)
        self.session.refresh(gp_inactive)
        self.session.refresh(cfg_ver)
        self.assertEqual(gp.draft_revision, 3)
        self.assertEqual(gp_inactive.draft_revision, 6)
        self.assertEqual(cfg_ver.schema_snapshot, snapshot_payload)

    # ------------------------------------------------------------------
    # 15E. Activation / Deactivation & Zero Active Options Policy
    # ------------------------------------------------------------------

    def test_set_active_allows_deactivating_last_option_and_ignores_noops(self):
        with self.session.begin_nested():
            actor = self._create_actor()
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='only_opt_field', field_type=FieldType.SELECT)
            opt = self._create_option_row(field, option_value='sole_opt', is_active=True)
            self._publish_option(opt)
        self.session.commit()

        # No-op True -> True produces no audit and no revision increment.
        same = set_game_listing_field_option_active(
            opt.id,
            True,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertTrue(same.is_active)
        self.session.refresh(gp)
        self.assertEqual(gp.draft_revision, 1)
        self.assertEqual(len(self._get_option_audits(opt.id)), 0)

        # Deactivating even the sole active option succeeds (0 active allowed in CRUD).
        deactivated = set_game_listing_field_option_active(
            opt.id,
            False,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertFalse(deactivated.is_active)
        self.assertTrue(deactivated.is_published)
        self.session.refresh(gp)
        self.assertEqual(gp.draft_revision, 2)
        audits = self._get_option_audits(opt.id)
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, 'catalogue.game_listing_field_option_status_changed')
        self.assertEqual(audits[0].old_values, {'is_active': True})
        self.assertEqual(audits[0].new_values, {'is_active': False})

        # No-op False -> False produces no audit and no revision increment.
        same_inactive = set_game_listing_field_option_active(
            opt.id,
            False,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertFalse(same_inactive.is_active)
        self.session.refresh(gp)
        self.assertEqual(gp.draft_revision, 2)
        self.assertEqual(len(self._get_option_audits(opt.id)), 1)

        # Reactivating False -> True increments draft_revision and logs status change.
        reactivated = set_game_listing_field_option_active(
            opt.id,
            True,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertTrue(reactivated.is_active)
        self.session.refresh(gp)
        self.assertEqual(gp.draft_revision, 3)
        audits = self._get_option_audits(opt.id)
        self.assertEqual(len(audits), 2)
        transitions = {
            (a.old_values['is_active'], a.new_values['is_active'])
            for a in audits
        }
        self.assertEqual(transitions, {(True, False), (False, True)})

        # Strict boolean validation rejects non-bool truthy/falsy values.
        for bad_bool in (0, 1, 'true', 'false', None):
            with self.subTest(bad_bool=bad_bool):
                with self.assertRaises(GameListingFieldOptionValidationError):
                    set_game_listing_field_option_active(
                        opt.id,
                        bad_bool,  # type: ignore[arg-type]
                        session=self.session,
                    )

    # ------------------------------------------------------------------
    # 15F. Deletion, Draft Mode A Override Cascade Protection & In-Session Tracking
    # ------------------------------------------------------------------

    def test_delete_blocks_published_and_unpublished_mode_a_overrides(self):
        with self.session.begin_nested():
            actor = self._create_actor()
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='edition', field_type=FieldType.SELECT)
            pub_opt = self._create_option_row(field, option_value='std_pub')
            draft_opt_with_ov = self._create_option_row(field, option_value='deluxe')
            draft_opt_with_pub_ov = self._create_option_row(field, option_value='pub_ref_draft')
            draft_opt_free = self._create_option_row(field, option_value='collector')
            draft_mode_a = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=gp.id,
                field_id=field.id,
                option_id=draft_opt_with_ov.id,
                is_excluded=True,
            )
            pub_gp = self._create_gp(game, self._create_platform(name='PubP', slug='pubp-del'), draft_revision=1)
            pub_cfg = GamePlatformConfigVersion(
                id=uuid.uuid4(),
                game_platform_id=pub_gp.id,
                version_number=1,
                draft_revision_at_publish=1,
                schema_snapshot={'version': 1, 'fields': []},
                schema_hash=hashlib.sha256(b'pub-mode-a-v1').hexdigest(),
            )
            pub_gp.current_config_version = 1
            pub_gp.published_revision = 1
            pub_mode_a = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=pub_gp.id,
                field_id=field.id,
                option_id=draft_opt_with_pub_ov.id,
                is_excluded=True,
            )
            self.session.add_all([draft_mode_a, pub_cfg, pub_mode_a])
            self.session.flush()
            self._publish_option(pub_opt)
        self.session.commit()

        # 1. Published option cannot be deleted.
        with self.assertRaises(GameListingFieldOptionDependencyError):
            delete_game_listing_field_option(pub_opt.id, actor_user_id=actor.id, session=self.session)

        # 2. Unpublished option referenced by persisted UNPUBLISHED OR PUBLISHED Mode A override is BLOCKED
        #    (even though ORM relationship has cascade='all').
        with self.assertRaises(GameListingFieldOptionDependencyError):
            delete_game_listing_field_option(
                draft_opt_with_ov.id,
                actor_user_id=actor.id,
                session=self.session,
            )
        self.assertIsNotNone(self.session.get(GamePlatformFieldOptionOverride, draft_mode_a.id))

        with self.assertRaises(GameListingFieldOptionDependencyError):
            delete_game_listing_field_option(
                draft_opt_with_pub_ov.id,
                actor_user_id=actor.id,
                session=self.session,
            )
        self.assertIsNotNone(self.session.get(GamePlatformFieldOptionOverride, pub_mode_a.id))

        # 3. Pending new Mode A override in session.new (by option_id OR relationship) blocks deletion.
        new_mode_a = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=field.id,
            option=draft_opt_free,
            label_override='Pending Rel Override',
        )
        self.session.add(new_mode_a)
        with self.assertRaises(GameListingFieldOptionDependencyError):
            delete_game_listing_field_option(
                draft_opt_free.id,
                actor_user_id=actor.id,
                session=self.session,
            )
        self.session.expunge(new_mode_a)

        # 4. Dirty persistent Mode A override reassigned in-session via option_id blocks deletion.
        other_free_opt = self._create_option_row(field, option_value='ultimate')
        self.session.flush()
        draft_mode_a.option_id = other_free_opt.id
        with self.assertRaises(GameListingFieldOptionDependencyError):
            delete_game_listing_field_option(
                other_free_opt.id,
                actor_user_id=actor.id,
                session=self.session,
            )
        # Meanwhile draft_opt_with_ov (from which draft_mode_a was reassigned away in session)
        # can now be deleted safely, OR after deleting draft_mode_a in session:
        self.session.rollback()

        # 5. Override scheduled for deletion in session.deleted does NOT block deletion,
        #    and Phase 1 audit event is recorded BEFORE target option is marked in session.deleted.
        from app.services.audit_logging import record_audit_event as _real_record_audit_event

        audit_phase_seen_deleted: list[bool] = []

        def _spy_record_audit(*args, **kwargs):
            audit_phase_seen_deleted.append(draft_opt_with_ov in self.session.deleted)
            return _real_record_audit_event(*args, **kwargs)

        unrelated_game = self._create_game(name='Unrelated Pending Game', slug='unrelated-p')
        self.session.delete(draft_mode_a)
        with patch(
            'app.services.catalogue.field_option_service.record_audit_event',
            side_effect=_spy_record_audit,
        ):
            delete_game_listing_field_option(
                draft_opt_with_ov.id,
                actor_user_id=actor.id,
                session=self.session,
            )
        self.assertEqual(audit_phase_seen_deleted, [False])
        # Unrelated pending object was NOT autoflushed during preliminary dependency check,
        # only during record_audit_event flush when atomic tx proceeds.
        self.assertIsNone(self.session.get(GameListingFieldOption, draft_opt_with_ov.id))
        self.assertEqual(gp.draft_revision, 2)
        del_audits = self._get_option_audits(draft_opt_with_ov.id)
        self.assertEqual(len(del_audits), 1)
        self.assertEqual(del_audits[0].action, 'catalogue.game_listing_field_option_deleted')
        self.assertEqual(unrelated_game.name, 'Unrelated Pending Game')

    # ------------------------------------------------------------------
    # 15G. Audit Classification & Model-Hook Exception Attribution
    # ------------------------------------------------------------------

    def test_audit_validation_errors_propagate_and_persistence_errors_wrap(self):
        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='audit_check', field_type=FieldType.SELECT)
            opt = self._create_option_row(field, option_value='opt_a', option_label='Opt A')
        self.session.commit()

        for raw_exc in (
            AuditLoggingValidationError("invalid audit field"),
            SensitiveAuditDataError("forbidden secret"),
            AuditLoggingServiceError("non-persistence audit service error"),
        ):
            with self.subTest(err_type=type(raw_exc).__name__):
                with patch(
                    'app.services.catalogue.field_option_service.record_audit_event',
                    side_effect=raw_exc,
                ):
                    with self.assertRaises(type(raw_exc)) as ctx:
                        update_game_listing_field_option(
                            opt.id,
                            option_label='Should Restore',
                            session=self.session,
                        )
                    self.assertNotIsInstance(ctx.exception, GameListingFieldOptionPersistenceError)
                    self.assertEqual(opt.option_label, 'Opt A')
                    self.assertEqual(gp.draft_revision, 1)

                    with self.assertRaises(type(raw_exc)):
                        set_game_listing_field_option_active(opt.id, False, session=self.session)
                    self.assertTrue(opt.is_active)
                    self.assertEqual(gp.draft_revision, 1)

                    with self.assertRaises(type(raw_exc)):
                        delete_game_listing_field_option(opt.id, session=self.session)
                    self.assertNotIn(opt, self.session.deleted)

                    with self.assertRaises(type(raw_exc)):
                        create_game_listing_field_option(
                            field.id,
                            'new_val',
                            'New Val',
                            session=self.session,
                        )
                    self.assertEqual(gp.draft_revision, 1)

        db_cause = OperationalError('stmt', {}, Exception('boom'))
        persist_exc = AuditLoggingPersistenceError("audit db failed")
        persist_exc.__cause__ = db_cause
        with patch(
            'app.services.catalogue.field_option_service.record_audit_event',
            side_effect=persist_exc,
        ):
            with self.assertRaises(GameListingFieldOptionPersistenceError) as ctx_c:
                create_game_listing_field_option(
                    field.id,
                    'persist_fail_opt',
                    'Persist Fail',
                    session=self.session,
                )
            self.assertIs(ctx_c.exception.__cause__, persist_exc)
            self.assertEqual(gp.draft_revision, 1)
            self.assertFalse(any(isinstance(o, GameListingFieldOption) for o in self.session.new))

            with self.assertRaises(GameListingFieldOptionPersistenceError) as ctx_u:
                update_game_listing_field_option(
                    opt.id,
                    option_label='Update Persist Fail',
                    session=self.session,
                )
            self.assertIs(ctx_u.exception.__cause__, persist_exc)
            self.assertEqual(opt.option_label, 'Opt A')
            self.assertEqual(gp.draft_revision, 1)

            with self.assertRaises(GameListingFieldOptionPersistenceError) as ctx_p:
                set_game_listing_field_option_active(opt.id, False, session=self.session)
            self.assertIs(ctx_p.exception.__cause__, persist_exc)
            self.assertIs(ctx_p.exception.__cause__.__cause__, db_cause)
            self.assertTrue(opt.is_active)
            self.assertEqual(gp.draft_revision, 1)

            with self.assertRaises(GameListingFieldOptionPersistenceError) as ctx_d:
                delete_game_listing_field_option(opt.id, session=self.session)
            self.assertIs(ctx_d.exception.__cause__, persist_exc)
            self.assertNotIn(opt, self.session.deleted)

    def test_unrelated_pending_object_hook_during_audit_flush_is_not_misattributed(self):
        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='attr_field', field_type=FieldType.SELECT)
            target_opt = self._create_option_row(field, option_value='target_draft', is_active=True)
            pub_opt = self._create_option_row(field, option_value='unrelated_pub', is_active=True)
            self._publish_option(pub_opt)
        self.session.commit()

        # Case 1: Unrelated published option deleted in caller session triggers REAL
        # `_assert_option_deletable` during Phase 1 audit flush of target_opt deletion.
        self.session.delete(pub_opt)
        with self.assertRaises(CatalogueImmutabilityError) as ctx_del:
            delete_game_listing_field_option(target_opt.id, session=self.session)
        self.assertNotIsInstance(ctx_del.exception, GameListingFieldOptionDependencyError)
        self.assertNotIn(target_opt, self.session.deleted)
        self.session.rollback()

        # Case 2: Unrelated published option has immutable `option_value` modified in caller
        # session -> triggers REAL `enforce_publication_marker_and_immutability` during
        # `set_game_listing_field_option_active` on `target_opt` -> MUST NOT become ConflictError.
        pub_opt.option_value = 'mutated_unrelated_pub'
        with self.assertRaises(CatalogueImmutabilityError) as ctx_act:
            set_game_listing_field_option_active(target_opt.id, False, session=self.session)
        self.assertNotIsInstance(ctx_act.exception, GameListingFieldOptionConflictError)
        with self.session.no_autoflush:
            self.assertTrue(target_opt.is_active)
            self.assertEqual(gp.draft_revision, 1)
        self.session.rollback()

        # Case 3: Same unrelated published option modification during `update_game_listing_field_option`
        # propagates unmasked and restores staged label + draft_revision.
        pub_opt.option_value = 'mutated_unrelated_pub_2'
        with self.assertRaises(CatalogueImmutabilityError) as ctx_upd:
            update_game_listing_field_option(
                target_opt.id,
                option_label='Updated But Aborted',
                session=self.session,
            )
        self.assertNotIsInstance(ctx_upd.exception, GameListingFieldOptionConflictError)
        with self.session.no_autoflush:
            self.assertEqual(target_opt.option_label, 'North America')
            self.assertEqual(gp.draft_revision, 1)
        self.session.rollback()

    def test_target_attributed_model_hook_errors_translate_accurately(self):
        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='hook_field', field_type=FieldType.SELECT)
            opt = self._create_option_row(field, option_value='hook_opt', is_active=True)
            pub_opt = self._create_option_row(field, option_value='hook_pub_opt', is_active=True)
            self._publish_option(pub_opt)
        self.session.commit()

        # Simulate target published after dependency check / inside Phase 2 flush hook:
        def _target_deletion_hook(*_args, **_kwargs):
            target = pub_opt
            with authorize_first_publication(self.session, [target], datetime.now(timezone.utc)):
                pass
            raise CatalogueImmutabilityError("Cannot delete published GameListingFieldOption.")

        # Test target-attributed hook helper directly + real published hook inside Phase 2
        with patch.object(opt, 'first_published_at', None):
            # Force real DB hook during Phase 2 on pub_opt by bypassing initial pre-check only
            with patch(
                'app.services.catalogue.field_option_service._check_option_deletion_dependencies'
            ):
                with self.assertRaises(GameListingFieldOptionDependencyError):
                    delete_game_listing_field_option(pub_opt.id, session=self.session)
        self.session.rollback()

        # Target-attributed invariant failure during activation when parent field type changed
        # illegally on non-option field in DB -> ValueError/CatalogueImmutabilityError maps to ConflictError
        with patch(
            'app.services.catalogue.field_option_service._assert_option_capable_field'
        ):
            # Force parent field to TEXT in DB without triggering type-change hook so option
            # flush hook `_validate_option_field_consistency_and_type` fires on `opt`.
            self.session.execute(
                text("UPDATE game_listing_fields SET field_type = 'text' WHERE id = :fid")
                if self.is_postgresql
                else text("UPDATE game_listing_fields SET field_type = 'text' WHERE id = :fid"),
                {'fid': field.id.hex if not self.is_postgresql else str(field.id)},
            )
            self.session.expire(field)
            with self.assertRaises(GameListingFieldOptionConflictError):
                set_game_listing_field_option_active(opt.id, False, session=self.session)
        self.session.rollback()

    def test_phase2_deletion_integrity_error_attribution_real_fk_vs_unrelated_unique(self):
        with self.session.begin_nested():
            game = self._create_game(slug='existing-slug-for-phase2')
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='phase2_fk_field', field_type=FieldType.SELECT)
            opt_fk = self._create_option_row(field, option_value='fk_target_opt')
            opt_unrel = self._create_option_row(field, option_value='unrel_target_opt')
        self.session.commit()

        # 1. Genuine target-option FK violation (`fk_gpfoo_option_id_field_id`) during
        # Phase 2 DELETE flush maps to GameListingFieldOptionDependencyError with IntegrityError cause.
        def _insert_fk_child_before_delete(_mapper, connection, target):
            if target.id == opt_fk.id:
                ov_tbl = GamePlatformFieldOptionOverride.__table__
                connection.execute(
                    ov_tbl.insert().values(
                        id=uuid.uuid4(),
                        game_id=game.id,
                        game_platform_id=gp.id,
                        field_id=field.id,
                        parent_scope=field.scope,
                        option_id=opt_fk.id,
                        is_excluded=True,
                    )
                )

        event.listen(GameListingFieldOption, 'before_delete', _insert_fk_child_before_delete)
        try:
            with self.assertRaises(GameListingFieldOptionDependencyError) as ctx_fk:
                delete_game_listing_field_option(opt_fk.id, session=self.session)
            self.assertIsInstance(ctx_fk.exception.__cause__, IntegrityError)
        finally:
            event.remove(GameListingFieldOption, 'before_delete', _insert_fk_child_before_delete)
        self.session.rollback()
        self.assertEqual(gp.draft_revision, 1)

        # 2. Unrelated unique constraint failure (`uq_games_slug_lower`) during Phase 2 flush
        # maps to GameListingFieldOptionPersistenceError with original IntegrityError preserved.
        def _trigger_unrelated_unique_in_phase2(_mapper, connection, target):
            if target.id == opt_unrel.id:
                game_tbl = Game.__table__
                connection.execute(
                    game_tbl.insert().values(
                        id=uuid.uuid4(),
                        name='Duplicate Slug Game',
                        slug='existing-slug-for-phase2',
                        is_active=True,
                        display_order=0,
                    )
                )

        event.listen(GameListingFieldOption, 'before_delete', _trigger_unrelated_unique_in_phase2)
        try:
            with self.assertRaises(GameListingFieldOptionPersistenceError) as ctx_unrel:
                delete_game_listing_field_option(opt_unrel.id, session=self.session)
            self.assertNotIsInstance(ctx_unrel.exception, GameListingFieldOptionDependencyError)
            self.assertIsInstance(ctx_unrel.exception.__cause__, IntegrityError)
        finally:
            event.remove(GameListingFieldOption, 'before_delete', _trigger_unrelated_unique_in_phase2)
        self.session.rollback()
        self.assertEqual(gp.draft_revision, 1)

        # 3. Conservative SQLite FK fallback boundaries:
        # (a) `FOREIGN KEY constraint failed` on a non-target DELETE statement (`DELETE FROM games`)
        #     must map to PersistenceError, not DependencyError.
        class _FakeSQLiteFKOrig(Exception):
            def __str__(self):
                return 'FOREIGN KEY constraint failed'

        non_target_fk = IntegrityError(
            'DELETE FROM games WHERE games.id = ?',
            {'id_1': game.id.hex},
            _FakeSQLiteFKOrig(),
        )
        # (b) `FOREIGN KEY constraint failed` on `DELETE FROM game_listing_field_options` with
        #     unrelated/mismatched params must also map conservatively to PersistenceError.
        mismatched_param_fk = IntegrityError(
            'DELETE FROM game_listing_field_options WHERE game_listing_field_options.id = ?',
            {'id_1': uuid.uuid4().hex},
            _FakeSQLiteFKOrig(),
        )
        for ambig_exc in (non_target_fk, mismatched_param_fk):
            with self.subTest(stmt=ambig_exc.statement, params=ambig_exc.params):
                def _raise_ambig_fk(_mapper, _connection, target, _exc=ambig_exc):
                    if target.id == opt_unrel.id:
                        raise _exc

                event.listen(GameListingFieldOption, 'before_delete', _raise_ambig_fk)
                try:
                    with self.assertRaises(GameListingFieldOptionPersistenceError) as ctx_ambig:
                        delete_game_listing_field_option(opt_unrel.id, session=self.session)
                    self.assertNotIsInstance(ctx_ambig.exception, GameListingFieldOptionDependencyError)
                    self.assertIs(ctx_ambig.exception.__cause__, ambig_exc)
                finally:
                    event.remove(GameListingFieldOption, 'before_delete', _raise_ambig_fk)
                self.session.rollback()
                self.assertEqual(gp.draft_revision, 1)

    def test_phase2_deletion_unrelated_hook_failure_propagates_unmasked(self):
        from app.models.game_listing_field_option import _assert_option_deletable

        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='phase2_hook_field', field_type=FieldType.SELECT)
            opt_target = self._create_option_row(field, option_value='draft_target')
            opt_pub_other = self._create_option_row(field, option_value='pub_other')
            self._publish_option(opt_pub_other)
        self.session.commit()

        def _trigger_unrelated_deletion_hook(_mapper, connection, target):
            if target.id == opt_target.id:
                _assert_option_deletable(connection, opt_pub_other)

        event.listen(GameListingFieldOption, 'before_delete', _trigger_unrelated_deletion_hook)
        try:
            with self.assertRaises(CatalogueImmutabilityError) as ctx_hook:
                delete_game_listing_field_option(opt_target.id, session=self.session)
            self.assertNotIsInstance(ctx_hook.exception, GameListingFieldOptionDependencyError)
        finally:
            event.remove(GameListingFieldOption, 'before_delete', _trigger_unrelated_deletion_hook)
        self.session.rollback()
        self.assertEqual(gp.draft_revision, 1)
        self.assertIsNotNone(self.session.get(GameListingFieldOption, opt_target.id))

    def test_creation_target_invariant_vs_unrelated_pending_hook_and_restoration(self):
        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            select_field = self._create_field(game, field_key='create_select', field_type=FieldType.SELECT)
            text_field = self._create_field(game, field_key='create_text', field_type=FieldType.TEXT)
            pub_opt = self._create_option_row(select_field, option_value='existing_pub')
            self._publish_option(pub_opt)
        self.session.commit()

        # 1. Unrelated invalid pending option in caller Session fires real `_guard_option_on_before_flush`
        # -> propagates ValueError unmasked, restores draft_revision, expunges staged target option & AuditLog.
        unrelated_bad_opt = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=text_field.id,
            option_value='bad_pending_opt',
            option_label='Bad Pending',
            display_order=0,
            is_active=True,
        )
        self.session.add(unrelated_bad_opt)
        with self.assertRaises(ValueError) as ctx_unrel_val:
            create_game_listing_field_option(
                select_field.id,
                'good_target_opt',
                'Good Target',
                session=self.session,
            )
        self.assertNotIsInstance(ctx_unrel_val.exception, GameListingFieldOptionServiceError)
        with self.session.no_autoflush:
            self.assertEqual(gp.draft_revision, 1)
            new_options = [o for o in self.session.new if isinstance(o, GameListingFieldOption)]
            self.assertEqual(new_options, [unrelated_bad_opt])
            self.assertFalse(any(isinstance(o, AuditLog) for o in self.session.new))
        self.session.rollback()

        # 2. Unrelated mutated published option in caller Session fires real
        # `enforce_publication_marker_and_immutability` -> propagates CatalogueImmutabilityError unmasked.
        pub_opt.option_value = 'tampered_pub_value'
        with self.assertRaises(CatalogueImmutabilityError) as ctx_unrel_imm:
            create_game_listing_field_option(
                select_field.id,
                'another_good_opt',
                'Another Good',
                session=self.session,
            )
        self.assertNotIsInstance(ctx_unrel_imm.exception, GameListingFieldOptionConflictError)
        with self.session.no_autoflush:
            self.assertEqual(gp.draft_revision, 1)
            self.assertFalse(any(isinstance(o, GameListingFieldOption) for o in self.session.new))
            self.assertFalse(any(isinstance(o, AuditLog) for o in self.session.new))
        self.session.rollback()

        # 3. Genuine target-option creation invariant failure from model hook (`_validate_option_field_consistency_and_type`)
        # -> translates to GameListingFieldOptionConflictError preserving ValueError cause and restoring staged state.
        with patch('app.services.catalogue.field_option_service._assert_option_capable_field'):
            self.session.execute(
                text("UPDATE game_listing_fields SET field_type = 'text' WHERE id = :fid"),
                {'fid': select_field.id.hex if not self.is_postgresql else str(select_field.id)},
            )
            self.session.expire(select_field)
            with self.assertRaises(GameListingFieldOptionConflictError) as ctx_target_inv:
                create_game_listing_field_option(
                    select_field.id,
                    'hook_target_fail',
                    'Hook Target Fail',
                    session=self.session,
                )
            self.assertIsInstance(ctx_target_inv.exception.__cause__, ValueError)
            with self.session.no_autoflush:
                self.assertEqual(gp.draft_revision, 1)
                self.assertFalse(any(isinstance(o, GameListingFieldOption) for o in self.session.new))
                self.assertFalse(any(isinstance(o, AuditLog) for o in self.session.new))
        self.session.rollback()

    # ------------------------------------------------------------------
    # 15H. Transaction Ownership (Standalone vs Caller-Owned Sessions)
    # ------------------------------------------------------------------

    def test_caller_owned_session_never_commits_rolls_back_or_closes_and_preserves_unrelated_work(self):
        caller = self._new_caller_session()
        with caller.begin_nested():
            actor = self._create_actor(session=caller)
            game = self._create_game(session=caller)
            plat = self._create_platform(session=caller)
            gp = self._create_gp(game, plat, draft_revision=1, session=caller)
            field = self._create_field(game, field_key='tx_field', field_type=FieldType.SELECT, session=caller)
        caller.commit()

        unrelated_game = Game(
            id=uuid.uuid4(),
            name='Caller Unrelated',
            slug='caller-unrelated',
            is_active=True,
            display_order=0,
        )
        caller.add(unrelated_game)

        with patch.object(caller, 'commit', wraps=caller.commit) as spy_commit, \
                patch.object(caller, 'rollback', wraps=caller.rollback) as spy_rollback, \
                patch.object(caller, 'close', wraps=caller.close) as spy_close, \
                patch.object(caller, 'begin_nested', wraps=caller.begin_nested) as spy_begin_nested:
            snap = create_game_listing_field_option(
                field.id,
                'tx_opt',
                'TX Option',
                actor_user_id=actor.id,
                session=caller,
            )
            update_game_listing_field_option(
                snap.id,
                option_label='TX Option Updated',
                session=caller,
            )
            set_game_listing_field_option_active(snap.id, False, session=caller)

            spy_commit.assert_not_called()
            spy_rollback.assert_not_called()
            spy_close.assert_not_called()
            spy_begin_nested.assert_not_called()

        # Unrelated caller ORM work remains intact inside caller's open transaction.
        self.assertIsNotNone(caller.get(Game, unrelated_game.id))

        # Outer rollback removes option, revision bump, unrelated uncommitted work, and audit rows.
        caller.rollback()
        self.assertIsNone(caller.get(Game, unrelated_game.id))
        self.assertIsNone(caller.get(GameListingFieldOption, snap.id))
        self.assertEqual(len(self._get_option_audits(snap.id, session=caller)), 0)
        caller.refresh(gp)
        self.assertEqual(gp.draft_revision, 1)

        # When a flush fails mid-Phase-2, caller Session enters PendingRollbackError until caller rolls back,
        # and then recovers cleanly.
        opt_for_fail = create_game_listing_field_option(field.id, 'rec_opt', 'Recovery', session=caller)
        caller.commit()
        unrelated_persisted = Game(
            id=uuid.uuid4(),
            name='Recovery Unrelated',
            slug='recovery-unrelated',
            is_active=True,
            display_order=0,
        )
        caller.add(unrelated_persisted)

        def _force_phase2_fail(_mapper, connection, target):
            if target.id == opt_for_fail.id:
                game_tbl = Game.__table__
                connection.execute(
                    game_tbl.insert().values(
                        id=uuid.uuid4(),
                        name='Dup Recovery',
                        slug='recovery-unrelated',
                        is_active=True,
                        display_order=0,
                    )
                )

        event.listen(GameListingFieldOption, 'before_delete', _force_phase2_fail)
        try:
            with self.assertRaises(GameListingFieldOptionPersistenceError):
                delete_game_listing_field_option(opt_for_fail.id, session=caller)
            with self.assertRaises(PendingRollbackError):
                caller.execute(select(Game.id).limit(1)).all()
            caller.rollback()
            self.assertIsNotNone(caller.get(GameListingFieldOption, opt_for_fail.id))
        finally:
            event.remove(GameListingFieldOption, 'before_delete', _force_phase2_fail)

    def test_standalone_mode_commits_atomically_and_rolls_back_on_failure(self):
        with self.session.begin_nested():
            actor = self._create_actor()
            game = self._create_game()
            plat = self._create_platform()
            gp = self._create_gp(game, plat, draft_revision=1)
            field = self._create_field(game, field_key='standalone_f', field_type=FieldType.SELECT)
        self.session.commit()

        orig_close = Session.close
        closed_sessions: list[Session] = []

        def _spy_close(session_self):
            closed_sessions.append(session_self)
            return orig_close(session_self)

        with patch.object(Session, 'close', _spy_close):
            created = create_game_listing_field_option(
                field.id,
                'standalone_opt',
                'Standalone Option',
                actor_user_id=actor.id,
            )
            fetched = get_game_listing_field_option(created.id)
            self.assertEqual(fetched.option_label, 'Standalone Option')

            # Failure in standalone mode rolls back cleanly and still closes its Session.
            with patch(
                'app.services.catalogue.field_option_service.record_audit_event',
                side_effect=AuditLoggingPersistenceError("standalone boom"),
            ):
                with self.assertRaises(GameListingFieldOptionPersistenceError):
                    update_game_listing_field_option(created.id, option_label='Should Not Persist')

            self.assertGreaterEqual(len(closed_sessions), 3)
            self.assertTrue(all(not s.in_transaction() for s in closed_sessions))

        still_orig = get_game_listing_field_option(created.id)
        self.assertEqual(still_orig.option_label, 'Standalone Option')
        self.session.refresh(gp)
        self.assertEqual(gp.draft_revision, 2)
        self.assertEqual(len(self._get_option_audits(created.id)), 1)

        delete_game_listing_field_option(created.id, actor_user_id=actor.id)
        with self.assertRaises(GameListingFieldOptionNotFoundError):
            get_game_listing_field_option(created.id)

    # ------------------------------------------------------------------
    # 15I. Field Deletion Guard Sanity With Existing Options
    # ------------------------------------------------------------------

    def test_field_deletion_still_blocked_while_option_exists_until_option_deleted(self):
        with self.session.begin_nested():
            game = self._create_game()
            plat = self._create_platform()
            self._create_gp(game, plat)
            field = self._create_field(game, field_key='dep_check', field_type=FieldType.SELECT)
        self.session.commit()

        opt = create_game_listing_field_option(field.id, 'opt1', 'Option 1', session=self.session)
        from app.services.catalogue import GameListingFieldDependencyError

        with self.assertRaises(GameListingFieldDependencyError):
            delete_game_listing_field(field.id, session=self.session)

        delete_game_listing_field_option(opt.id, session=self.session)
        delete_game_listing_field(field.id, session=self.session)


@unittest.skipUnless(
    bool(os.getenv('TEST_DATABASE_URL', '').strip()),
    "PostgreSQL two-thread concurrency tests require TEST_DATABASE_URL set to an approved disposable database.",
)
class TestZCatalogueFieldOptionPostgresConcurrency(unittest.TestCase):
    """
    Section 15K — Two-thread real PostgreSQL concurrency and locking tests.

    Each thread creates, owns, and closes its own independent SQLAlchemy `Session`
    connected to a verified disposable PostgreSQL database (`ggx_cat_*` /
    `ggx_disposable_*` / `ggx_models_*`).
    """

    app = None
    _real_engine = None

    @classmethod
    def setUpClass(cls):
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
                _assert_disposable_pg_database(current_db, context='Concurrency.setUpClass')
                rev = conn.execute(
                    text("SELECT version_num FROM alembic_version;")
                ).scalar_one_or_none()
                if rev != EXPECTED_CATALOGUE_MIGRATION_REVISION:
                    raise RuntimeError(
                        f"{current_db} Alembic revision is '{rev}', expected "
                        f"'{EXPECTED_CATALOGUE_MIGRATION_REVISION}'."
                    )
        cls.app = app

    @classmethod
    def tearDownClass(cls):
        if cls.app is not None:
            with cls.app.app_context():
                db.session.remove()
                if cls._real_engine is not None:
                    cls._real_engine.dispose()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self._cleanup_ids: dict[str, list[uuid.UUID]] = {
            'options': [],
            'overrides': [],
            'fields': [],
            'gps': [],
            'games': [],
            'platforms': [],
            'users': [],
        }

    def tearDown(self):
        # Clean up committed rows created during concurrency tests where mutable.
        # Note: GamePlatformConfigVersion trigger prevents deletion of snapshots,
        # so rows anchored by a snapshot remain harmlessly in this disposable DB,
        # which is dropped immediately at the end of the verification run.
        s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            if self._cleanup_ids['overrides']:
                s.execute(
                    delete(GamePlatformFieldOptionOverride).where(
                        GamePlatformFieldOptionOverride.id.in_(self._cleanup_ids['overrides'])
                    )
                )
            if self._cleanup_ids['options']:
                s.execute(
                    delete(GameListingFieldOption).where(
                        GameListingFieldOption.id.in_(self._cleanup_ids['options'])
                    )
                )
            if self._cleanup_ids['fields']:
                s.execute(
                    delete(GameListingField).where(
                        GameListingField.id.in_(self._cleanup_ids['fields'])
                    )
                )
            if self._cleanup_ids['gps']:
                s.execute(
                    delete(GamePlatform).where(
                        GamePlatform.id.in_(self._cleanup_ids['gps'])
                    )
                )
            if self._cleanup_ids['games']:
                s.execute(
                    delete(Game).where(Game.id.in_(self._cleanup_ids['games']))
                )
            if self._cleanup_ids['platforms']:
                s.execute(
                    delete(Platform).where(Platform.id.in_(self._cleanup_ids['platforms']))
                )
            if self._cleanup_ids['users']:
                s.execute(
                    delete(User).where(User.id.in_(self._cleanup_ids['users']))
                )
            s.commit()
        finally:
            s.close()

    def _wait_until_blocked_by(
        self,
        blocker_pid: int,
        blocked_pid: int,
        timeout: float = 5.0,
    ) -> None:
        deadline = time.monotonic() + timeout
        probe = Session(bind=self._real_engine)
        try:
            while time.monotonic() < deadline:
                pids = probe.execute(
                    text("SELECT pg_blocking_pids(:pid);"),
                    {'pid': blocked_pid},
                ).scalar_one()
                if blocker_pid in (pids or []):
                    return
                time.sleep(0.02)
        finally:
            probe.close()
        raise AssertionError(
            f"Timed out waiting for PostgreSQL backend PID {blocker_pid} to block PID {blocked_pid}."
        )

    def _seed_field_and_option(self, *, create_option: bool = True, published: bool = False):
        s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            suffix = uuid.uuid4().hex[:8]
            game = Game(id=uuid.uuid4(), name=f'PG Game {suffix}', slug=f'pg-g-{suffix}', is_active=True, display_order=0)
            plat = Platform(id=uuid.uuid4(), name=f'PG Plat {suffix}', slug=f'pg-p-{suffix}', is_active=True, display_order=0)
            gp = GamePlatform(
                id=uuid.uuid4(),
                game_id=game.id,
                platform_id=plat.id,
                is_active=True,
                current_config_version=0,
                draft_revision=1,
            )
            field = GameListingField(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=None,
                scope=FieldScope.GAME,
                field_key=f'pg_field_{suffix}',
                label='PG Field',
                field_type=FieldType.SELECT,
                is_active=True,
                display_order=0,
            )
            s.add_all([game, plat, gp, field])
            s.flush()
            opt = None
            if create_option:
                opt = GameListingFieldOption(
                    id=uuid.uuid4(),
                    field_id=field.id,
                    option_value='conc_opt',
                    option_label='Initial Label',
                    display_order=1,
                    is_active=True,
                )
                s.add(opt)
                s.flush()
                if published:
                    ts = datetime.now(timezone.utc)
                    with authorize_first_publication(s, [opt], ts):
                        opt.first_published_at = ts
                        s.flush()
            s.commit()
            self._cleanup_ids['games'].append(game.id)
            self._cleanup_ids['platforms'].append(plat.id)
            self._cleanup_ids['gps'].append(gp.id)
            self._cleanup_ids['fields'].append(field.id)
            if opt is not None:
                self._cleanup_ids['options'].append(opt.id)
            return game.id, gp.id, field.id, (opt.id if opt is not None else None)
        finally:
            s.close()

    def test_pg_concurrent_duplicate_option_value_creation(self):
        game_id, _gp_id, field_id, _ = self._seed_field_and_option(create_option=False)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                worker_pid_holder.append(int(pid_a))
                # Preload Game/Field in Session A before Session B mutates
                session_a.get(GameListingField, field_id)
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                create_game_listing_field_option(
                    field_id,
                    'rare_drop',
                    'Worker Rare',
                    session=session_a,
                )
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                session_a.rollback()
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            # Main locks Game row first, creates duplicate option, keeps txn open.
            session_b.execute(
                select(Game).where(Game.id == game_id).with_for_update()
            ).scalar_one()
            created_b = create_game_listing_field_option(
                field_id,
                'rare_drop',
                'Main Rare',
                session=session_b,
            )
            self._cleanup_ids['options'].append(created_b.id)
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], GameListingFieldOptionConflictError)

    def test_pg_concurrent_option_value_update_after_publication_sees_refreshed_state(self):
        game_id, _gp_id, _field_id, opt_id = self._seed_field_and_option(create_option=True)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                worker_pid_holder.append(int(pid_a))
                loaded = session_a.get(GameListingFieldOption, opt_id)
                assert loaded is not None and loaded.first_published_at is None
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                update_game_listing_field_option(
                    opt_id,
                    option_value='stale_attempt',
                    session=session_a,
                )
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                session_a.rollback()
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(
                select(Game).where(Game.id == game_id).with_for_update()
            ).scalar_one()
            opt_b = session_b.get(GameListingFieldOption, opt_id)
            ts = datetime.now(timezone.utc)
            with authorize_first_publication(session_b, [opt_b], ts):
                opt_b.first_published_at = ts
                session_b.flush()
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], GameListingFieldOptionConflictError)

    def test_pg_concurrent_status_and_label_update_reads_fresh_committed_state(self):
        game_id, gp_id, _field_id, opt_id = self._seed_field_and_option(create_option=True)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_results: list[GameListingFieldOptionSnapshot] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                worker_pid_holder.append(int(pid_a))
                # Preload stale label & active=True
                loaded = session_a.get(GameListingFieldOption, opt_id)
                assert loaded is not None and loaded.option_label == 'Initial Label'
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                res = set_game_listing_field_option_active(opt_id, False, session=session_a)
                session_a.commit()
                worker_results.append(res)
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(
                select(Game).where(Game.id == game_id).with_for_update()
            ).scalar_one()
            update_game_listing_field_option(
                opt_id,
                option_label='Committed Label B',
                session=session_b,
            )
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(worker_errors, [])
        self.assertEqual(len(worker_results), 1)
        # Worker refreshed label from B via populate_existing=True instead of stale initial value!
        self.assertEqual(worker_results[0].option_label, 'Committed Label B')
        self.assertFalse(worker_results[0].is_active)
        verify_s = Session(bind=self._real_engine)
        try:
            gp = verify_s.get(GamePlatform, gp_id)
            self.assertEqual(gp.draft_revision, 3)
        finally:
            verify_s.close()

    def test_pg_concurrent_delete_blocked_when_option_published_concurrently(self):
        game_id, _gp_id, _field_id, opt_id = self._seed_field_and_option(create_option=True)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                worker_pid_holder.append(int(pid_a))
                loaded = session_a.get(GameListingFieldOption, opt_id)
                assert loaded is not None and loaded.first_published_at is None
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                delete_game_listing_field_option(opt_id, session=session_a)
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                session_a.rollback()
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(
                select(Game).where(Game.id == game_id).with_for_update()
            ).scalar_one()
            opt_b = session_b.get(GameListingFieldOption, opt_id)
            ts = datetime.now(timezone.utc)
            with authorize_first_publication(session_b, [opt_b], ts):
                opt_b.first_published_at = ts
                session_b.flush()
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], GameListingFieldOptionDependencyError)

    def test_pg_concurrent_delete_blocked_when_mode_a_override_committed_concurrently(self):
        game_id, gp_id, field_id, opt_id = self._seed_field_and_option(create_option=True)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                worker_pid_holder.append(int(pid_a))
                session_a.get(GameListingFieldOption, opt_id)
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                delete_game_listing_field_option(opt_id, session=session_a)
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                session_a.rollback()
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(
                select(Game).where(Game.id == game_id).with_for_update()
            ).scalar_one()
            ov = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game_id,
                game_platform_id=gp_id,
                field_id=field_id,
                option_id=opt_id,
                is_excluded=True,
            )
            session_b.add(ov)
            session_b.flush()
            self._cleanup_ids['overrides'].append(ov.id)
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], GameListingFieldOptionDependencyError)

    def test_pg_concurrent_common_option_creation_collides_with_mode_b_override(self):
        game_id, gp_id, field_id, _ = self._seed_field_and_option(create_option=False)

        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                worker_pid_holder.append(int(pid_a))
                session_a.get(GameListingField, field_id)
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                create_game_listing_field_option(
                    field_id,
                    'mode_b_race',
                    'Mode B Race',
                    session=session_a,
                )
            except BaseException as exc:
                worker_errors.append(exc)
            finally:
                session_a.rollback()
                session_a.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(
                select(Game).where(Game.id == game_id).with_for_update()
            ).scalar_one()
            ov_b = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game_id,
                game_platform_id=gp_id,
                field_id=field_id,
                option_id=None,
                added_option_value='mode_b_race',
                added_option_label='Mode B Added',
            )
            session_b.add(ov_b)
            session_b.flush()
            self._cleanup_ids['overrides'].append(ov_b.id)
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], GameListingFieldOptionConflictError)

    def test_pg_concurrent_common_option_update_collision_and_fanout(self):
        game_id, gp1_id, field_id, opt_id = self._seed_field_and_option(create_option=True)

        # Add a second GamePlatform and second common option on the same Game/Field.
        s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            suffix = uuid.uuid4().hex[:8]
            plat2 = Platform(id=uuid.uuid4(), name=f'PG Plat2 {suffix}', slug=f'pg-p2-{suffix}', is_active=True, display_order=1)
            gp2 = GamePlatform(
                id=uuid.uuid4(),
                game_id=game_id,
                platform_id=plat2.id,
                is_active=True,
                current_config_version=0,
                draft_revision=1,
            )
            opt2 = GameListingFieldOption(
                id=uuid.uuid4(),
                field_id=field_id,
                option_value='conc_opt_2',
                option_label='Second Option',
                display_order=2,
                is_active=True,
            )
            s.add_all([plat2, gp2, opt2])
            s.commit()
            gp2_id = gp2.id
            opt2_id = opt2.id
            self._cleanup_ids['platforms'].append(plat2.id)
            self._cleanup_ids['gps'].append(gp2.id)
            self._cleanup_ids['options'].append(opt2.id)
        finally:
            s.close()

        # Subcase A: Concurrent updates on two common options serialize via Game lock
        # so neither GamePlatform loses a draft_revision increment (1 -> 3 on both gp1 and gp2).
        worker_ready = threading.Event()
        release_worker = threading.Event()
        worker_pid_holder: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker_fanout():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                pid_a = int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one())
                worker_pid_holder.append(pid_a)
                session_a.get(GameListingFieldOption, opt2_id)
                worker_ready.set()
                if not release_worker.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                update_game_listing_field_option(opt2_id, option_label='Second Edited A', session=session_a)
                session_a.commit()
            except BaseException as exc:
                worker_errors.append(exc)
                session_a.rollback()
            finally:
                session_a.close()

        t = threading.Thread(target=_worker_fanout, daemon=True)
        t.start()
        self.assertTrue(worker_ready.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b.execute(select(Game).where(Game.id == game_id).with_for_update()).scalar_one()
            update_game_listing_field_option(opt_id, option_label='First Edited B', session=session_b)
            release_worker.set()
            self._wait_until_blocked_by(pid_b, worker_pid_holder[0])
            session_b.commit()
        finally:
            session_b.close()

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(worker_errors, [])
        verify_s = Session(bind=self._real_engine)
        try:
            self.assertEqual(verify_s.get(GamePlatform, gp1_id).draft_revision, 3)
            self.assertEqual(verify_s.get(GamePlatform, gp2_id).draft_revision, 3)
        finally:
            verify_s.close()

        # Subcase B: Draft option_value rename blocked when competing transaction commits colliding Mode B override.
        worker_ready2 = threading.Event()
        release_worker2 = threading.Event()
        worker_pid2: list[int] = []
        worker_errors2: list[BaseException] = []

        def _worker_rename():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                worker_pid2.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                session_a.get(GameListingFieldOption, opt_id)
                worker_ready2.set()
                if not release_worker2.wait(timeout=5.0):
                    raise TimeoutError("Main thread did not release worker.")
                update_game_listing_field_option(opt_id, option_value='rename_mode_b_race', session=session_a)
            except BaseException as exc:
                worker_errors2.append(exc)
            finally:
                session_a.rollback()
                session_a.close()

        t2 = threading.Thread(target=_worker_rename, daemon=True)
        t2.start()
        self.assertTrue(worker_ready2.wait(timeout=5.0))

        session_b2 = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            pid_b2 = int(session_b2.execute(text("SELECT pg_backend_pid();")).scalar_one())
            session_b2.execute(select(Game).where(Game.id == game_id).with_for_update()).scalar_one()
            ov_b = GamePlatformFieldOptionOverride(
                id=uuid.uuid4(),
                game_id=game_id,
                game_platform_id=gp2_id,
                field_id=field_id,
                option_id=None,
                added_option_value='rename_mode_b_race',
                added_option_label='Mode B Race',
            )
            session_b2.add(ov_b)
            session_b2.flush()
            self._cleanup_ids['overrides'].append(ov_b.id)
            release_worker2.set()
            self._wait_until_blocked_by(pid_b2, worker_pid2[0])
            session_b2.commit()
        finally:
            session_b2.close()

        t2.join(timeout=5.0)
        self.assertFalse(t2.is_alive())
        self.assertEqual(len(worker_errors2), 1)
        self.assertIsInstance(worker_errors2[0], GameListingFieldOptionConflictError)

    def test_pg_runtime_lock_ordering_sql_and_relation_locks(self):
        """
        Verify runtime SQL `FOR UPDATE` statement execution order
        (`games -> game_platforms (ORDER BY id ASC) -> game_listing_fields -> game_listing_field_options`)
        and observe PostgreSQL relation-level `RowShareLock` acquisition in `pg_locks`.
        """
        game_id, gp1_id, _field_id, opt_id = self._seed_field_and_option(create_option=True)
        s_extra = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            suffix = uuid.uuid4().hex[:8]
            plat2 = Platform(id=uuid.uuid4(), name=f'PG Ord2 {suffix}', slug=f'pg-ord2-{suffix}', is_active=True, display_order=2)
            gp2 = GamePlatform(
                id=uuid.uuid4(),
                game_id=game_id,
                platform_id=plat2.id,
                is_active=True,
                current_config_version=0,
                draft_revision=1,
            )
            s_extra.add_all([plat2, gp2])
            s_extra.commit()
            gp2_id = gp2.id
            self._cleanup_ids['platforms'].append(plat2.id)
            self._cleanup_ids['gps'].append(gp2.id)
        finally:
            s_extra.close()

        sql_sequence: list[tuple[str, bool]] = []

        def _capture_sql(_conn, _cursor, statement, _parameters, _context, _executemany):
            upper = statement.upper()
            if 'FOR UPDATE' in upper:
                for tbl in (
                    'games',
                    'game_platforms',
                    'game_listing_fields',
                    'game_listing_field_options',
                ):
                    if f'FROM {tbl.upper()}' in upper:
                        sql_sequence.append((tbl, 'ORDER BY GAME_PLATFORMS.ID ASC' in upper))
                        break

        s = Session(bind=self._real_engine, expire_on_commit=False)
        conn = s.connection()
        event.listen(conn.engine, 'before_cursor_execute', _capture_sql)
        try:
            pid = int(s.execute(text("SELECT pg_backend_pid();")).scalar_one())
            update_game_listing_field_option(
                opt_id,
                option_label='Lock Order Verified',
                session=s,
            )
            lock_rows = s.execute(
                text(
                    "SELECT c.relname, l.mode, l.granted "
                    "FROM pg_locks l "
                    "JOIN pg_class c ON c.oid = l.relation "
                    "WHERE l.pid = :pid AND l.locktype = 'relation' "
                    "AND c.relname IN ('games', 'game_platforms', 'game_listing_fields', 'game_listing_field_options');"
                ),
                {'pid': pid},
            ).fetchall()
            gp_rows = s.execute(
                select(GamePlatform.id)
                .where(GamePlatform.game_id == game_id)
                .order_by(GamePlatform.id.asc())
            ).scalars().all()
            s.commit()
        finally:
            event.remove(conn.engine, 'before_cursor_execute', _capture_sql)
            s.close()

        self.assertEqual(
            [tbl for tbl, _ in sql_sequence],
            ['games', 'game_platforms', 'game_listing_fields', 'game_listing_field_options'],
        )
        self.assertTrue(sql_sequence[1][1], "game_platforms FOR UPDATE query must order by id ASC")
        self.assertEqual(gp_rows, sorted([gp1_id, gp2_id]))
        locked_rels = {row[0] for row in lock_rows if row[2]}
        self.assertEqual(
            locked_rels,
            {'games', 'game_platforms', 'game_listing_fields', 'game_listing_field_options'},
        )


if __name__ == '__main__':
    unittest.main()
