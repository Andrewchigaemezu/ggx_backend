"""
Model, constraint, composite-FK, immutability, and dialect compatibility tests
for GGX Phase 3A Catalogue models.

Isolation:
- When `TEST_DATABASE_URL` is set, verifies it points strictly to local
  migrated PostgreSQL `ggx_test` (never `ggx_dev` or `DATABASE_URL`) and runs
  each test inside an outer transaction with savepoint isolation without calling
  `db.create_all()` or `db.drop_all()`.
- When `TEST_DATABASE_URL` is unset, initializes an isolated in-memory SQLite
  schema with `PRAGMA foreign_keys=ON` and per-test outer-transaction rollback.
"""
from datetime import date, datetime, timezone
from decimal import Decimal, localcontext
import hashlib
import importlib.util
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid
import warnings

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import delete, event, inspect, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, configure_mappers

from app.extensions import db
import app.models  # noqa: F401 - register all models on db.metadata
from app.models._catalogue_utils import (
    CatalogueImmutabilityError as _UtilsImmutabilityError,  # noqa: F401
    authorize_first_publication,
    validate_numeric_bound,
)
from app.models.game_platform import is_game_platform_published
from app.models import (
    CatalogueConfigVersionImmutabilityError,
    CatalogueImmutabilityError,
    FieldScope,
    FieldType,
    Game,
    GameListingField,
    GameListingFieldOption,
    GamePlatform,
    GamePlatformConfigVersion,
    GamePlatformFieldOptionOverride,
    GamePlatformFieldOverride,
    Platform,
    User,
)

EXPECTED_CATALOGUE_MIGRATION_REVISION = 'd8b4e2a19f03'


def _normalize_postgres_url(raw_url: str) -> str:
    if raw_url.startswith('postgres://'):
        return raw_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if raw_url.startswith('postgresql://') and not raw_url.startswith('postgresql+psycopg://'):
        return raw_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    return raw_url


class BaseCatalogueModelTestCase(unittest.TestCase):
    """Base test harness supporting SQLite in-memory and migrated PostgreSQL `ggx_test`."""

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
            allowed_pg_db = (
                target_db == 'ggx_test'
                or target_db.startswith('ggx_cat_')
                or target_db.startswith('ggx_mig_')
            )
            if (
                'ggx_dev' in trimmed
                or (dev_db_url and trimmed == dev_db_url.strip())
                or not parsed.scheme.startswith('postgresql')
                or not allowed_pg_db
            ):
                raise RuntimeError(
                    "SAFETY ERROR: TEST_DATABASE_URL must point strictly to 'ggx_test' or a disposable 'ggx_cat_*' / 'ggx_mig_*' database."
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
                    if (
                        current_db == 'ggx_dev'
                        or not (
                            current_db == 'ggx_test'
                            or current_db.startswith('ggx_cat_')
                            or current_db.startswith('ggx_mig_')
                        )
                    ):
                        raise RuntimeError(
                            f"SAFETY ERROR: Active database is '{current_db}', expected 'ggx_test' or disposable 'ggx_cat_*'/'ggx_mig_*'."
                        )
                    rev = conn.execute(text("SELECT version_num FROM alembic_version;")).scalar_one_or_none()
                    if rev != EXPECTED_CATALOGUE_MIGRATION_REVISION:
                        raise RuntimeError(
                            f"{current_db} Alembic revision is '{rev}', expected '{EXPECTED_CATALOGUE_MIGRATION_REVISION}'."
                        )
            else:
                @event.listens_for(cls._real_engine, 'connect')
                def _setup_sqlite(dbapi_connection, _connection_record):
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

    def _sql_uuid(self, value: uuid.UUID):
        """Format UUID parameter for raw SQL text() across PostgreSQL and SQLite."""
        return value if self.is_postgresql else value.hex

    def _create_user(self, suffix: str = 'admin') -> User:
        unique = f"{suffix}_{uuid.uuid4().hex[:8]}"
        user = User(
            email=f'{unique}@example.com',
            username=unique,
            password_hash='scrypt:32768:8:1$testsalt$testhash',
            first_name='Catalogue',
            last_name='Admin',
        )
        with self.session.begin_nested():
            self.session.add(user)
            self.session.flush()
        return user

    def _create_game(self, name: str = 'eFootball', slug: str = 'efootball') -> Game:
        game = Game(name=name, slug=slug)
        with self.session.begin_nested():
            self.session.add(game)
            self.session.flush()
        return game

    def _create_platform(self, name: str = 'PlayStation', slug: str = 'playstation') -> Platform:
        platform = Platform(name=name, slug=slug)
        with self.session.begin_nested():
            self.session.add(platform)
            self.session.flush()
        return platform

    def _create_game_platform(self, game: Game, platform: Platform) -> GamePlatform:
        gp = GamePlatform(game_id=game.id, platform_id=platform.id)
        with self.session.begin_nested():
            self.session.add(gp)
            self.session.flush()
        return gp


class CatalogueModelCoreTests(BaseCatalogueModelTestCase):
    """Covers construction, defaults, UUIDs, mapper configuration, and uniqueness."""

    def test_mapper_configuration_emits_no_warnings(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            configure_mappers()
        sa_warnings = [w for w in caught if 'SAWarning' in str(w.category.__name__) or 'overlaps' in str(w.message)]
        self.assertEqual(sa_warnings, [])

    def test_defaults_uuids_and_revision_initial_state(self):
        game = self._create_game('Call of Duty', 'call-of-duty')
        platform = self._create_platform('Xbox', 'xbox')
        gp = self._create_game_platform(game, platform)

        self.assertIsInstance(game.id, uuid.UUID)
        self.assertIsInstance(platform.id, uuid.UUID)
        self.assertIsInstance(gp.id, uuid.UUID)
        self.assertTrue(game.is_active)
        self.assertTrue(platform.is_active)
        self.assertTrue(gp.is_active)
        self.assertEqual(gp.current_config_version, 0)
        self.assertEqual(gp.draft_revision, 1)
        self.assertIsNone(gp.published_revision)
        self.assertTrue(gp.has_unpublished_changes)

        # Common field defaults & all seven field types
        for idx, ftype in enumerate(FieldType.ALL):
            field = GameListingField(
                game_id=game.id,
                field_key=f'field_{ftype}_{idx}',
                label=f'Field {ftype}',
                field_type=ftype,
            )
            with self.session.begin_nested():
                self.session.add(field)
                self.session.flush()
            self.assertIsInstance(field.id, uuid.UUID)
            self.assertEqual(field.scope, FieldScope.GAME)
            self.assertIsNone(field.game_platform_id)
            self.assertFalse(field.is_required)
            self.assertTrue(field.is_active)
            self.assertEqual(field.display_order, 0)

        with self.assertRaises(ValueError):
            GameListingField(
                game_id=game.id,
                field_key='bad_type',
                label='Bad Type',
                field_type='weapon_skin',
            )

    def test_zero_active_fields_config_version_allowed(self):
        game = self._create_game()
        platform = self._create_platform()
        gp = self._create_game_platform(game, platform)
        user = self._create_user()

        snapshot = {'game_id': str(game.id), 'game_platform_id': str(gp.id), 'fields': []}
        digest = hashlib.sha256(b'{"fields":[]}').hexdigest()
        version = GamePlatformConfigVersion(
            game_platform_id=gp.id,
            version_number=1,
            draft_revision_at_publish=1,
            schema_snapshot=snapshot,
            schema_hash=digest,
            created_by=user.id,
        )
        with self.session.begin_nested():
            self.session.add(version)
            self.session.flush()

        self.assertEqual(version.schema_snapshot['fields'], [])

    def test_case_insensitive_and_scoped_uniqueness(self):
        g1 = self._create_game('Valorant', 'valorant')
        p1 = self._create_platform('PC', 'pc')
        p2 = self._create_platform('Console', 'console')
        gp1 = self._create_game_platform(g1, p1)
        gp2 = self._create_game_platform(g1, p2)

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(Game(name='VALORANT', slug='valorant-2'))
                self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(Game(name='Valorant Copy', slug='valorant'))
                self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(Platform(name='pc', slug='pc-alt'))
                self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(GamePlatform(game_id=g1.id, platform_id=p1.id))
                self.session.flush()

        # Common field key uniqueness per game
        common = GameListingField(
            game_id=g1.id,
            field_key='account_rank',
            label='Account Rank',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add(common)
            self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(
                    GameListingField(
                        game_id=g1.id,
                        field_key='ACCOUNT_RANK',
                        label='Dup Rank',
                        field_type=FieldType.TEXT,
                    )
                )
                self.session.flush()

        # Two platforms can each have their own platform-scoped field with the same key
        pf1 = GameListingField(
            game_id=g1.id,
            game_platform_id=gp1.id,
            field_key='platform_handle',
            label='Riot ID',
            field_type=FieldType.TEXT,
        )
        pf2 = GameListingField(
            game_id=g1.id,
            game_platform_id=gp2.id,
            field_key='platform_handle',
            label='PSN/Xbox Tag',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add_all([pf1, pf2])
            self.session.flush()

        # Duplicate platform-scoped key on the same GamePlatform fails
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(
                    GameListingField(
                        game_id=g1.id,
                        game_platform_id=gp1.id,
                        field_key='PLATFORM_HANDLE',
                        label='Dup',
                        field_type=FieldType.TEXT,
                    )
                )
                self.session.flush()


class CatalogueIntegrityAndOverrideTests(BaseCatalogueModelTestCase):
    """Covers composite FKs, option dual-mode constraints, and immutability rules."""

    def test_composite_foreign_keys_block_cross_game_and_invalid_scope_links(self):
        g1 = self._create_game('Game One', 'game-one')
        g2 = self._create_game('Game Two', 'game-two')
        p1 = self._create_platform('PS5', 'ps5')
        gp1 = self._create_game_platform(g1, p1)
        gp2 = self._create_game_platform(g2, p1)

        # Platform-specific field referencing g1 with gp2 (belongs to g2) fails ORM validation
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GameListingField(
                        game_id=g1.id,
                        game_platform_id=gp2.id,
                        scope=FieldScope.GAME_PLATFORM,
                        field_key='mismatch_key',
                        label='Mismatch',
                        field_type=FieldType.TEXT,
                    )
                )
                self.session.flush()

        # Direct SQL bypass still fails composite FK fk_glf_gp_id_game_id
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text(
                        "INSERT INTO game_listing_fields "
                        "(id, game_id, game_platform_id, scope, field_key, label, field_type) "
                        "VALUES (:id, :gid, :gpid, 'game_platform', 'sql_mismatch_key', 'Mismatch', 'text')"
                    ),
                    {'id': self._sql_uuid(uuid.uuid4()), 'gid': self._sql_uuid(g1.id), 'gpid': self._sql_uuid(gp2.id)},
                )

        # Create common field on g1 and platform-specific field on g1/gp1
        common_g1 = GameListingField(
            game_id=g1.id,
            field_key='server_region',
            label='Region',
            field_type=FieldType.SELECT,
        )
        platform_only_g1 = GameListingField(
            game_id=g1.id,
            game_platform_id=gp1.id,
            field_key='psn_tier',
            label='PSN Tier',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add_all([common_g1, platform_only_g1])
            self.session.flush()

        # Cross-game field override (gp2 overriding common_g1) fails ORM validation & DB FK
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOverride(
                        game_id=g2.id,
                        game_platform_id=gp2.id,
                        field_id=common_g1.id,
                        label_override='Hijacked',
                    )
                )
                self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text(
                        "INSERT INTO game_platform_field_overrides "
                        "(id, game_id, game_platform_id, field_id, parent_scope, label_override) "
                        "VALUES (:id, :gid, :gpid, :fid, 'game', 'Hijacked')"
                    ),
                    {
                        'id': self._sql_uuid(uuid.uuid4()),
                        'gid': self._sql_uuid(g2.id),
                        'gpid': self._sql_uuid(gp2.id),
                        'fid': self._sql_uuid(common_g1.id),
                    },
                )

        # Overriding a platform-specific field fails ORM validation & parent_scope='game' DB FK
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOverride(
                        game_id=g1.id,
                        game_platform_id=gp1.id,
                        field_id=platform_only_g1.id,
                        label_override='Invalid Scope',
                    )
                )
                self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text(
                        "INSERT INTO game_platform_field_overrides "
                        "(id, game_id, game_platform_id, field_id, parent_scope, label_override) "
                        "VALUES (:id, :gid, :gpid, :fid, 'game', 'Invalid Scope')"
                    ),
                    {
                        'id': self._sql_uuid(uuid.uuid4()),
                        'gid': self._sql_uuid(g1.id),
                        'gpid': self._sql_uuid(gp1.id),
                        'fid': self._sql_uuid(platform_only_g1.id),
                    },
                )

        # Cross-field option override (option belongs to other_select, field_id=common_g1) fails ORM & DB FK
        other_select = GameListingField(
            game_id=g1.id,
            field_key='account_tier',
            label='Tier',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add(other_select)
            self.session.flush()

        opt_other = GameListingFieldOption(
            field_id=other_select.id,
            option_value='gold',
            option_label='Gold',
        )
        with self.session.begin_nested():
            self.session.add(opt_other)
            self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOptionOverride(
                        game_id=g1.id,
                        game_platform_id=gp1.id,
                        field_id=common_g1.id,
                        option_id=opt_other.id,
                        is_excluded=True,
                    )
                )
                self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text(
                        "INSERT INTO game_platform_field_option_overrides "
                        "(id, game_id, game_platform_id, field_id, parent_scope, option_id, is_excluded) "
                        "VALUES (:id, :gid, :gpid, :fid, 'game', :oid, true)"
                    ),
                    {
                        'id': self._sql_uuid(uuid.uuid4()),
                        'gid': self._sql_uuid(g1.id),
                        'gpid': self._sql_uuid(gp1.id),
                        'fid': self._sql_uuid(common_g1.id),
                        'oid': self._sql_uuid(opt_other.id),
                    },
                )

    def test_option_attachment_and_dual_mode_override_constraints(self):
        game = self._create_game('eFootball 2', 'efootball-2')
        platform = self._create_platform('Mobile', 'mobile')
        gp = self._create_game_platform(game, platform)

        num_field = GameListingField(
            game_id=game.id,
            field_key='squad_rating',
            label='Squad Rating',
            field_type=FieldType.NUMBER,
            min_value=Decimal('0.0000'),
            max_value=Decimal('4000.0000'),
        )
        select_field = GameListingField(
            game_id=game.id,
            field_key='division',
            label='Division',
            field_type=FieldType.MULTI_SELECT,
            min_selections=1,
            max_selections=3,
        )
        with self.session.begin_nested():
            self.session.add_all([num_field, select_field])
            self.session.flush()

        # Cannot attach option to NUMBER field
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GameListingFieldOption(
                        field_id=num_field.id,
                        option_value='invalid',
                        option_label='Invalid',
                    )
                )
                self.session.flush()

        common_opt = GameListingFieldOption(
            field_id=select_field.id,
            option_value='div_1',
            option_label='Division 1',
            display_order=1,
        )
        with self.session.begin_nested():
            self.session.add(common_opt)
            self.session.flush()

        # Mode A: override / exclude inherited common option
        mode_a = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=select_field.id,
            option_id=common_opt.id,
            label_override='Mobile Div 1',
            display_order_override=0,
        )
        # Mode B: add platform-specific option without modifying common options
        mode_b = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=select_field.id,
            option_id=None,
            added_option_value='touch_league',
            added_option_label='Touch League',
            added_display_order=2,
        )
        with self.session.begin_nested():
            self.session.add_all([mode_a, mode_b])
            self.session.flush()

        self.assertFalse(mode_a.is_platform_addition)
        self.assertTrue(mode_b.is_platform_addition)

        # Invalid mixed mode rejected by ORM and DB CheckConstraint
        with self.assertRaises(ValueError):
            GamePlatformFieldOptionOverride(
                game_id=game.id,
                game_platform_id=gp.id,
                field_id=select_field.id,
                option_id=common_opt.id,
                added_option_value='illegal_mix',
                added_option_label='Illegal',
            )

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text(
                        "INSERT INTO game_platform_field_option_overrides "
                        "(id, game_id, game_platform_id, field_id, parent_scope, option_id, added_option_value, added_option_label) "
                        "VALUES (:id, :gid, :gpid, :fid, 'game', :oid, 'illegal_mix', 'Illegal')"
                    ),
                    {
                        'id': self._sql_uuid(uuid.uuid4()),
                        'gid': self._sql_uuid(game.id),
                        'gpid': self._sql_uuid(gp.id),
                        'fid': self._sql_uuid(select_field.id),
                        'oid': self._sql_uuid(common_opt.id),
                    },
                )

        # Mode B missing added label rejected
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOptionOverride(
                        game_id=game.id,
                        game_platform_id=gp.id,
                        field_id=select_field.id,
                        option_id=None,
                        added_option_value='missing_label',
                    )
                )
                self.session.flush()

        # Duplicate Mode B added_option_value for same (gp, field) rejected
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOptionOverride(
                        game_id=game.id,
                        game_platform_id=gp.id,
                        field_id=select_field.id,
                        option_id=None,
                        added_option_value='TOUCH_LEAGUE',
                        added_option_label='Duplicate',
                    )
                )
                self.session.flush()

    def test_published_field_and_option_immutability_and_deletion_rules(self):
        game = self._create_game('FIFA', 'fifa')
        platform = self._create_platform('PC', 'pc-fifa')
        gp = self._create_game_platform(game, platform)

        field = GameListingField(
            game_id=game.id,
            field_key='draft_key',
            label='Draft Label',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add(field)
            self.session.flush()

        # Draft field can change field_type and field_key before publication
        with self.session.begin_nested():
            field.field_type = FieldType.SELECT
            field.field_key = 'club_region'
            self.session.flush()

        option = GameListingFieldOption(
            field_id=field.id,
            option_value='eu_west',
            option_label='EU West',
        )
        added_opt = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=field.id,
            option_id=None,
            added_option_value='pc_asia',
            added_option_label='PC Asia',
        )
        with self.session.begin_nested():
            self.session.add_all([option, added_opt])
            self.session.flush()

        # Draft option_value can change before publication
        with self.session.begin_nested():
            option.option_value = 'europe_west'
            added_opt.added_option_value = 'pc_sea'
            self.session.flush()

        # Mark as published via authorized publication context
        now = datetime.now(timezone.utc)
        with self.session.begin_nested():
            with authorize_first_publication(
                self.session,
                [field, option, added_opt],
                now,
            ):
                field.first_published_at = now
                option.first_published_at = now
                added_opt.first_published_at = now
                self.session.flush()

        # Labels and display_order remain editable after publication
        with self.session.begin_nested():
            field.label = 'Updated Region Label'
            field.display_order = 5
            option.option_label = 'Europe West'
            added_opt.added_option_label = 'PC Southeast Asia'
            self.session.flush()

        # field_type, field_key, option_value, added_option_value become immutable
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                field.field_type = FieldType.TEXT
                self.session.flush()
        self.session.expire(field)

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                field.field_key = 'renamed_key'
                self.session.flush()
        self.session.expire(field)

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                option.option_value = 'renamed_opt'
                self.session.flush()
        self.session.expire(option)

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                added_opt.added_option_value = 'renamed_added'
                self.session.flush()
        self.session.expire(added_opt)

        # Published fields/options cannot be deleted; draft records can be deleted
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(field)
                self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(option)
                self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(added_opt)
                self.session.flush()

        # Unused draft field & option can be deleted cleanly
        draft_select = GameListingField(
            game_id=game.id,
            field_key='temp_draft',
            label='Temp Draft',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add(draft_select)
            self.session.flush()
            self.session.add(
                GameListingFieldOption(
                    field_id=draft_select.id,
                    option_value='temp_opt',
                    option_label='Temp Opt',
                )
            )
            self.session.flush()

        with self.session.begin_nested():
            self.session.delete(draft_select)
            self.session.flush()
        self.assertIsNone(self.session.get(GameListingField, draft_select.id))

    def test_config_version_immutability_and_dependency_deletion_rules(self):
        game = self._create_game('Apex', 'apex')
        platform = self._create_platform('Steam', 'steam')
        gp = self._create_game_platform(game, platform)
        creator = self._create_user('publisher')

        version = GamePlatformConfigVersion(
            game_platform_id=gp.id,
            version_number=1,
            draft_revision_at_publish=1,
            schema_snapshot={'version': 1, 'fields': []},
            schema_hash=hashlib.sha256(b'v1').hexdigest(),
            created_by=creator.id,
        )
        with self.session.begin_nested():
            self.session.add(version)
            self.session.flush()

        # ORM single update & delete blocked
        with self.assertRaises(CatalogueConfigVersionImmutabilityError):
            with self.session.begin_nested():
                version.schema_hash = hashlib.sha256(b'tampered').hexdigest()
                self.session.flush()
        self.session.expire(version)

        with self.assertRaises(CatalogueConfigVersionImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(version)
                self.session.flush()

        # ORM bulk update & delete blocked
        with self.assertRaises(CatalogueConfigVersionImmutabilityError):
            with self.session.begin_nested():
                self.session.execute(
                    update(GamePlatformConfigVersion)
                    .where(GamePlatformConfigVersion.id == version.id)
                    .values(version_number=99)
                )

        with self.assertRaises(CatalogueConfigVersionImmutabilityError):
            with self.session.begin_nested():
                self.session.execute(
                    delete(GamePlatformConfigVersion)
                    .where(GamePlatformConfigVersion.id == version.id)
                )

        # Deleting GamePlatform with published config versions is blocked before ORM cascades
        common_guard_field = GameListingField(
            game_id=game.id,
            field_key='common_guard',
            label='Common Guard',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add(common_guard_field)
            self.session.flush()
            ov_guard = GamePlatformFieldOverride(
                game_id=game.id,
                game_platform_id=gp.id,
                field_id=common_guard_field.id,
                label_override='Steam Label',
            )
            self.session.add(ov_guard)
            self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(gp)
                self.session.flush()
        self.session.expire(gp)
        self.assertIsNotNone(self.session.get(GamePlatformFieldOverride, ov_guard.id))

        # Direct SQL DELETE bypassing ORM is still blocked by ON DELETE RESTRICT
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text("DELETE FROM game_platforms WHERE id = :gpid"),
                    {'gpid': self._sql_uuid(gp.id)},
                )

        # Deleting creator user sets created_by to NULL cleanly without breaking snapshot
        with self.session.begin_nested():
            self.session.delete(creator)
            self.session.flush()
        self.session.refresh(version)
        self.assertIsNone(version.created_by)

        # PostgreSQL database-level trigger verification when running on ggx_test
        if self.is_postgresql:
            # Creator still exists -> setting created_by = NULL via SQL must be rejected
            other_user = self._create_user('still_exists')
            v2 = GamePlatformConfigVersion(
                game_platform_id=gp.id,
                version_number=2,
                draft_revision_at_publish=2,
                schema_snapshot={'version': 2, 'fields': []},
                schema_hash=hashlib.sha256(b'v2').hexdigest(),
                created_by=other_user.id,
            )
            with self.session.begin_nested():
                self.session.add(v2)
                self.session.flush()

            with self.assertRaises(Exception):
                with self.session.begin_nested():
                    self.session.execute(
                        text(
                            "UPDATE game_platform_config_versions "
                            "SET created_by = NULL WHERE id = :vid"
                        ),
                        {'vid': v2.id},
                    )

            with self.assertRaises(Exception) as upd_ctx:
                with self.session.begin_nested():
                    self.session.execute(
                        text(
                            "UPDATE game_platform_config_versions "
                            "SET version_number = 3 WHERE id = :vid"
                        ),
                        {'vid': version.id},
                    )
            self.assertIn('immutable', str(upd_ctx.exception).lower())

            with self.assertRaises(Exception) as del_ctx:
                with self.session.begin_nested():
                    self.session.execute(
                        text("DELETE FROM game_platform_config_versions WHERE id = :vid"),
                        {'vid': version.id},
                    )
            self.assertIn('immutable', str(del_ctx.exception).lower())

    def test_field_type_validation_compatibility_and_numeric_precision(self):
        game = self._create_game('Validation Game', 'validation-game')

        # Valid settings for each of the 7 supported field types
        valid_fields = [
            GameListingField(
                game_id=game.id,
                field_key='short_text_f',
                label='Short Text',
                field_type=FieldType.TEXT,
                min_length=2,
                max_length=50,
                regex_pattern=r'^[A-Za-z0-9_]+$',
            ),
            GameListingField(
                game_id=game.id,
                field_key='long_text_f',
                label='Long Text',
                field_type=FieldType.LONG_TEXT,
                min_length=10,
                max_length=2000,
            ),
            GameListingField(
                game_id=game.id,
                field_key='number_f',
                label='Numeric Field',
                field_type=FieldType.NUMBER,
                min_value='1.25',
                max_value=Decimal('999.9999'),
                allow_decimal=True,
            ),
            GameListingField(
                game_id=game.id,
                field_key='date_f',
                label='Date Field',
                field_type=FieldType.DATE,
                min_date=date(2020, 1, 1),
                max_date=date(2030, 12, 31),
            ),
            GameListingField(
                game_id=game.id,
                field_key='select_f',
                label='Select Field',
                field_type=FieldType.SELECT,
                min_selections=1,
                max_selections=1,
            ),
            GameListingField(
                game_id=game.id,
                field_key='multi_select_f',
                label='Multi Select Field',
                field_type=FieldType.MULTI_SELECT,
                min_selections=1,
                max_selections=4,
            ),
            GameListingField(
                game_id=game.id,
                field_key='boolean_f',
                label='Boolean Field',
                field_type=FieldType.BOOLEAN,
            ),
        ]
        with self.session.begin_nested():
            self.session.add_all(valid_fields)
            self.session.flush()

        num_field = valid_fields[2]
        self.assertEqual(num_field.min_value, Decimal('1.2500'))
        self.assertEqual(num_field.max_value, Decimal('999.9999'))

        # Incompatible type/rule combinations rejected at ORM level
        incompatible_specs = [
            {'field_type': FieldType.TEXT, 'min_value': Decimal('1')},
            {'field_type': FieldType.LONG_TEXT, 'allow_decimal': False},
            {'field_type': FieldType.NUMBER, 'min_length': 1},
            {'field_type': FieldType.NUMBER, 'regex_pattern': r'^\d+$'},
            {'field_type': FieldType.DATE, 'max_value': Decimal('10')},
            {'field_type': FieldType.SELECT, 'max_length': 20},
            {'field_type': FieldType.MULTI_SELECT, 'min_date': date(2025, 1, 1)},
            {'field_type': FieldType.BOOLEAN, 'min_length': 1},
            {'field_type': FieldType.BOOLEAN, 'min_value': Decimal('0')},
            {'field_type': FieldType.BOOLEAN, 'min_date': date(2025, 1, 1)},
            {'field_type': FieldType.BOOLEAN, 'max_selections': 1},
        ]
        for idx, kwargs in enumerate(incompatible_specs):
            with self.assertRaises(ValueError):
                GameListingField(
                    game_id=game.id,
                    field_key=f'bad_combo_{idx}',
                    label=f'Bad {idx}',
                    **kwargs,
                )

        # Changing draft field_type validates existing settings unless incompatible rules cleared
        draft_text = valid_fields[0]
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                draft_text.field_type = FieldType.NUMBER
                self.session.flush()
        self.session.expire(draft_text)

        with self.session.begin_nested():
            draft_text.field_type = FieldType.NUMBER
            draft_text.min_length = None
            draft_text.max_length = None
            draft_text.regex_pattern = None
            draft_text.min_value = 0
            draft_text.max_value = 100
            self.session.flush()
        self.assertEqual(draft_text.min_value, Decimal('0.0000'))
        self.assertEqual(draft_text.max_value, Decimal('100.0000'))

        # Numeric validation rejects booleans, non-numeric values, underscores, >4 decimals,
        # float artifacts, >14 integer digits, and reversed bounds; normalizes valid floats/0
        for bad_num in (True, False):
            with self.assertRaises(TypeError):
                GameListingField(
                    game_id=game.id,
                    field_key='bool_num',
                    label='Bool Num',
                    field_type=FieldType.NUMBER,
                    min_value=bad_num,
                )

        with self.assertRaises(TypeError):
            GameListingField(
                game_id=game.id,
                field_key='obj_num',
                label='Obj Num',
                field_type=FieldType.NUMBER,
                min_value={'bad': 1},
            )

        for bad_val in (
            'not-a-number',
            '',
            '1_000',
            '1.12345',
            Decimal('100000000000000'),
            10 ** 15,
            float(1e15),
            float('nan'),
            float('inf'),
            Decimal('Infinity'),
            0.1 + 0.2,  # binary float artifact exceeding 4 decimal places
        ):
            with self.assertRaises(ValueError):
                GameListingField(
                    game_id=game.id,
                    field_key='bad_num_val',
                    label='Bad Num Val',
                    field_type=FieldType.NUMBER,
                    max_value=bad_val,
                )

        norm_field = GameListingField(
            game_id=game.id,
            field_key='norm_float_field',
            label='Norm Float',
            field_type=FieldType.NUMBER,
            min_value=-0.0,
            max_value=0.125,
        )
        precise_field = GameListingField(
            game_id=game.id,
            field_key='precise_max_field',
            label='Precise Max',
            field_type=FieldType.NUMBER,
            min_value='1.12340',
            max_value=Decimal('99999999999999.9999'),
        )
        with self.session.begin_nested():
            self.session.add_all([norm_field, precise_field])
            self.session.flush()
        self.assertEqual(norm_field.min_value, Decimal('0.0000'))
        self.assertEqual(norm_field.max_value, Decimal('0.1250'))
        self.assertEqual(precise_field.min_value, Decimal('1.1234'))
        self.assertEqual(precise_field.max_value, Decimal('99999999999999.9999'))

        with self.assertRaises(ValueError):
            GameListingField(
                game_id=game.id,
                field_key='reversed_bounds',
                label='Reversed Bounds',
                field_type=FieldType.NUMBER,
                min_value=10,
                max_value=5,
            )

        # Database CheckConstraint rejects direct SQL incompatible settings
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text(
                        "INSERT INTO game_listing_fields "
                        "(id, game_id, scope, field_key, label, field_type, min_length) "
                        "VALUES (:id, :gid, 'game', 'sql_bad_bool', 'SQL Bad', 'boolean', 1)"
                    ),
                    {'id': self._sql_uuid(uuid.uuid4()), 'gid': self._sql_uuid(game.id)},
                )

    def test_first_publication_transaction_and_game_platform_deletion_cascades(self):
        game = self._create_game('Cascade Game', 'cascade-game')
        p1 = self._create_platform('Cascade P1', 'cascade-p1')
        p2 = self._create_platform('Cascade P2', 'cascade-p2')
        gp_draft = self._create_game_platform(game, p1)
        gp_with_field = self._create_game_platform(game, p2)

        common_f = GameListingField(
            game_id=game.id,
            field_key='tier_name',
            label='Tier',
            field_type=FieldType.SELECT,
        )
        platform_f = GameListingField(
            game_id=game.id,
            game_platform_id=gp_with_field.id,
            field_key='p2_tag',
            label='P2 Tag',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add_all([common_f, platform_f])
            self.session.flush()

        # Draft field_type change before publication works in same session; simultaneous
        # field_type change + first_published_at assignment in same flush is rejected
        draft_only = GameListingField(
            game_id=game.id,
            field_key='pre_pub_field',
            label='Pre Pub',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add(draft_only)
            self.session.flush()

        pub_ts_cascade = datetime.now(timezone.utc)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                with authorize_first_publication(self.session, draft_only, pub_ts_cascade):
                    draft_only.field_type = FieldType.LONG_TEXT
                    draft_only.first_published_at = pub_ts_cascade
                    self.session.flush()
        self.session.expire(draft_only)
        self.assertIsNone(draft_only.first_published_at)
        self.assertEqual(draft_only.field_type, FieldType.TEXT)

        # Sequential pre-publish draft edit -> publish succeeds when rollback doesn't undo it,
        # and if a publish savepoint rolls back, field remains unlocked in draft
        with self.assertRaises(RuntimeError):
            with self.session.begin_nested():
                with authorize_first_publication(self.session, draft_only, pub_ts_cascade):
                    draft_only.first_published_at = pub_ts_cascade
                    self.session.flush()
                    raise RuntimeError('Simulated publish failure')
        self.session.expire(draft_only)
        self.assertIsNone(draft_only.first_published_at)

        with self.session.begin_nested():
            draft_only.field_type = FieldType.LONG_TEXT
            self.session.flush()

        # Changing field_type away from SELECT while option override exists fails
        opt_ov = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp_draft.id,
            field_id=common_f.id,
            option_id=None,
            added_option_value='p1_exclusive',
            added_option_label='P1 Exclusive',
        )
        fov = GamePlatformFieldOverride(
            game_id=game.id,
            game_platform_id=gp_draft.id,
            field_id=common_f.id,
            label_override='P1 Tier',
        )
        with self.session.begin_nested():
            self.session.add_all([opt_ov, fov])
            self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                common_f.field_type = FieldType.TEXT
                self.session.flush()
        self.session.expire(common_f)

        # Unused draft GamePlatform (no platform_fields, no config_versions) deletes cleanly
        # and cleans up its draft field_overrides and option_overrides even when collections are unloaded
        gp_draft_id = gp_draft.id
        fov_id = fov.id
        opt_ov_id = opt_ov.id
        self.session.expire(gp_draft)
        with self.session.begin_nested():
            self.session.delete(gp_draft)
            self.session.flush()
        self.assertIsNone(self.session.get(GamePlatform, gp_draft_id))
        self.assertIsNone(self.session.get(GamePlatformFieldOverride, fov_id))
        self.assertIsNone(self.session.get(GamePlatformFieldOptionOverride, opt_ov_id))

        # Loaded draft GamePlatform child collections also delete cleanly
        p_draft_loaded = self._create_platform('Cascade P3 Loaded', 'cascade-p3-loaded')
        gp_draft_loaded = self._create_game_platform(game, p_draft_loaded)
        fov_loaded = GamePlatformFieldOverride(
            game_id=game.id,
            game_platform_id=gp_draft_loaded.id,
            field_id=common_f.id,
            label_override='Loaded Label',
        )
        opt_ov_loaded = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp_draft_loaded.id,
            field_id=common_f.id,
            option_id=None,
            added_option_value='loaded_add',
            added_option_label='Loaded Add',
        )
        with self.session.begin_nested():
            self.session.add_all([fov_loaded, opt_ov_loaded])
            self.session.flush()
        self.session.refresh(gp_draft_loaded)
        _ = list(gp_draft_loaded.field_overrides)
        _ = list(gp_draft_loaded.option_overrides)
        gp_loaded_id = gp_draft_loaded.id
        fov_loaded_id = fov_loaded.id
        opt_ov_loaded_id = opt_ov_loaded.id
        with self.session.begin_nested():
            self.session.delete(gp_draft_loaded)
            self.session.flush()
        self.assertIsNone(self.session.get(GamePlatform, gp_loaded_id))
        self.assertIsNone(self.session.get(GamePlatformFieldOverride, fov_loaded_id))
        self.assertIsNone(self.session.get(GamePlatformFieldOptionOverride, opt_ov_loaded_id))

        # Unused draft GameListingField and GameListingFieldOption delete cleanly
        # with both unloaded and loaded child collections
        p_draft_field_ov = self._create_platform('Cascade Field Ov Plat', 'cascade-fov-plat')
        gp_field_ov = self._create_game_platform(game, p_draft_field_ov)
        for load_collections in (False, True):
            draft_select = GameListingField(
                game_id=game.id,
                field_key=f'draft_select_cascade_{load_collections}',
                label='Draft Select Cascade',
                field_type=FieldType.SELECT,
            )
            with self.session.begin_nested():
                self.session.add(draft_select)
                self.session.flush()
            d_opt = GameListingFieldOption(
                field_id=draft_select.id,
                option_value='d_opt',
                option_label='D Opt',
            )
            with self.session.begin_nested():
                self.session.add(d_opt)
                self.session.flush()
            d_fov = GamePlatformFieldOverride(
                game_id=game.id,
                game_platform_id=gp_field_ov.id,
                field_id=draft_select.id,
                label_override='Draft Field Ov',
            )
            d_mode_a = GamePlatformFieldOptionOverride(
                game_id=game.id,
                game_platform_id=gp_field_ov.id,
                field_id=draft_select.id,
                option_id=d_opt.id,
                is_excluded=True,
            )
            d_mode_b = GamePlatformFieldOptionOverride(
                game_id=game.id,
                game_platform_id=gp_field_ov.id,
                field_id=draft_select.id,
                option_id=None,
                added_option_value=f'd_add_{load_collections}',
                added_option_label='D Add',
            )
            with self.session.begin_nested():
                self.session.add_all([d_fov, d_mode_a, d_mode_b])
                self.session.flush()

            if load_collections:
                self.session.refresh(draft_select)
                _ = list(draft_select.options)
                _ = list(draft_select.field_overrides)
                _ = list(draft_select.option_overrides)
                _ = list(d_opt.platform_overrides)
            else:
                self.session.expire_all()

            ds_id, do_id = draft_select.id, d_opt.id
            df_id, dma_id, dmb_id = d_fov.id, d_mode_a.id, d_mode_b.id
            with self.session.begin_nested():
                self.session.delete(draft_select)
                self.session.flush()
            self.assertIsNone(self.session.get(GameListingField, ds_id))
            self.assertIsNone(self.session.get(GameListingFieldOption, do_id))
            self.assertIsNone(self.session.get(GamePlatformFieldOverride, df_id))
            self.assertIsNone(self.session.get(GamePlatformFieldOptionOverride, dma_id))
            self.assertIsNone(self.session.get(GamePlatformFieldOptionOverride, dmb_id))

        # GamePlatform with loaded platform_fields cannot be deleted via ORM (passive_deletes='all'
        # prevents nulling out game_platform_id; ON DELETE RESTRICT raises IntegrityError)
        _ = list(gp_with_field.platform_fields)
        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.delete(gp_with_field)
                self.session.flush()
        self.session.expire(gp_with_field)

    def test_published_child_deletion_orphan_removal_and_expired_state_guards(self):
        game = self._create_game('Guard Game', 'guard-game')
        game_other = self._create_game('Other Guard Game', 'other-guard-game')
        p_pub = self._create_platform('Pub Plat', 'pub-plat')
        p_draft = self._create_platform('Draft Plat', 'draft-plat')
        gp_pub = self._create_game_platform(game, p_pub)
        gp_draft = self._create_game_platform(game, p_draft)
        gp_other = self._create_game_platform(game_other, p_pub)

        # ORM relationship sync guard rejects mismatched game + game_platform objects
        with self.assertRaises(ValueError):
            GameListingField(
                game=game,
                game_platform=gp_other,
                field_key='cross_game_obj',
                label='Cross Game Obj',
                field_type=FieldType.TEXT,
            )
        self.session.expire(game)
        self.session.expire(gp_other)

        # Setup published GamePlatform with version, common select field, option, field override,
        # Mode A inherited option override, and Mode B platform-added option
        select_f = GameListingField(
            game_id=game.id,
            field_key='guard_select',
            label='Guard Select',
            field_type=FieldType.SELECT,
        )
        # Field with first_published_at=None attached to published GP override/dependency tests
        unmarked_field_fov = GameListingField(
            game_id=game.id,
            field_key='unmarked_fov',
            label='Unmarked FOV',
            field_type=FieldType.TEXT,
        )
        unmarked_field_mode_a = GameListingField(
            game_id=game.id,
            field_key='unmarked_mode_a',
            label='Unmarked Mode A',
            field_type=FieldType.SELECT,
        )
        unmarked_field_mode_b = GameListingField(
            game_id=game.id,
            field_key='unmarked_mode_b',
            label='Unmarked Mode B',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add_all(
                [select_f, unmarked_field_fov, unmarked_field_mode_a, unmarked_field_mode_b]
            )
            self.session.flush()

        pub_opt = GameListingFieldOption(
            field_id=select_f.id,
            option_value='opt_a',
            option_label='Option A',
        )
        unmarked_opt = GameListingFieldOption(
            field_id=unmarked_field_mode_a.id,
            option_value='opt_m',
            option_label='Option M',
        )
        with self.session.begin_nested():
            self.session.add_all([pub_opt, unmarked_opt])
            self.session.flush()

        # Publish gp_pub
        pub_version = GamePlatformConfigVersion(
            game_platform_id=gp_pub.id,
            version_number=1,
            draft_revision_at_publish=1,
            schema_snapshot={'version': 1, 'fields': []},
            schema_hash=hashlib.sha256(b'guard-v1').hexdigest(),
        )
        gp_pub.current_config_version = 1
        gp_pub.published_revision = 1

        ov_pub = GamePlatformFieldOverride(
            game_id=game.id,
            game_platform_id=gp_pub.id,
            field_id=unmarked_field_fov.id,
            label_override='Override On Pub GP',
        )
        mode_a_pub = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp_pub.id,
            field_id=unmarked_field_mode_a.id,
            option_id=unmarked_opt.id,
            is_excluded=True,
        )
        mode_b_pub = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp_pub.id,
            field_id=unmarked_field_mode_b.id,
            option_id=None,
            added_option_value='pub_added',
            added_option_label='Pub Added',
        )

        # Unused draft override on unpublished gp_draft deletes cleanly, whereas an
        # unmarked override on published gp_pub is protected by owning GamePlatform history.
        ov_draft = GamePlatformFieldOverride(
            game_id=game.id,
            game_platform_id=gp_draft.id,
            field_id=select_f.id,
            label_override='Draft Label',
        )
        ov_unmarked_on_pub_gp = GamePlatformFieldOverride(
            game_id=game.id,
            game_platform_id=gp_pub.id,
            field_id=select_f.id,
            label_override='Unmarked Override On Published GP',
        )
        with self.session.begin_nested():
            self.session.add_all(
                [pub_version, ov_pub, mode_a_pub, mode_b_pub, ov_draft, ov_unmarked_on_pub_gp]
            )
            self.session.flush()

        pub_ts_guard = datetime.now(timezone.utc)
        with self.session.begin_nested():
            with authorize_first_publication(
                self.session,
                [select_f, pub_opt, ov_pub, mode_b_pub],
                pub_ts_guard,
            ):
                select_f.first_published_at = pub_ts_guard
                pub_opt.first_published_at = pub_ts_guard
                ov_pub.first_published_at = pub_ts_guard
                mode_b_pub.first_published_at = pub_ts_guard
                self.session.flush()

        # 1. Published child direct deletion via session.delete() is rejected (including unmarked override on pub GP)
        for child in (pub_opt, ov_pub, ov_unmarked_on_pub_gp, mode_a_pub, mode_b_pub):
            with self.assertRaises(CatalogueImmutabilityError):
                with self.session.begin_nested():
                    self.session.delete(child)
                    self.session.flush()

        # 2. Collection .remove() does NOT cascade delete-orphan and cannot remove/dissociate published children
        self.assertNotIn('delete-orphan', GamePlatform.field_overrides.property.cascade)
        self.assertNotIn('delete-orphan', GamePlatform.option_overrides.property.cascade)
        self.assertNotIn('delete-orphan', GameListingField.options.property.cascade)
        self.assertNotIn('delete-orphan', GameListingField.field_overrides.property.cascade)
        self.assertNotIn('delete-orphan', GameListingField.option_overrides.property.cascade)
        self.assertNotIn('delete-orphan', GameListingFieldOption.platform_overrides.property.cascade)

        for rel_owner, rel_name, protected_child in (
            (gp_pub, 'field_overrides', ov_pub),
            (gp_pub, 'field_overrides', ov_unmarked_on_pub_gp),
            (gp_pub, 'option_overrides', mode_a_pub),
            (gp_pub, 'option_overrides', mode_b_pub),
            (select_f, 'options', pub_opt),
        ):
            with self.assertRaises((CatalogueImmutabilityError, IntegrityError, ValueError)):
                with self.session.begin_nested():
                    getattr(rel_owner, rel_name).remove(protected_child)
                    self.session.flush()
            self.session.expire(rel_owner)
            self.session.expire(protected_child)
            self.assertIsNotNone(self.session.get(type(protected_child), protected_child.id))

        # 3. Draft child deletes cleanly via explicit session.delete() (never silent orphan removal)
        ov_draft_id = ov_draft.id
        with self.session.begin_nested():
            self.session.delete(ov_draft)
            self.session.flush()
        self.assertIsNone(self.session.get(GamePlatformFieldOverride, ov_draft_id))

        # 4. Published option/override structural mutations & expired states are protected
        self.session.expire(pub_opt)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                pub_opt.option_value = 'mutated_opt'
                self.session.flush()
        self.session.expire(pub_opt)

        self.session.expire(pub_opt)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                pub_opt.field_id = unmarked_field_mode_a.id
                self.session.flush()
        self.session.expire(pub_opt)

        self.session.expire(ov_pub)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                ov_pub.field_id = select_f.id
                self.session.flush()
        self.session.expire(ov_pub)

        self.session.expire(mode_b_pub)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                mode_b_pub.added_option_value = 'mutated_added'
                self.session.flush()
        self.session.expire(mode_b_pub)

        # Mode A cannot set first_published_at or change option_id once GP is published
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                mode_a_pub.first_published_at = datetime.now(timezone.utc)
                self.session.flush()
        self.session.expire(mode_a_pub)

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                mode_a_pub.option_id = pub_opt.id
                mode_a_pub.field_id = select_f.id
                self.session.flush()
        self.session.expire(mode_a_pub)

        # 5. Field deletion blocked by published field override, Mode A override, and Mode B addition
        #    even when the field's own first_published_at is None
        for blocked_field in (unmarked_field_fov, unmarked_field_mode_a, unmarked_field_mode_b):
            with self.assertRaises(CatalogueImmutabilityError):
                with self.session.begin_nested():
                    self.session.delete(blocked_field)
                    self.session.flush()

        # 6. Pre-populated first_published_at on new child is rejected, AND in-session
        #    authorized child publication blocks parent field deletion before flush
        pending_parent_f = GameListingField(
            game_id=game.id,
            field_key='pending_child_block',
            label='Pending Child Block',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add(pending_parent_f)
            self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                fabricated_pub_opt = GameListingFieldOption(
                    field_id=pending_parent_f.id,
                    option_value='fabricated_pub',
                    option_label='Fabricated Pub',
                    first_published_at=datetime.now(timezone.utc),
                )
                self.session.add(fabricated_pub_opt)
                self.session.flush()

        persisted_child_opt = GameListingFieldOption(
            field_id=pending_parent_f.id,
            option_value='pending_pub',
            option_label='Pending Pub',
        )
        with self.session.begin_nested():
            self.session.add(persisted_child_opt)
            self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                child_pub_ts = datetime.now(timezone.utc)
                with authorize_first_publication(self.session, persisted_child_opt, child_pub_ts):
                    persisted_child_opt.first_published_at = child_pub_ts
                    self.session.flush()
                self.session.delete(pending_parent_f)
                self.session.flush()

        # 7. Direct SQL DELETE on parent field with draft option fails via ON DELETE RESTRICT
        draft_opt_parent = GameListingField(
            game_id=game.id,
            field_key='restrict_parent',
            label='Restrict Parent',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add(draft_opt_parent)
            self.session.flush()
            self.session.add(
                GameListingFieldOption(
                    field_id=draft_opt_parent.id,
                    option_value='restrict_opt',
                    option_label='Restrict Opt',
                )
            )
            self.session.flush()

        with self.assertRaises(IntegrityError):
            with self.session.begin_nested():
                self.session.execute(
                    text("DELETE FROM game_listing_fields WHERE id = :fid"),
                    {'fid': self._sql_uuid(draft_opt_parent.id)},
                )

        # 8. Expired ORM attributes cannot bypass published immutability on flush
        self.session.expire(select_f)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                select_f.field_key = 'bypassed_key'
                self.session.flush()
        self.session.expire(select_f)

        self.session.expire(select_f)
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                select_f.first_published_at = None
                select_f.field_type = FieldType.TEXT
                self.session.flush()
        self.session.expire(select_f)

        # Same-transaction flush after first publication locks subsequent edits
        seq_f = GameListingField(
            game_id=game.id,
            field_key='seq_pub',
            label='Seq Pub',
            field_type=FieldType.TEXT,
        )
        seq_pub_ts = datetime.now(timezone.utc)
        with self.session.begin_nested():
            self.session.add(seq_f)
            self.session.flush()
            with authorize_first_publication(self.session, seq_f, seq_pub_ts):
                seq_f.first_published_at = seq_pub_ts
                self.session.flush()
            with self.assertRaises(CatalogueImmutabilityError):
                with self.session.begin_nested():
                    seq_f.field_type = FieldType.NUMBER
                    self.session.flush()
            self.session.expire(seq_f)
        self.session.expire(seq_f)

    def test_decimal_context_independence_override_validation_and_same_tx_parent_checks(self):
        # Context independence: low Decimal context precision must not distort validation
        with localcontext() as ctx:
            ctx.prec = 2
            self.assertEqual(
                validate_numeric_bound('12345678.123400', 'min_value'),
                Decimal('12345678.1234'),
            )
            self.assertEqual(
                validate_numeric_bound(Decimal('99999999999999.9999'), 'max_value'),
                Decimal('99999999999999.9999'),
            )
            with self.assertRaises(ValueError):
                validate_numeric_bound('12345.12345', 'min_value')
            with self.assertRaises(ValueError):
                validate_numeric_bound(Decimal('100000000000000'), 'max_value')

        game1 = self._create_game('Override Game 1', 'override-game-1')
        game2 = self._create_game('Override Game 2', 'override-game-2')
        plat = self._create_platform('Override Plat', 'override-plat')
        gp1 = self._create_game_platform(game1, plat)
        gp2 = self._create_game_platform(game2, plat)

        text_common = GameListingField(
            game_id=game1.id,
            field_key='ov_text',
            label='OV Text',
            field_type=FieldType.TEXT,
            min_length=5,
            max_length=20,
        )
        num_common = GameListingField(
            game_id=game1.id,
            field_key='ov_num',
            label='OV Num',
            field_type=FieldType.NUMBER,
            min_value=1,
            max_value=100,
        )
        other_game_common = GameListingField(
            game_id=game2.id,
            field_key='other_text',
            label='Other Text',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add_all([text_common, num_common, other_game_common])
            self.session.flush()

        # Override validation against parent field_type & effective paired bounds
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOverride(
                        game_id=game1.id,
                        game_platform_id=gp1.id,
                        field_id=text_common.id,
                        min_value_override=Decimal('10'),
                    )
                )
                self.session.flush()

        # Effective paired bounds violation (parent min_length=5, override max_length=3)
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOverride(
                        game_id=game1.id,
                        game_platform_id=gp1.id,
                        field_id=text_common.id,
                        max_length_override=3,
                    )
                )
                self.session.flush()

        # Numeric override validation uses validate_numeric_bound
        with self.assertRaises(ValueError):
            GamePlatformFieldOverride(
                game_id=game1.id,
                game_platform_id=gp1.id,
                field_id=num_common.id,
                min_value_override='1.12345',
            )

        # Post-construction relationship reassignment to another game's field is rejected
        valid_ov = GamePlatformFieldOverride(
            game_id=game1.id,
            game_platform_id=gp1.id,
            field_id=text_common.id,
            max_length_override=15,
        )
        with self.session.begin_nested():
            self.session.add(valid_ov)
            self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                valid_ov.field = other_game_common
                self.session.flush()
        self.session.expire(valid_ov)

        # Dirty parent field type conversion away from TEXT re-validates attached override
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                text_common.min_length = None
                text_common.max_length = None
                text_common.field_type = FieldType.BOOLEAN
                self.session.flush()
        self.session.expire(text_common)

        # Same-transaction pending dirty parent field type mismatch blocks option insert
        dirty_select = GameListingField(
            game_id=game1.id,
            field_key='dirty_select_to_text',
            label='Dirty Select',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add(dirty_select)
            self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                dirty_select.field_type = FieldType.TEXT
                self.session.add(
                    GameListingFieldOption(
                        field_id=dirty_select.id,
                        option_value='bad_pending',
                        option_label='Bad Pending',
                    )
                )
                self.session.flush()
        self.session.expire(dirty_select)

        # Migration check verifies RESTRICT FKs and GamePlatformFieldOverride.first_published_at
        migration_path = os.path.abspath(
            os.path.join(
                os.path.dirname(__file__),
                '..',
                'migrations',
                'versions',
                'd8b4e2a19f03_add_phase_3a_catalogue_tables.py',
            )
        )
        with open(migration_path, 'r', encoding='utf-8') as f:
            mig_text = f.read()
        self.assertNotIn("ondelete='CASCADE'", mig_text)

    def test_migration_script_revision_and_trigger_definition(self):
        migration_path = os.path.abspath(
            os.path.join(
                os.path.dirname(__file__),
                '..',
                'migrations',
                'versions',
                'd8b4e2a19f03_add_phase_3a_catalogue_tables.py',
            )
        )
        spec = importlib.util.spec_from_file_location('phase_3a_migration', migration_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        self.assertEqual(module.revision, 'd8b4e2a19f03')
        self.assertEqual(module.down_revision, 'c7a1f3e9b402')
        self.assertIn('prevent_config_version_mutation', module._CONFIG_VERSION_IMMUTABILITY_FUNCTION_SQL)
        self.assertIn(
            'BEFORE UPDATE OR DELETE ON game_platform_config_versions',
            module._CONFIG_VERSION_IMMUTABILITY_TRIGGER_SQL,
        )
        import inspect as py_inspect
        upgrade_src = py_inspect.getsource(module.upgrade)
        self.assertIn('ck_glf_validation_rules_match_type', upgrade_src)
        self.assertIn(
            'NOT EXISTS (\n               SELECT 1 FROM users WHERE id = OLD.created_by',
            module._CONFIG_VERSION_IMMUTABILITY_FUNCTION_SQL,
        )
        for immutable_col in (
            'NEW.id = OLD.id',
            'NEW.game_platform_id = OLD.game_platform_id',
            'NEW.version_number = OLD.version_number',
            'NEW.draft_revision_at_publish = OLD.draft_revision_at_publish',
            'NEW.schema_snapshot IS NOT DISTINCT FROM OLD.schema_snapshot',
            'NEW.schema_hash = OLD.schema_hash',
            'NEW.created_at = OLD.created_at',
        ):
            self.assertIn(immutable_col, module._CONFIG_VERSION_IMMUTABILITY_FUNCTION_SQL)

    def test_missing_parent_transient_relationships_and_publication_state_hardening(self):
        # 1. Transient parent relationships with initially None UUIDs construct and flush cleanly
        t_game = Game(name='Transient Game', slug='transient-game')
        t_plat = Platform(name='Transient Plat', slug='transient-plat')
        t_gp = GamePlatform(game=t_game, platform=t_plat)
        t_common_select = GameListingField(
            game=t_game,
            field_key='t_rank',
            label='T Rank',
            field_type=FieldType.SELECT,
        )
        t_platform_field = GameListingField(
            game_platform=t_gp,
            field_key='t_psn_tag',
            label='T PSN Tag',
            field_type=FieldType.TEXT,
        )
        t_opt = GameListingFieldOption(
            field=t_common_select,
            option_value='t_gold',
            option_label='T Gold',
        )
        t_fov = GamePlatformFieldOverride(
            game_platform=t_gp,
            field=t_common_select,
            label_override='Transient Rank',
        )
        # Mode A with unsaved option (option.id is None) must remain Mode A
        t_mode_a = GamePlatformFieldOptionOverride(
            game_platform=t_gp,
            option=t_opt,
            is_excluded=True,
        )
        self.assertEqual(t_platform_field.scope, FieldScope.GAME_PLATFORM)
        self.assertFalse(t_mode_a.is_platform_addition)

        # Transient cross-game relationship rejected before UUID generation
        bad_g1 = Game(name='Bad Transient 1', slug='bad-transient-1')
        bad_g2 = Game(name='Bad Transient 2', slug='bad-transient-2')
        bad_p = Platform(name='Bad Transient Plat', slug='bad-transient-plat')
        with self.assertRaises(ValueError):
            GamePlatformFieldOverride(
                game_platform=GamePlatform(game=bad_g1, platform=bad_p),
                field=GameListingField(
                    game=bad_g2,
                    field_key='wrong_game',
                    label='Wrong',
                    field_type=FieldType.TEXT,
                ),
                label_override='Bad',
            )

        # Contradictory transient rel + explicit UUID rejected
        with self.assertRaises(ValueError):
            GameListingFieldOption(
                field=GameListingField(
                    game=bad_g1,
                    field_key='temp_contradictory_select',
                    label='Temp Select',
                    field_type=FieldType.SELECT,
                ),
                field_id=uuid.uuid4(),
                option_value='bad_ref',
                option_label='Bad Ref',
            )

        with self.session.begin_nested():
            self.session.add_all([t_mode_a, t_fov, t_platform_field])
            self.session.flush()

        self.assertIsNotNone(t_mode_a.id)
        self.assertEqual(t_mode_a.option_id, t_opt.id)
        self.assertEqual(t_mode_a.field_id, t_common_select.id)
        self.assertEqual(t_mode_a.game_id, t_game.id)
        self.assertEqual(t_fov.game_platform_id, t_gp.id)

        # 2. Missing/unresolvable parent references raise clear ValueError
        missing_uuid = uuid.uuid4()
        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GameListingFieldOption(
                        field_id=missing_uuid,
                        option_value='missing_parent',
                        option_label='Missing Parent',
                    )
                )
                self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOverride(
                        game_id=t_game.id,
                        game_platform_id=t_gp.id,
                        field_id=missing_uuid,
                        label_override='Missing Field',
                    )
                )
                self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOptionOverride(
                        game_id=t_game.id,
                        game_platform_id=missing_uuid,
                        field_id=t_common_select.id,
                        option_id=t_opt.id,
                        is_excluded=True,
                    )
                )
                self.session.flush()

        with self.assertRaises(ValueError):
            with self.session.begin_nested():
                self.session.add(
                    GamePlatformFieldOptionOverride(
                        game_id=t_game.id,
                        game_platform_id=t_gp.id,
                        field_id=t_common_select.id,
                        option_id=missing_uuid,
                        is_excluded=True,
                    )
                )
                self.session.flush()

        # 3. GamePlatform published-history detection across states
        pending_gp = GamePlatform(game_id=t_game.id, platform_id=t_plat.id)
        self.assertFalse(is_game_platform_published(self.session, None, target=pending_gp))
        self.assertFalse(is_game_platform_published(self.session, t_gp.id, target=t_gp))

        t_ver = GamePlatformConfigVersion(
            game_platform_id=t_gp.id,
            version_number=1,
            draft_revision_at_publish=1,
            schema_snapshot={'fields': []},
            schema_hash=hashlib.sha256(b'transient-v1').hexdigest(),
        )
        t_gp.current_config_version = 1
        t_gp.published_revision = 1
        # Uncommitted in-session publication state detects published status
        self.assertTrue(is_game_platform_published(self.session, t_gp.id, target=t_gp))
        with self.session.begin_nested():
            self.session.add(t_ver)
            self.session.flush()
        # Reverted draft state (draft_revision > published_revision, published history present) remains published
        t_gp.draft_revision = 2
        self.assertTrue(is_game_platform_published(self.session, t_gp.id, target=t_gp))

        # 4. Field deletion blocked when an unmarked GamePlatformFieldOverride belongs to published GP,
        #    and option deletion blocked when referenced by Mode A override on a published GP
        unmarked_field = GameListingField(
            game_id=t_game.id,
            field_key='unmarked_parent_for_pub_gp',
            label='Unmarked Parent',
            field_type=FieldType.TEXT,
        )
        unmarked_opt_field = GameListingField(
            game_id=t_game.id,
            field_key='unmarked_opt_parent',
            label='Unmarked Opt Parent',
            field_type=FieldType.SELECT,
        )
        with self.session.begin_nested():
            self.session.add_all([unmarked_field, unmarked_opt_field])
            self.session.flush()

        unmarked_opt = GameListingFieldOption(
            field_id=unmarked_opt_field.id,
            option_value='protected_opt',
            option_label='Protected Opt',
        )
        unmarked_fov = GamePlatformFieldOverride(
            game_id=t_game.id,
            game_platform_id=t_gp.id,
            field_id=unmarked_field.id,
            label_override='Override On Published GP',
        )
        with self.session.begin_nested():
            self.session.add_all([unmarked_opt, unmarked_fov])
            self.session.flush()

        unmarked_mode_a = GamePlatformFieldOptionOverride(
            game_id=t_game.id,
            game_platform_id=t_gp.id,
            field_id=unmarked_opt_field.id,
            option_id=unmarked_opt.id,
            is_excluded=True,
        )
        with self.session.begin_nested():
            self.session.add(unmarked_mode_a)
            self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(unmarked_field)
                self.session.flush()

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.delete(unmarked_opt)
                self.session.flush()

        # 5. Publication marker immutability (cannot reset to None or alter timestamp)
        pub_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
        later_ts = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
        mode_b_pub = GamePlatformFieldOptionOverride(
            game_id=t_game.id,
            game_platform_id=t_gp.id,
            field_id=unmarked_opt_field.id,
            option_id=None,
            added_option_value='marked_mode_b',
            added_option_label='Marked Mode B',
        )
        with self.session.begin_nested():
            self.session.add(mode_b_pub)
            self.session.flush()
            with authorize_first_publication(
                self.session,
                [t_common_select, t_opt, t_fov, mode_b_pub],
                pub_ts,
            ):
                for rec in (t_common_select, t_opt, t_fov, mode_b_pub):
                    rec.first_published_at = pub_ts
                self.session.flush()

        for rec in (t_common_select, t_opt, t_fov, mode_b_pub):
            with self.assertRaises(CatalogueImmutabilityError):
                with self.session.begin_nested():
                    rec.first_published_at = None
                    self.session.flush()
            self.session.expire(rec)

            with self.assertRaises(CatalogueImmutabilityError):
                with self.session.begin_nested():
                    rec.first_published_at = later_ts
                    self.session.flush()
            self.session.expire(rec)

    def test_publication_authorization_enforcement_rules(self):
        game = self._create_game('Auth Pub Game', 'auth-pub-game')
        plat = self._create_platform('Auth Pub Plat', 'auth-pub-plat')
        gp = self._create_game_platform(game, plat)

        f1 = GameListingField(
            game_id=game.id,
            field_key='auth_f1',
            label='Auth F1',
            field_type=FieldType.SELECT,
        )
        f2 = GameListingField(
            game_id=game.id,
            field_key='auth_f2',
            label='Auth F2',
            field_type=FieldType.TEXT,
        )
        with self.session.begin_nested():
            self.session.add_all([f1, f2])
            self.session.flush()

        opt = GameListingFieldOption(
            field_id=f1.id,
            option_value='auth_opt',
            option_label='Auth Opt',
        )
        with self.session.begin_nested():
            self.session.add(opt)
            self.session.flush()

        mode_a = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=f1.id,
            option_id=opt.id,
            is_excluded=True,
        )
        mode_b = GamePlatformFieldOptionOverride(
            game_id=game.id,
            game_platform_id=gp.id,
            field_id=f1.id,
            option_id=None,
            added_option_value='auth_mode_b',
            added_option_label='Auth Mode B',
        )
        with self.session.begin_nested():
            self.session.add_all([mode_a, mode_b])
            self.session.flush()

        pub_ts = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
        other_ts = datetime(2026, 12, 5, 13, 0, 0, tzinfo=timezone.utc)
        naive_ts = datetime(2026, 12, 5, 12, 0, 0)

        # 1. Setting first_published_at on INSERT is rejected
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                self.session.add(
                    GameListingField(
                        game_id=game.id,
                        field_key='new_pre_pub',
                        label='New Pre Pub',
                        field_type=FieldType.TEXT,
                        first_published_at=pub_ts,
                    )
                )
                self.session.flush()

        # 2. Naive timestamps are rejected by authorize_first_publication
        with self.assertRaises((CatalogueImmutabilityError, ValueError)):
            with authorize_first_publication(self.session, f1, naive_ts):
                pass

        # 3. Mode A GamePlatformFieldOptionOverride cannot be authorized for first_published_at
        with self.assertRaises((CatalogueImmutabilityError, ValueError)):
            with authorize_first_publication(self.session, mode_a, pub_ts):
                pass

        # 4. Unauthorized first publication on persisted draft is rejected
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                f1.first_published_at = pub_ts
                self.session.flush()
        self.session.expire(f1)

        # 5. Authorizing f1 does NOT authorize f2
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                with authorize_first_publication(self.session, f1, pub_ts):
                    f2.first_published_at = pub_ts
                    self.session.flush()
        self.session.expire(f2)

        # 6. Timestamp mismatch against authorized timestamp is rejected
        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                with authorize_first_publication(self.session, f1, pub_ts):
                    f1.first_published_at = other_ts
                    self.session.flush()
        self.session.expire(f1)

        # 7. Authorized first publication succeeds for f1 and mode_b, and expires outside context
        with self.session.begin_nested():
            with authorize_first_publication(self.session, [f1, mode_b], pub_ts):
                f1.first_published_at = pub_ts
                mode_b.first_published_at = pub_ts
                self.session.flush()

        self.assertIsNotNone(f1.first_published_at)
        self.assertIsNotNone(mode_b.first_published_at)

        with self.assertRaises(CatalogueImmutabilityError):
            with self.session.begin_nested():
                f2.first_published_at = pub_ts
                self.session.flush()
        self.session.expire(f2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
