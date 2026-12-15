"""
Comprehensive regression tests for GGX Phase 3A Effective Listing Schema Resolver
(`app/services/catalogue/schema_resolver_service.py`).

Covers:
- Common field inheritance, platform-specific isolation, and all override rules
- Help-text/placeholder clearing, NULL inheritance, deterministic field ordering
- Base options, Mode A overrides/exclusions, Mode B additions & NULL fallback
- Duplicate active field_key across scopes, duplicate option values across modes
- All 7 field types, Decision 2 (`allow_decimal`), Decision 3 (`select` max=1),
  Decision 4 (option sufficiency / >=1 active field), Decision 5 (active gating)
- Canonical Snapshot JSON v1 contract & deterministic SHA-256 hashing
- Immutable published snapshot reads (current, historical, admin inactive bypass)
- Caller-owned Session safety (no autoflush/commit/rollback/close/nested tx),
  zero audit/revision side effects, and bounded <= 5 query count (no N+1)

Runs on isolated in-memory SQLite when `TEST_DATABASE_URL` is unset, or on an
approved disposable PostgreSQL database (`ggx_cat_*`, `ggx_disposable_*`,
`ggx_models_*`) when set. Protected DBs (`ggx_dev`, `ggx_test`, etc.) are rejected.
"""
from dataclasses import FrozenInstanceError
from datetime import date, datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import event, func, select, text, update
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401
from app.models import (
    AuditLog,
    FieldType,
    Game,
    GameListingField,
    GameListingFieldOption,
    GamePlatform,
    GamePlatformConfigVersion,
    GamePlatformFieldOptionOverride,
    GamePlatformFieldOverride,
    Platform,
)
from app.services.catalogue import (
    CANONICAL_SCHEMA_FORMAT_VERSION,
    OPTION_SOURCE_BASE,
    OPTION_SOURCE_INHERITED_OVERRIDE,
    OPTION_SOURCE_PLATFORM_ADDED,
    EffectiveFieldDTO,
    EffectiveListingSchema,
    EffectiveOptionDTO,
    EffectiveValidationRulesDTO,
    GamePlatformConflictError,
    GamePlatformNotFoundError,
    PublishedListingSchema,
    PublishedSchemaNotFoundError,
    SchemaResolverValidationError,
    SchemaValidationResult,
    build_canonical_snapshot_and_hash,
    create_game,
    create_game_listing_field,
    create_game_listing_field_option,
    create_game_platform,
    create_game_platform_field_override,
    create_inherited_option_override,
    create_platform,
    create_platform_added_option,
    get_published_listing_schema,
    resolve_draft_listing_schema,
    set_game_active,
    set_game_listing_field_active,
    set_game_listing_field_option_active,
    set_game_platform_active,
    set_platform_active,
    set_platform_added_option_active,
    update_game_listing_field,
    update_game_platform_field_override,
    validate_listing_schema_for_publication,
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


class BaseSchemaResolverTestCase(unittest.TestCase):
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

    def _setup_game_and_two_platforms(self):
        suffix = uuid.uuid4().hex[:8]
        game = create_game(f'Game {suffix}', f'game-{suffix}', session=self.session)
        p1 = create_platform(f'PC {suffix}', f'pc-{suffix}', session=self.session)
        p2 = create_platform(f'PS5 {suffix}', f'ps5-{suffix}', session=self.session)
        gp1 = create_game_platform(game.id, p1.id, session=self.session)
        gp2 = create_game_platform(game.id, p2.id, session=self.session)
        return game, p1, p2, gp1, gp2


class TestSchemaResolverFieldsAndOverrides(BaseSchemaResolverTestCase):
    def test_inheritance_isolation_overrides_clearing_and_ordering(self):
        game, _, _, gp1, gp2 = self._setup_game_and_two_platforms()

        # Common fields covering text, number, date, boolean
        f_text = create_game_listing_field(
            game.id,
            'ign',
            'Common IGN',
            FieldType.TEXT,
            help_text='Base help text',
            placeholder='Base placeholder',
            is_required=False,
            display_order=10,
            min_length=3,
            max_length=25,
            regex_pattern=r'^[a-zA-Z0-9]+$',
            session=self.session,
        )
        f_num = create_game_listing_field(
            game.id,
            'elo',
            'ELO Rating',
            FieldType.NUMBER,
            display_order=20,
            min_value=Decimal('0'),
            max_value=Decimal('5000'),
            allow_decimal=None,
            session=self.session,
        )
        f_date = create_game_listing_field(
            game.id,
            'season_start',
            'Season Start',
            FieldType.DATE,
            display_order=30,
            min_date=date(2020, 1, 1),
            max_date=date(2030, 12, 31),
            session=self.session,
        )
        f_bool = create_game_listing_field(
            game.id,
            'og_owner',
            'Original Owner',
            FieldType.BOOLEAN,
            display_order=40,
            session=self.session,
        )
        f_long = create_game_listing_field(
            game.id,
            'bio',
            'Account Notes',
            FieldType.LONG_TEXT,
            display_order=45,
            min_length=5,
            max_length=500,
            regex_pattern=r'^[\w\s.,!?-]+$',
            session=self.session,
        )
        f_num_dec = create_game_listing_field(
            game.id,
            'winrate',
            'Win Rate',
            FieldType.NUMBER,
            display_order=50,
            min_value=Decimal('0'),
            max_value=Decimal('100'),
            allow_decimal=True,
            session=self.session,
        )
        f_ms = create_game_listing_field(
            game.id,
            'roles',
            'Roles',
            FieldType.MULTI_SELECT,
            display_order=55,
            min_selections=1,
            max_selections=5,
            session=self.session,
        )
        # Platform-specific field ONLY on gp1 with display_order tie against overridden f_num
        f_plat1 = create_game_listing_field(
            game.id,
            'steam_id',
            'Steam ID64',
            FieldType.TEXT,
            game_platform_id=gp1.id,
            display_order=5,
            is_required=True,
            session=self.session,
        )
        f_tie = create_game_listing_field(
            game.id,
            'aaa_tie',
            'AAA Tie',
            FieldType.TEXT,
            display_order=10,
            session=self.session,
        )

        # Customize gp1 overrides:
        # - f_text: clear_help_text=True, label_override, min_length_override=5, display_order_override=15
        # - f_num: clear_placeholder via default None + allow_decimal_override=True + display_order_override=10
        # - f_date: override max_date
        ov_text = create_game_platform_field_override(
            gp1.id,
            f_text.id,
            label_override='Steam Nickname',
            clear_help_text=True,
            placeholder_override='SteamNick',
            is_required_override=True,
            display_order_override=15,
            min_length_override=5,
            session=self.session,
        )
        create_game_platform_field_override(
            gp1.id,
            f_num.id,
            display_order_override=10,
            allow_decimal_override=True,
            min_value_override='10.5',
            session=self.session,
        )
        create_game_platform_field_override(
            gp1.id,
            f_date.id,
            min_date_override=date(2021, 2, 3),
            max_date_override=date(2028, 6, 15),
            session=self.session,
        )
        create_game_platform_field_override(
            gp1.id,
            f_long.id,
            max_length_override=250,
            regex_pattern_override=r'^[a-zA-Z0-9\s]+$',
            session=self.session,
        )
        create_game_platform_field_override(
            gp1.id,
            f_num_dec.id,
            max_value_override='99.5000',
            allow_decimal_override=False,
            session=self.session,
        )
        create_game_platform_field_override(
            gp1.id,
            f_ms.id,
            min_selections_override=2,
            max_selections_override=3,
            session=self.session,
        )
        # Clear placeholder test on gp2
        create_game_platform_field_override(
            gp2.id,
            f_text.id,
            clear_placeholder=True,
            session=self.session,
        )

        # Snapshot initial ORM objects to verify resolver does not mutate them
        text_row_before = self.session.get(GameListingField, f_text.id)
        before_label = text_row_before.label
        before_help = text_row_before.help_text

        schema1 = resolve_draft_listing_schema(gp1.id, session=self.session)
        self.assertIsInstance(schema1, EffectiveListingSchema)
        with self.assertRaises(FrozenInstanceError):
            schema1.draft_revision = 999  # type: ignore[misc]

        # gp1 field order: f_plat1 (5), f_tie (10, key 'aaa_tie'), f_num (10, key 'elo'),
        # f_text (15), f_date (30), f_bool (40)
        self.assertEqual(
            [f.field_key for f in schema1.fields],
            ['steam_id', 'aaa_tie', 'elo', 'ign', 'season_start', 'og_owner', 'bio', 'winrate', 'roles'],
        )
        by_key1 = {f.field_key: f for f in schema1.fields}
        self.assertEqual(by_key1['bio'].validation_rules.max_length, 250)
        self.assertEqual(by_key1['bio'].validation_rules.regex_pattern, r'^[a-zA-Z0-9\s]+$')
        self.assertEqual(by_key1['winrate'].validation_rules.max_value, Decimal('99.5000'))
        self.assertIs(by_key1['winrate'].validation_rules.allow_decimal, False)
        self.assertEqual(by_key1['roles'].validation_rules.min_selections, 2)
        self.assertEqual(by_key1['roles'].validation_rules.max_selections, 3)
        self.assertEqual(by_key1['season_start'].validation_rules.min_date, date(2021, 2, 3))
        self.assertEqual(by_key1['ign'].label, 'Steam Nickname')
        self.assertIsNone(by_key1['ign'].help_text)
        self.assertEqual(by_key1['ign'].placeholder, 'SteamNick')
        self.assertTrue(by_key1['ign'].is_required)
        self.assertEqual(by_key1['ign'].validation_rules.min_length, 5)
        self.assertEqual(by_key1['ign'].validation_rules.max_length, 25)
        self.assertEqual(by_key1['ign'].field_override_id, ov_text.id)
        self.assertTrue(by_key1['ign'].has_override)

        self.assertEqual(by_key1['elo'].validation_rules.min_value, Decimal('10.5000'))
        self.assertEqual(by_key1['elo'].validation_rules.max_value, Decimal('5000.0000'))
        self.assertTrue(by_key1['elo'].validation_rules.allow_decimal)
        self.assertEqual(by_key1['season_start'].validation_rules.max_date, date(2028, 6, 15))
        self.assertFalse(by_key1['steam_id'].has_override)

        # gp2 does NOT inherit f_plat1, keeps base values except clear_placeholder & Decision 2 allow_decimal=False
        schema2 = resolve_draft_listing_schema(gp2.id, session=self.session)
        by_key2 = {f.field_key: f for f in schema2.fields}
        self.assertNotIn('steam_id', by_key2)
        self.assertEqual(by_key2['ign'].label, 'Common IGN')
        self.assertEqual(by_key2['ign'].help_text, 'Base help text')
        self.assertIsNone(by_key2['ign'].placeholder)
        self.assertFalse(by_key2['elo'].validation_rules.allow_decimal)

        # Confirm ORM object unchanged
        self.assertEqual(text_row_before.label, before_label)
        self.assertEqual(text_row_before.help_text, before_help)

    def test_field_tie_breaking_same_order_and_key_by_uuid_via_override(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()
        f1 = create_game_listing_field(game.id, 'alpha', 'A1', FieldType.TEXT, display_order=5, session=self.session)
        f2 = create_game_listing_field(game.id, 'alpha', 'A2', FieldType.TEXT, game_platform_id=gp1.id, display_order=5, session=self.session)
        expected_ids = sorted([f1.id, f2.id])
        schema = resolve_draft_listing_schema(gp1.id, session=self.session)
        self.assertEqual([f.id for f in schema.fields], expected_ids)


class TestSchemaResolverOptions(BaseSchemaResolverTestCase):
    def test_base_mode_a_mode_b_inactive_excluded_tie_break_and_null_order(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()
        sel_field = create_game_listing_field(
            game.id,
            'server_region',
            'Server Region',
            FieldType.SELECT,
            session=self.session,
        )
        opt_eu = create_game_listing_field_option(sel_field.id, 'eu_west', 'EU West', display_order=10, session=self.session)
        opt_asia = create_game_listing_field_option(sel_field.id, 'asia', 'Asia', display_order=10, session=self.session)
        opt_old = create_game_listing_field_option(sel_field.id, 'legacy', 'Legacy', display_order=20, session=self.session)
        set_game_listing_field_option_active(opt_old.id, False, session=self.session)

        # Mode A: relabel & reorder opt_eu, exclude opt_asia, also attach label override to inactive opt_old
        ov_eu = create_inherited_option_override(
            gp1.id, opt_eu.id, label_override='Europe West', display_order_override=1, session=self.session
        )
        ov_asia = create_inherited_option_override(
            gp1.id, opt_asia.id, is_excluded=True, session=self.session
        )
        ov_old = create_inherited_option_override(
            gp1.id, opt_old.id, label_override='Legacy Custom', session=self.session
        )
        # Mode B additions: one active with tie order 1 ('br' vs 'eu_west'), one inactive, one NULL order via SQL update
        mode_b_br = create_platform_added_option(
            gp1.id, sel_field.id, 'br_south', 'Brazil South', added_display_order=1, session=self.session
        )
        mode_b_null = create_platform_added_option(
            gp1.id, sel_field.id, 'oce_syd', 'Oceania', added_display_order=99, session=self.session
        )
        mode_b_inact = create_platform_added_option(
            gp1.id, sel_field.id, 'deprecated', 'Deprecated', added_display_order=50, added_is_active=False, session=self.session
        )
        # Simulate raw/legacy NULL added_display_order on Mode B
        self.session.execute(
            update(GamePlatformFieldOptionOverride)
            .where(GamePlatformFieldOptionOverride.id == mode_b_null.id)
            .values(added_display_order=None)
        )
        self.session.expire(self.session.get(GamePlatformFieldOptionOverride, mode_b_null.id))

        # 1. Default preview (include_inactive=False, include_excluded=False)
        active_schema = resolve_draft_listing_schema(gp1.id, session=self.session)
        opts_active = active_schema.fields[0].options
        # Mode B null order resolves to 0 -> 'oce_syd' (0) < 'br_south' (1) < 'eu_west' (1)
        self.assertEqual(
            [o.option_value for o in opts_active],
            ['oce_syd', 'br_south', 'eu_west'],
        )
        self.assertEqual(opts_active[0].id, mode_b_null.id)
        self.assertEqual(opts_active[0].display_order, 0)
        self.assertEqual(opts_active[0].source, OPTION_SOURCE_PLATFORM_ADDED)
        self.assertEqual(opts_active[2].option_label, 'Europe West')
        self.assertEqual(opts_active[2].source, OPTION_SOURCE_INHERITED_OVERRIDE)
        self.assertEqual(opts_active[2].base_option_id, opt_eu.id)
        self.assertEqual(opts_active[2].override_id, ov_eu.id)

        # Verify base option unchanged
        self.assertEqual(self.session.get(GameListingFieldOption, opt_eu.id).option_label, 'EU West')

        # 2. (include_inactive=False, include_excluded=True) -> shows active + excluded active-base ('asia'), NOT opt_old / mode_b_inact
        incl_excl = resolve_draft_listing_schema(gp1.id, include_excluded=True, session=self.session)
        self.assertEqual(
            [o.option_value for o in incl_excl.fields[0].options],
            ['oce_syd', 'br_south', 'eu_west', 'asia'],
        )
        asia_dto = incl_excl.fields[0].options[-1]
        self.assertTrue(asia_dto.is_excluded)
        self.assertFalse(asia_dto.is_active)
        self.assertEqual(asia_dto.override_id, ov_asia.id)

        # 3. (include_inactive=True, include_excluded=False) -> shows inactive base ('legacy' w/ override label) & 'deprecated', hides 'asia'
        incl_inact = resolve_draft_listing_schema(gp1.id, include_inactive=True, session=self.session)
        vals_inact = [o.option_value for o in incl_inact.fields[0].options]
        self.assertIn('legacy', vals_inact)
        self.assertIn('deprecated', vals_inact)
        self.assertNotIn('asia', vals_inact)
        legacy_dto = next(o for o in incl_inact.fields[0].options if o.option_value == 'legacy')
        self.assertEqual(legacy_dto.option_label, 'Legacy Custom')
        self.assertFalse(legacy_dto.is_active)
        self.assertEqual(legacy_dto.override_id, ov_old.id)

        # 4. (include_inactive=True, include_excluded=True) -> shows all 6 options
        full = resolve_draft_listing_schema(
            gp1.id, include_inactive=True, include_excluded=True, session=self.session
        )
        self.assertEqual(len(full.fields[0].options), 6)

        # Validation passes with zero errors despite Mode B NULL display_order (Decision 6)
        pub_val = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(pub_val.is_valid)

    def test_raw_duplicate_option_value_between_base_and_mode_b_fails_validation(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()
        sel_field = create_game_listing_field(game.id, 'rank', 'Rank', FieldType.SELECT, session=self.session)
        create_game_listing_field_option(sel_field.id, 'gold', 'Gold', session=self.session)
        # Insert colliding Mode B row directly in DB (bypassing service guard)
        raw_mode_b = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gp1.id,
            field_id=sel_field.id,
            option_id=None,
            added_option_value='gold',
            added_option_label='Gold Added',
            added_display_order=1,
            added_is_active=True,
        )
        self.session.add(raw_mode_b)
        self.session.flush()

        preview = resolve_draft_listing_schema(gp1.id, session=self.session)
        self.assertIn('DUPLICATE_OPTION_VALUE', {i.code for i in preview.validation_issues})
        res = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertFalse(res.is_valid)
        self.assertIsNone(res.canonical_snapshot_dict)
        self.assertIsNone(res.schema_hash)


class TestSchemaResolverPublicationValidation(BaseSchemaResolverTestCase):
    def test_duplicate_active_field_keys_across_scopes_vs_inactive(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()
        f_common = create_game_listing_field(game.id, 'region', 'Common Region', FieldType.TEXT, session=self.session)
        f_plat = create_game_listing_field(
            game.id, 'Region', 'Platform Region', FieldType.TEXT, game_platform_id=gp1.id, session=self.session
        )

        # Preview does not throw; reports structured issue
        preview = resolve_draft_listing_schema(gp1.id, session=self.session)
        codes = {i.code for i in preview.validation_issues}
        self.assertIn('DUPLICATE_ACTIVE_FIELD_KEY', codes)

        res = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertFalse(res.is_valid)
        self.assertIn('DUPLICATE_ACTIVE_FIELD_KEY', {i.code for i in res.issues})

        # Deactivating platform field via service resolves collision
        set_game_listing_field_active(f_plat.id, False, session=self.session)
        res_fixed = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(res_fixed.is_valid)

        # Re-activate platform field and disable common field via override -> also resolves collision
        set_game_listing_field_active(f_plat.id, True, session=self.session)
        create_game_platform_field_override(gp1.id, f_common.id, is_active_override=False, session=self.session)
        res_fixed_ov = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(res_fixed_ov.is_valid)

    def test_select_multi_select_sufficiency_and_limits(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()
        f_sel = create_game_listing_field(
            game.id, 'tier', 'Tier', FieldType.SELECT, is_required=False, min_selections=2, max_selections=3, session=self.session
        )
        res_bad_sel = validate_listing_schema_for_publication(gp1.id, session=self.session)
        bad_codes = {i.code for i in res_bad_sel.issues}
        self.assertFalse(res_bad_sel.is_valid)
        self.assertIn('NO_ACTIVE_OPTIONS', bad_codes)
        self.assertIn('SINGLE_SELECT_INVALID_MIN_SELECTIONS', bad_codes)
        self.assertIn('SINGLE_SELECT_INVALID_MAX_SELECTIONS', bad_codes)
        # Effective max_selections resolves to 1 on select even when configured higher
        self.assertEqual(res_bad_sel.effective_schema.fields[0].validation_rules.max_selections, 1)

        # Fix select bounds to None/None, verify NO_ACTIVE_OPTIONS still fails even when is_required=False
        update_game_listing_field(f_sel.id, min_selections=None, max_selections=None, session=self.session)
        opt1 = create_game_listing_field_option(f_sel.id, 'silver', 'Silver', session=self.session)
        self.assertTrue(validate_listing_schema_for_publication(gp1.id, session=self.session).is_valid)

        # Exclude sole option -> NO_ACTIVE_OPTIONS
        ov_excl = create_inherited_option_override(gp1.id, opt1.id, is_excluded=True, session=self.session)
        self.assertIn('NO_ACTIVE_OPTIONS', {i.code for i in validate_listing_schema_for_publication(gp1.id, session=self.session).issues})

        # Un-exclude & test multi_select min_selections > available options
        from app.services.catalogue import update_inherited_option_override
        update_inherited_option_override(ov_excl.id, is_excluded=False, session=self.session)
        f_ms = create_game_listing_field(
            game.id, 'skins', 'Skins', FieldType.MULTI_SELECT, min_selections=2, max_selections=4, session=self.session
        )
        create_game_listing_field_option(f_ms.id, 'skin_a', 'Skin A', session=self.session)
        res_ms = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertFalse(res_ms.is_valid)
        self.assertIn('MIN_SELECTIONS_EXCEEDS_OPTIONS', {i.code for i in res_ms.issues})

        # Add second option -> valid!
        create_game_listing_field_option(f_ms.id, 'skin_b', 'Skin B', session=self.session)
        res_ok = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(res_ok.is_valid)

        # Deactivating f_ms when it has 0 options produces only a warning, does NOT block publish
        f_inactive_sel = create_game_listing_field(game.id, 'unused_sel', 'Unused', FieldType.SELECT, session=self.session)
        set_game_listing_field_active(f_inactive_sel.id, False, session=self.session)
        res_warn = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(res_warn.is_valid)
        self.assertTrue(any(i.code == 'INACTIVE_FIELD_NO_ACTIVE_OPTIONS' and i.severity == 'warning' for i in res_warn.issues))

    def test_zero_active_fields_and_inactive_entities_block_publication(self):
        game, p1, _, gp1, _ = self._setup_game_and_two_platforms()
        # 0 fields -> NO_ACTIVE_FIELDS
        res_empty = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertFalse(res_empty.is_valid)
        self.assertIn('NO_ACTIVE_FIELDS', {i.code for i in res_empty.issues})

        f = create_game_listing_field(game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        self.assertTrue(validate_listing_schema_for_publication(gp1.id, session=self.session).is_valid)

        # Inactive GP, Platform, Game each block
        set_game_platform_active(gp1.id, False, session=self.session)
        self.assertIn('INACTIVE_GAME_PLATFORM', {i.code for i in validate_listing_schema_for_publication(gp1.id, session=self.session).issues})
        set_game_platform_active(gp1.id, True, session=self.session)

        set_platform_active(p1.id, False, session=self.session)
        self.assertIn('INACTIVE_PLATFORM', {i.code for i in validate_listing_schema_for_publication(gp1.id, session=self.session).issues})
        set_platform_active(p1.id, True, session=self.session)

        set_game_active(game.id, False, session=self.session)
        self.assertIn('INACTIVE_GAME', {i.code for i in validate_listing_schema_for_publication(gp1.id, session=self.session).issues})


class TestCanonicalSnapshotHashAndPublishedReads(BaseSchemaResolverTestCase):
    def test_canonical_snapshot_structure_normalization_and_deterministic_hash(self):
        game, p1, _, gp1, _ = self._setup_game_and_two_platforms()
        f_num = create_game_listing_field(
            game.id, 'kd_ratio', 'K/D Ratio', FieldType.NUMBER, min_value='0.5', max_value=10, allow_decimal=None, display_order=2, session=self.session
        )
        f_date = create_game_listing_field(
            game.id, 'dob', 'Account Created', FieldType.DATE, min_date=date(2021, 5, 1), display_order=1, session=self.session
        )
        f_choice = create_game_listing_field(
            game.id, 'region', 'Region', FieldType.SELECT, display_order=3, session=self.session
        )
        opt_base = create_game_listing_field_option(f_choice.id, 'na', 'North America', display_order=2, session=self.session)
        opt_ov = create_game_listing_field_option(f_choice.id, 'eu', 'Europe', display_order=3, session=self.session)
        opt_excl = create_game_listing_field_option(f_choice.id, 'excluded_reg', 'Excluded', display_order=0, session=self.session)
        opt_inact = create_game_listing_field_option(f_choice.id, 'dead_reg', 'Dead', display_order=0, session=self.session)
        set_game_listing_field_option_active(opt_inact.id, False, session=self.session)

        oov_eu = create_inherited_option_override(gp1.id, opt_ov.id, label_override='EU (Custom)', display_order_override=1, session=self.session)
        create_inherited_option_override(gp1.id, opt_excl.id, is_excluded=True, session=self.session)
        mode_b = create_platform_added_option(gp1.id, f_choice.id, 'sa', 'South America', added_display_order=4, session=self.session)
        f_inact = create_game_listing_field(game.id, 'hidden_f', 'Hidden', FieldType.TEXT, session=self.session)
        set_game_listing_field_active(f_inact.id, False, session=self.session)

        res1 = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(res1.is_valid)
        snap = res1.canonical_snapshot_dict
        assert snap is not None and res1.schema_hash is not None

        self.assertEqual(snap['schema_format_version'], CANONICAL_SCHEMA_FORMAT_VERSION)
        self.assertEqual(snap['game'], {'id': str(game.id), 'slug': game.slug, 'name': game.name})
        self.assertEqual(snap['platform'], {'id': str(p1.id), 'slug': p1.slug, 'name': p1.name})
        self.assertEqual(snap['game_platform_id'], str(gp1.id))

        # Inactive fields omitted
        self.assertEqual([f['field_key'] for f in snap['fields']], ['dob', 'kd_ratio', 'region'])
        kd_json = snap['fields'][1]
        self.assertEqual(kd_json['validation_rules']['min_value'], '0.5000')
        self.assertEqual(kd_json['validation_rules']['max_value'], '10.0000')
        self.assertIs(kd_json['validation_rules']['allow_decimal'], False)
        self.assertEqual(snap['fields'][0]['validation_rules']['min_date'], '2021-05-01')

        # Inactive/excluded options omitted; sources and provenance preserved
        reg_opts = snap['fields'][2]['options']
        self.assertEqual([o['option_value'] for o in reg_opts], ['eu', 'na', 'sa'])
        self.assertEqual(reg_opts[0]['source'], OPTION_SOURCE_INHERITED_OVERRIDE)
        self.assertEqual(reg_opts[0]['base_option_id'], str(opt_ov.id))
        self.assertEqual(reg_opts[0]['override_id'], str(oov_eu.id))
        self.assertEqual(reg_opts[1]['source'], OPTION_SOURCE_BASE)
        self.assertEqual(reg_opts[1]['id'], str(opt_base.id))
        self.assertEqual(reg_opts[2]['source'], OPTION_SOURCE_PLATFORM_ADDED)
        self.assertEqual(reg_opts[2]['id'], str(mode_b.id))
        self.assertIsNone(reg_opts[2]['base_option_id'])
        self.assertEqual(reg_opts[2]['override_id'], str(mode_b.id))

        # Manual SHA-256 verification
        expected_hash = hashlib.sha256(
            json.dumps(snap, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
        ).hexdigest()
        self.assertEqual(res1.schema_hash, expected_hash)

        # Changing volatile metadata (draft_revision, updated_at) yields identical hash
        gp_row = self.session.get(GamePlatform, gp1.id)
        gp_row.draft_revision += 5
        self.session.flush()
        res2 = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertEqual(res2.schema_hash, res1.schema_hash)

        # Changing meaningful label changes hash
        update_game_listing_field(f_num.id, label='Kill/Death Ratio', session=self.session)
        res3 = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertNotEqual(res3.schema_hash, res1.schema_hash)

    def test_published_snapshot_reads_independence_and_inactive_gating(self):
        game, p1, _, gp1, _ = self._setup_game_and_two_platforms()
        f = create_game_listing_field(game.id, 'rank', 'Rank v1', FieldType.TEXT, session=self.session)

        # Unpublished raises PublishedSchemaNotFoundError
        with self.assertRaises(PublishedSchemaNotFoundError):
            get_published_listing_schema(gp1.id, session=self.session)

        # Insert immutable v1 snapshot directly and mark gp1 published at v1
        val1 = validate_listing_schema_for_publication(gp1.id, session=self.session)
        assert val1.canonical_snapshot_dict is not None and val1.schema_hash is not None
        gp_row = self.session.get(GamePlatform, gp1.id)
        cfg1 = GamePlatformConfigVersion(
            id=uuid.uuid4(),
            game_platform_id=gp1.id,
            version_number=1,
            draft_revision_at_publish=gp_row.draft_revision,
            schema_snapshot=val1.canonical_snapshot_dict,
            schema_hash=val1.schema_hash,
        )
        gp_row.current_config_version = 1
        gp_row.published_revision = gp_row.draft_revision
        self.session.add(cfg1)
        self.session.flush()

        # Mutate live draft significantly AND deactivate f -> published v1 remains untouched
        update_game_listing_field(f.id, label='Rank v2 Draft Mutated', session=self.session)
        set_game_listing_field_active(f.id, False, session=self.session)

        pub_v1 = get_published_listing_schema(gp1.id, session=self.session)
        self.assertIsInstance(pub_v1, PublishedListingSchema)
        self.assertEqual(pub_v1.version_number, 1)
        self.assertEqual(pub_v1.schema_hash, val1.schema_hash)
        self.assertEqual(pub_v1.schema_snapshot['fields'][0]['label'], 'Rank v1')

        # Publish v2 cleanly and verify v1 historical read vs v2 current read
        set_game_listing_field_active(f.id, True, session=self.session)
        val2 = validate_listing_schema_for_publication(gp1.id, session=self.session)
        assert val2.canonical_snapshot_dict is not None and val2.schema_hash is not None
        cfg2 = GamePlatformConfigVersion(
            id=uuid.uuid4(),
            game_platform_id=gp1.id,
            version_number=2,
            draft_revision_at_publish=gp_row.draft_revision,
            schema_snapshot=val2.canonical_snapshot_dict,
            schema_hash=val2.schema_hash,
        )
        gp_row.current_config_version = 2
        gp_row.published_revision = gp_row.draft_revision
        self.session.add(cfg2)
        self.session.flush()

        current_pub = get_published_listing_schema(gp1.id, session=self.session)
        self.assertEqual(current_pub.version_number, 2)
        self.assertEqual(current_pub.schema_snapshot['fields'][0]['label'], 'Rank v2 Draft Mutated')
        hist_v1 = get_published_listing_schema(gp1.id, version_number=1, session=self.session)
        self.assertEqual(hist_v1.version_number, 1)
        self.assertEqual(hist_v1.schema_snapshot['fields'][0]['label'], 'Rank v1')

        # Input validations on published reads
        with self.assertRaises(SchemaResolverValidationError):
            get_published_listing_schema(gp1.id, version_number=0, session=self.session)
        with self.assertRaises(SchemaResolverValidationError):
            get_published_listing_schema(gp1.id, version_number=True, session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(SchemaResolverValidationError):
            get_published_listing_schema(gp1.id, allow_inactive_entities='yes', session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GamePlatformNotFoundError):
            get_published_listing_schema(uuid.uuid4(), session=self.session)

        # Historical missing version -> PublishedSchemaNotFoundError
        with self.assertRaises(PublishedSchemaNotFoundError):
            get_published_listing_schema(gp1.id, version_number=99, session=self.session)

        # Inactive GP / Platform / Game blocks seller reads unless allow_inactive_entities=True
        set_game_platform_active(gp1.id, False, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            get_published_listing_schema(gp1.id, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            get_published_listing_schema(gp1.id, version_number=1, session=self.session)
        admin_hist = get_published_listing_schema(
            gp1.id, version_number=1, session=self.session, allow_inactive_entities=True
        )
        self.assertEqual(admin_hist.schema_hash, val1.schema_hash)

        set_game_platform_active(gp1.id, True, session=self.session)
        set_platform_active(p1.id, False, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            get_published_listing_schema(gp1.id, session=self.session)
        set_platform_active(p1.id, True, session=self.session)
        set_game_active(game.id, False, session=self.session)
        with self.assertRaises(GamePlatformConflictError):
            get_published_listing_schema(gp1.id, session=self.session)


class TestSchemaResolverSessionAndPerformance(BaseSchemaResolverTestCase):
    def test_no_autoflush_no_mutations_no_audit_logs_and_unflushed_caller_changes_ignored(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()
        f = create_game_listing_field(game.id, 'ign', 'Original IGN', FieldType.TEXT, session=self.session)
        rev_before = self.session.get(GamePlatform, gp1.id).draft_revision
        audit_count_before = int(
            self.session.execute(select(func.count(AuditLog.id))).scalar_one()
        )

        caller = self._new_caller_session()
        flush_calls = []

        def _track_flush(sess, *_args):
            if sess is caller:
                flush_calls.append(sess)

        event.listen(Session, 'before_flush', _track_flush)
        self.addCleanup(event.remove, Session, 'before_flush', _track_flush)

        # Stage unflushed dirty mutation + unflushed new field in caller Session (Decision 8)
        f_row = caller.get(GameListingField, f.id)
        f_row.label = 'Unflushed Label'
        unflushed_new = GameListingField(
            game_id=game.id,
            field_key='unflushed_extra',
            label='Unflushed Extra',
            field_type=FieldType.TEXT,
        )
        caller.add(unflushed_new)

        preview = resolve_draft_listing_schema(gp1.id, session=caller)
        self.assertEqual(flush_calls, [])
        self.assertEqual([item.label for item in preview.fields], ['Original IGN'])
        # Caller's dirty in-memory state was neither merged nor overwritten
        self.assertEqual(f_row.label, 'Unflushed Label')

        # Caller explicitly flushes -> preview reflects flushed state
        caller.flush()
        preview_after_flush = resolve_draft_listing_schema(gp1.id, session=caller)
        self.assertEqual(
            sorted(item.label for item in preview_after_flush.fields),
            ['Unflushed Extra', 'Unflushed Label'],
        )
        self.assertTrue(caller.get_transaction().is_active)

        # Validation + draft resolve never bump draft_revision, insert AuditLog rows,
        # or call commit/rollback/close/begin_nested on caller-owned Session.
        with (
            patch.object(caller, 'commit', side_effect=AssertionError("commit forbidden")),
            patch.object(caller, 'rollback', side_effect=AssertionError("rollback forbidden")),
            patch.object(caller, 'close', side_effect=AssertionError("close forbidden")),
            patch.object(caller, 'begin_nested', side_effect=AssertionError("begin_nested forbidden")),
        ):
            resolve_draft_listing_schema(gp1.id, session=caller)
            validate_listing_schema_for_publication(gp1.id, session=caller)
            with self.assertRaises(PublishedSchemaNotFoundError):
                get_published_listing_schema(gp1.id, session=caller)

        self.assertEqual(self.session.get(GamePlatform, gp1.id).draft_revision, rev_before)
        audit_count_after = int(
            self.session.execute(select(func.count(AuditLog.id))).scalar_one()
        )
        self.assertEqual(audit_count_after, audit_count_before)

    def test_bounded_query_count_no_n_plus_1(self):
        game, _, _, gp1, _ = self._setup_game_and_two_platforms()

        # Populate 12 common & platform fields, overrides, options, Mode A & Mode B
        for i in range(6):
            cf = create_game_listing_field(
                game.id, f'common_sel_{i}', f'Common {i}', FieldType.SELECT, session=self.session
            )
            create_game_platform_field_override(
                gp1.id, cf.id, label_override=f'Override {i}', session=self.session
            )
            for j in range(4):
                opt = create_game_listing_field_option(
                    cf.id, f'opt_{i}_{j}', f'Option {i}.{j}', session=self.session
                )
                if j == 0:
                    create_inherited_option_override(
                        gp1.id, opt.id, label_override=f'Custom {i}.0', session=self.session
                    )
            create_platform_added_option(
                gp1.id, cf.id, f'added_{i}', f'Added {i}', session=self.session
            )
            create_game_listing_field(
                game.id, f'plat_txt_{i}', f'Plat {i}', FieldType.TEXT, game_platform_id=gp1.id, session=self.session
            )

        self.session.flush()
        self.session.expire_all()

        executed_selects: list[str] = []

        def _count_sql(conn, cursor, statement, parameters, context, executemany):
            stmt_upper = statement.lstrip().upper()
            if stmt_upper.startswith('SELECT') and 'FROM SAVEPOINT' not in stmt_upper:
                executed_selects.append(statement)

        event.listen(self.connection, 'before_cursor_execute', _count_sql)
        self.addCleanup(event.remove, self.connection, 'before_cursor_execute', _count_sql)

        schema = resolve_draft_listing_schema(gp1.id, session=self.session)
        self.assertEqual(len(schema.fields), 12)
        self.assertLessEqual(len(executed_selects), 5)

        executed_selects.clear()
        val_res = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(val_res.is_valid)
        self.assertLessEqual(len(executed_selects), 5)


if __name__ == '__main__':
    unittest.main()
