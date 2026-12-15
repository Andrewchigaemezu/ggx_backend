"""
Focused unit, integration, transaction, audit, and PostgreSQL concurrency tests
for GGX Phase 3A Catalogue Field Management Service (`field_service.py`).

Database safety:
- Protected databases (`ggx_dev`, `ggx_test`, `postgres`, `template0`, `template1`)
  are never migrated, dropped, truncated, or structurally altered.
- When `TEST_DATABASE_URL` is unset, runs on isolated in-memory SQLite.
- When `TEST_DATABASE_URL` is set, verifies strictly that it targets an approved
  disposable database (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) — rejecting
  `ggx_test` and all other protected databases — at revision `d8b4e2a19f03` and
  isolates each test via outer transaction + savepoint.
"""
from dataclasses import FrozenInstanceError
from datetime import date, datetime, timezone
from decimal import Decimal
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
from sqlalchemy import event, inspect, select, text
from sqlalchemy.exc import (
    IntegrityError,
    OperationalError,
    PendingRollbackError,
    SQLAlchemyError,
)
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401 - register all ORM models on db.metadata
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
    GamePlatformFieldOverride,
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
    GameListingFieldConflictError,
    GameListingFieldDependencyError,
    GameListingFieldListResult,
    GameListingFieldNotFoundError,
    GameListingFieldPersistenceError,
    GameListingFieldServiceError,
    GameListingFieldSnapshot,
    GameListingFieldValidationError,
    GameNotFoundError,
    GamePlatformNotFoundError,
    create_game,
    create_game_listing_field,
    create_game_platform,
    create_platform,
    delete_game,
    delete_game_listing_field,
    delete_game_platform,
    delete_platform,
    get_game_listing_field,
    get_game_platform,
    list_game_listing_fields,
    set_game_active,
    set_game_listing_field_active,
    set_game_platform_active,
    set_platform_active,
    update_game_listing_field,
    update_game_platform,
)
from app.services.catalogue import field_service

EXPECTED_CATALOGUE_MIGRATION_REVISION = 'd8b4e2a19f03'
_ALLOWED_DISPOSABLE_PREFIXES = ('ggx_cat_', 'ggx_disposable_', 'ggx_models_')
_PROTECTED_PG_DATABASES = frozenset({
    'ggx_dev',
    'ggx_test',
    'postgres',
    'template0',
    'template1',
})


def _assert_disposable_pg_database(db_name: str | None) -> str:
    """Ensure a PostgreSQL target database is an approved disposable database."""
    normalized = (db_name or '').strip()
    if (
        not normalized
        or normalized in _PROTECTED_PG_DATABASES
        or not normalized.startswith(_ALLOWED_DISPOSABLE_PREFIXES)
    ):
        raise RuntimeError(
            f"SAFETY ERROR: PostgreSQL tests require an approved disposable database "
            f"({_ALLOWED_DISPOSABLE_PREFIXES}), got '{normalized}'."
        )
    return normalized


def _normalize_postgres_url(raw_url: str) -> str:
    if raw_url.startswith('postgres://'):
        return raw_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if raw_url.startswith('postgresql://') and not raw_url.startswith('postgresql+psycopg://'):
        return raw_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    return raw_url


class BaseCatalogueFieldServiceTestCase(unittest.TestCase):
    """Dual SQLite / PostgreSQL isolated test harness for field_service."""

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
            if (
                not parsed.scheme.startswith('postgresql')
                or (dev_db_url and trimmed == dev_db_url.strip())
            ):
                raise RuntimeError(
                    "SAFETY ERROR: TEST_DATABASE_URL must point strictly to an approved "
                    f"disposable PostgreSQL database ({_ALLOWED_DISPOSABLE_PREFIXES})."
                )
            _assert_disposable_pg_database(target_db)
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
                    _assert_disposable_pg_database(current_db)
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

    def _create_actor(
        self,
        suffix: str = 'field_admin',
        *,
        session: Session | None = None,
    ) -> User:
        target = session or self.session
        unique = f"{suffix}_{uuid.uuid4().hex[:8]}"
        user = User(
            email=f'{unique}@example.com',
            username=unique,
            password_hash='scrypt:32768:8:1$testsalt$testhash',
            first_name='Field',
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

    def _get_field_audits(
        self,
        field_id: uuid.UUID,
        *,
        session: Session | None = None,
    ) -> list[AuditLog]:
        active = session or self.session
        with active.no_autoflush:
            return list(
                active.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.resource_type == 'game_listing_field',
                        AuditLog.resource_id == str(field_id),
                    )
                    .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
                )
                .scalars()
                .all()
            )

    def _seed_game_with_platforms(
        self,
        *,
        suffix: str | None = None,
        platform_count: int = 2,
        session: Session | None = None,
    ) -> tuple[object, list[object], list[object]]:
        active = session or self.session
        tag = suffix or uuid.uuid4().hex[:8]
        game = create_game(f'Field Game {tag}', f'field-game-{tag}', session=active)
        platforms = []
        gps = []
        for idx in range(platform_count):
            plat = create_platform(
                f'Plat {tag} {idx}',
                f'plat-{tag}-{idx}',
                session=active,
            )
            gp = create_game_platform(game.id, plat.id, display_order=idx, session=active)
            platforms.append(plat)
            gps.append(gp)
        return game, platforms, gps

    def _mark_field_published(
        self,
        field_id: uuid.UUID,
        *,
        gp_id: uuid.UUID | None = None,
        session: Session | None = None,
    ) -> None:
        active = session or self.session
        field_row = active.execute(
            select(GameListingField).where(GameListingField.id == field_id)
        ).scalar_one()
        now = datetime.now(timezone.utc)
        with authorize_first_publication(active, field_row, now):
            field_row.first_published_at = now
            active.flush()
        if gp_id is not None:
            gp_row = active.execute(
                select(GamePlatform).where(GamePlatform.id == gp_id)
            ).scalar_one()
            gp_row.current_config_version = 1
            gp_row.published_revision = gp_row.draft_revision
            active.add(
                GamePlatformConfigVersion(
                    id=uuid.uuid4(),
                    game_platform_id=gp_row.id,
                    version_number=1,
                    draft_revision_at_publish=gp_row.draft_revision,
                    schema_snapshot={'fields': []},
                    schema_hash=hashlib.sha256(b'{}').hexdigest(),
                )
            )
        active.flush()

    def _mark_gp_published(
        self,
        gp_id: uuid.UUID,
        *,
        session: Session | None = None,
    ) -> None:
        active = session or self.session
        gp_row = active.execute(
            select(GamePlatform).where(GamePlatform.id == gp_id)
        ).scalar_one()
        gp_row.current_config_version = 1
        gp_row.published_revision = gp_row.draft_revision
        active.add(
            GamePlatformConfigVersion(
                id=uuid.uuid4(),
                game_platform_id=gp_row.id,
                version_number=1,
                draft_revision_at_publish=gp_row.draft_revision,
                schema_snapshot={'fields': []},
                schema_hash=hashlib.sha256(b'{}').hexdigest(),
            )
        )
        active.flush()


class FieldServiceTests(BaseCatalogueFieldServiceTestCase):
    """Comprehensive tests for Phase 3A GameListingField catalogue service."""

    def test_package_exports_and_direct_imports(self):
        from app.services import catalogue

        self.assertIs(catalogue.create_game_listing_field, create_game_listing_field)
        self.assertIs(catalogue.get_game_listing_field, get_game_listing_field)
        self.assertIs(catalogue.list_game_listing_fields, list_game_listing_fields)
        self.assertIs(catalogue.update_game_listing_field, update_game_listing_field)
        self.assertIs(
            catalogue.set_game_listing_field_active, set_game_listing_field_active
        )
        self.assertIs(catalogue.delete_game_listing_field, delete_game_listing_field)
        self.assertIs(field_service.create_game_listing_field, create_game_listing_field)

    def test_create_common_and_platform_fields_and_all_seven_types(self):
        actor = self._create_actor()
        game, _, gps = self._seed_game_with_platforms(platform_count=2)

        common = create_game_listing_field(
            str(game.id),
            '  Account_Level  ',
            '  Account Level  ',
            'NUMBER',
            help_text='  Enter account rank level  ',
            placeholder='  1..100  ',
            is_required=True,
            display_order=2,
            min_value=1,
            max_value=Decimal('100.50'),
            allow_decimal=True,
            actor_user_id=str(actor.id),
            session=self.session,
        )
        self.assertIsInstance(common, GameListingFieldSnapshot)
        self.assertEqual(common.scope, FieldScope.GAME)
        self.assertIsNone(common.game_platform_id)
        self.assertEqual(common.field_key, 'account_level')
        self.assertEqual(common.label, 'Account Level')
        self.assertEqual(common.field_type, FieldType.NUMBER)
        self.assertEqual(common.help_text, 'Enter account rank level')
        self.assertEqual(common.placeholder, '1..100')
        self.assertTrue(common.is_required)
        self.assertTrue(common.is_active)
        self.assertFalse(common.is_published)
        self.assertIsNone(common.first_published_at)
        self.assertEqual(common.min_value, Decimal('1.0000'))
        self.assertEqual(common.max_value, Decimal('100.5000'))
        self.assertTrue(common.allow_decimal)
        self.assertIsNotNone(common.created_at.tzinfo)
        self.assertIsNotNone(common.updated_at.tzinfo)
        with self.assertRaises(FrozenInstanceError):
            common.label = 'Mutated'  # type: ignore[misc]

        # All remaining 6 types cleanly created (with platform scope also tested)
        text_f = create_game_listing_field(
            game.id,
            'ign_handle',
            'In-Game Name',
            FieldType.TEXT,
            game_platform_id=gps[0].id,
            min_length=3,
            max_length=32,
            regex_pattern=r'^[A-Za-z0-9_]+$',
            session=self.session,
        )
        self.assertEqual(text_f.scope, FieldScope.GAME_PLATFORM)
        self.assertEqual(text_f.game_platform_id, gps[0].id)

        create_game_listing_field(
            game.id,
            'notes',
            'Account Notes',
            FieldType.LONG_TEXT,
            min_length=0,
            max_length=500,
            session=self.session,
        )
        create_game_listing_field(
            game.id,
            'server_region',
            'Region',
            FieldType.SELECT,
            min_selections=1,
            max_selections=1,
            session=self.session,
        )
        create_game_listing_field(
            game.id,
            'cosmetics',
            'Cosmetics',
            FieldType.MULTI_SELECT,
            min_selections=0,
            max_selections=5,
            session=self.session,
        )
        create_game_listing_field(
            game.id,
            'original_email',
            'Original Email Included',
            FieldType.BOOLEAN,
            session=self.session,
        )
        date_f = create_game_listing_field(
            game.id,
            'created_on',
            'Account Creation Date',
            FieldType.DATE,
            min_date=date(2015, 1, 1),
            max_date=date(2026, 12, 31),
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertEqual(date_f.min_date, date(2015, 1, 1))
        self.assertEqual(date_f.max_date, date(2026, 12, 31))

        # Audit Decimal and Date serialization
        num_audits = self._get_field_audits(common.id)
        self.assertEqual(len(num_audits), 1)
        self.assertEqual(num_audits[0].action, 'catalogue.game_listing_field_created')
        self.assertEqual(num_audits[0].new_values['min_value'], '1.0000')
        self.assertEqual(num_audits[0].new_values['max_value'], '100.5000')

        date_audits = self._get_field_audits(date_f.id)
        self.assertEqual(len(date_audits), 1)
        self.assertEqual(date_audits[0].new_values['min_date'], '2015-01-01')
        self.assertEqual(date_audits[0].new_values['max_date'], '2026-12-31')

        # Update and delete audit serialization for Decimal & Date
        update_game_listing_field(
            common.id,
            min_value=Decimal('2.5'),
            actor_user_id=actor.id,
            session=self.session,
        )
        update_game_listing_field(
            date_f.id,
            max_date=date(2027, 1, 15),
            actor_user_id=actor.id,
            session=self.session,
        )
        delete_game_listing_field(
            date_f.id,
            actor_user_id=actor.id,
            session=self.session,
        )
        num_audits_after = {
            a.action: a for a in self._get_field_audits(common.id)
        }
        self.assertIn('catalogue.game_listing_field_updated', num_audits_after)
        self.assertEqual(
            num_audits_after['catalogue.game_listing_field_updated'].old_values['min_value'],
            '1.0000',
        )
        self.assertEqual(
            num_audits_after['catalogue.game_listing_field_updated'].new_values['min_value'],
            '2.5000',
        )

        date_audits_after = {
            a.action: a for a in self._get_field_audits(date_f.id)
        }
        self.assertEqual(
            set(date_audits_after.keys()),
            {
                'catalogue.game_listing_field_created',
                'catalogue.game_listing_field_updated',
                'catalogue.game_listing_field_deleted',
            },
        )
        self.assertEqual(
            date_audits_after['catalogue.game_listing_field_updated'].old_values['max_date'],
            '2026-12-31',
        )
        self.assertEqual(
            date_audits_after['catalogue.game_listing_field_updated'].new_values['max_date'],
            '2027-01-15',
        )
        self.assertEqual(
            date_audits_after['catalogue.game_listing_field_deleted'].old_values['min_date'],
            '2015-01-01',
        )
        self.assertEqual(
            date_audits_after['catalogue.game_listing_field_deleted'].old_values['max_date'],
            '2027-01-15',
        )

    def test_ownership_errors_and_inactive_parent_drafting(self):
        game_a, _, gps_a = self._seed_game_with_platforms(suffix='a', platform_count=1)
        game_b, _, _ = self._seed_game_with_platforms(suffix='b', platform_count=1)

        with self.assertRaises(GameNotFoundError):
            create_game_listing_field(
                uuid.uuid4(), 'missing_game', 'Missing', 'text', session=self.session
            )
        with self.assertRaises(GamePlatformNotFoundError):
            create_game_listing_field(
                game_a.id,
                'missing_gp',
                'Missing GP',
                'text',
                game_platform_id=uuid.uuid4(),
                session=self.session,
            )
        # GamePlatform belongs to game_a, caller passes game_b
        with self.assertRaises(GameListingFieldValidationError):
            create_game_listing_field(
                game_b.id,
                'wrong_owner',
                'Wrong Owner',
                'text',
                game_platform_id=gps_a[0].id,
                session=self.session,
            )

        # Inactive Game and inactive GamePlatform allow draft field creation
        set_game_platform_active(gps_a[0].id, False, session=self.session)
        set_game_active(game_a.id, False, session=self.session)
        gp_before = get_game_platform(gps_a[0].id, session=self.session)

        draft_common = create_game_listing_field(
            game_a.id, 'inactive_common', 'Inactive Common', 'text', session=self.session
        )
        draft_plat = create_game_listing_field(
            game_a.id,
            'inactive_plat',
            'Inactive Plat',
            'boolean',
            game_platform_id=gps_a[0].id,
            session=self.session,
        )
        self.assertEqual(draft_common.scope, FieldScope.GAME)
        self.assertEqual(draft_plat.scope, FieldScope.GAME_PLATFORM)
        self.assertEqual(
            get_game_platform(gps_a[0].id, session=self.session).draft_revision,
            gp_before.draft_revision + 2,
        )

    def test_duplicate_keys_scopes_pending_dirty_deleted_and_db_index(self):
        game, _, gps = self._seed_game_with_platforms(platform_count=2)

        create_game_listing_field(
            game.id, 'rank_tier', 'Rank Tier', 'text', session=self.session
        )
        # Case-insensitive duplicate in common scope
        with self.assertRaises(GameListingFieldConflictError):
            create_game_listing_field(
                game.id, 'RANK_TIER', 'Rank Tier 2', 'text', session=self.session
            )

        # Same key allowed in platform-specific scopes across multiple platforms
        pf1 = create_game_listing_field(
            game.id,
            'rank_tier',
            'GP1 Rank',
            'text',
            game_platform_id=gps[0].id,
            session=self.session,
        )
        pf2 = create_game_listing_field(
            game.id,
            'rank_tier',
            'GP2 Rank',
            'text',
            game_platform_id=gps[1].id,
            session=self.session,
        )
        self.assertEqual(pf1.field_key, 'rank_tier')
        self.assertEqual(pf2.field_key, 'rank_tier')

        # Case-insensitive duplicate in same platform scope
        with self.assertRaises(GameListingFieldConflictError):
            create_game_listing_field(
                game.id,
                'Rank_Tier',
                'GP1 Dup',
                'text',
                game_platform_id=gps[0].id,
                session=self.session,
            )

        # Pending (session.new) common field blocks duplicate without flushing unrelated object
        unrelated = create_game('Unrelated Autoflush', f'unrel-{uuid.uuid4().hex[:6]}', session=self.session)
        unrelated_orm = self.session.execute(select(Game).where(Game.id == unrelated.id)).scalar_one()
        unrelated_orm.description = 'unflushed-dirty'

        pending_common = GameListingField(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=None,
            scope=FieldScope.GAME,
            field_key='pending_common_key',
            label='Pending',
            field_type=FieldType.TEXT,
        )
        self.session.add(pending_common)
        with self.assertRaises(GameListingFieldConflictError):
            create_game_listing_field(
                game.id, 'PENDING_COMMON_KEY', 'Dup', 'text', session=self.session
            )
        self.assertIn(unrelated_orm, self.session.dirty)
        self.session.expunge(pending_common)
        unrelated_orm.description = None

        # Dirty (session.dirty) persistent field renamed in memory blocks collision
        other_common = create_game_listing_field(
            game.id, 'other_key', 'Other', 'text', session=self.session
        )
        other_orm = self.session.execute(
            select(GameListingField).where(GameListingField.id == other_common.id)
        ).scalar_one()
        other_orm.field_key = 'dirty_renamed_key'
        with self.assertRaises(GameListingFieldConflictError):
            create_game_listing_field(
                game.id, 'DIRTY_RENAMED_KEY', 'Collide', 'text', session=self.session
            )
        other_orm.field_key = 'other_key'

        # Scheduled deletion (session.deleted) is excluded from duplicate pre-check
        pf_del_orm = self.session.execute(
            select(GameListingField).where(GameListingField.id == pf1.id)
        ).scalar_one()
        pf_del_orm.field_key = 'dirty_but_deleted_key'
        self.session.delete(pf_del_orm)
        gp0_orm = self.session.execute(
            select(GamePlatform).where(GamePlatform.id == gps[0].id)
        ).scalar_one()
        game_orm = self.session.execute(
            select(Game).where(Game.id == game.id)
        ).scalar_one()
        field_service._check_field_key_uniqueness(
            self.session,
            game=game_orm,
            game_platform=gp0_orm,
            scope=FieldScope.GAME_PLATFORM,
            field_key='dirty_but_deleted_key',
        )
        field_service._check_field_key_uniqueness(
            self.session,
            game=game_orm,
            game_platform=gp0_orm,
            scope=FieldScope.GAME_PLATFORM,
            field_key='rank_tier',
        )
        self.session.flush()
        recreated = create_game_listing_field(
            game.id,
            'rank_tier',
            'Recreated GP1',
            'text',
            game_platform_id=gps[0].id,
            session=self.session,
        )
        self.assertEqual(recreated.label, 'Recreated GP1')

        # DB-level unique constraint fallback translation (bypass pre-check using isolated sessions)
        with patch.object(field_service, '_check_field_key_uniqueness', return_value=None):
            race_s1 = Session(
                bind=self.connection,
                expire_on_commit=False,
                join_transaction_mode='create_savepoint',
            )
            try:
                with self.assertRaises(GameListingFieldConflictError):
                    create_game_listing_field(
                        game.id, 'rank_tier', 'DB Race Common', 'text', session=race_s1
                    )
            finally:
                race_s1.rollback()
                race_s1.close()

            race_s2 = Session(
                bind=self.connection,
                expire_on_commit=False,
                join_transaction_mode='create_savepoint',
            )
            try:
                with self.assertRaises(GameListingFieldConflictError):
                    create_game_listing_field(
                        game.id,
                        'rank_tier',
                        'DB Race Platform',
                        'text',
                        game_platform_id=gps[1].id,
                        session=race_s2,
                    )
            finally:
                race_s2.rollback()
                race_s2.close()

    def test_validation_matrix_bounds_precision_dates_regex_and_clearing(self):
        game, _, _ = self._seed_game_with_platforms(platform_count=1)

        invalid_calls = [
            dict(field_key='INVALID-KEY', label='Bad', field_type='text'),
            dict(field_key='   ', label='Bad', field_type='text'),
            dict(field_key='a' * 65, label='Bad', field_type='text'),
            dict(field_key='valid_key', label='   ', field_type='text'),
            dict(field_key='valid_key', label='L' * 121, field_type='text'),
            dict(field_key='valid_key', label='Bad Type', field_type='integer'),
            dict(field_key='valid_key', label='Bad Order', field_type='text', display_order=-1),
            dict(field_key='valid_key', label='Bool Order', field_type='text', display_order=True),
            dict(field_key='valid_key', label='Bool Req', field_type='text', is_required=1),
            dict(field_key='valid_key', label='Bad Placeholder', field_type='text', placeholder='P' * 161),
            # Incompatible validation attrs
            dict(field_key='k1', label='Num+Len', field_type='number', min_length=1),
            dict(field_key='k2', label='Text+Dec', field_type='text', allow_decimal=True),
            dict(field_key='k3', label='Bool+Regex', field_type='boolean', regex_pattern='^a$'),
            dict(field_key='k4', label='Date+Sel', field_type='date', min_selections=1),
            dict(field_key='k5', label='Select+MaxVal', field_type='select', max_value=10),
            # Bound errors
            dict(field_key='k6', label='Zero MaxLen', field_type='text', max_length=0),
            dict(field_key='k7', label='Inv Len', field_type='text', min_length=10, max_length=5),
            dict(field_key='k8', label='Zero MaxSel', field_type='select', max_selections=0),
            dict(field_key='k9', label='Inv Sel', field_type='multi_select', min_selections=3, max_selections=2),
            dict(field_key='k10', label='Inv Num', field_type='number', min_value=50, max_value=10),
            dict(field_key='k11', label='Inv Date', field_type='date', min_date=date(2025, 2, 1), max_date=date(2025, 1, 1)),
            # Regex, numeric precision, and date type errors
            dict(field_key='k12', label='Bad Regex', field_type='text', regex_pattern='[unclosed'),
            dict(field_key='k13', label='High Scale', field_type='number', min_value='1.12345'),
            dict(field_key='k14', label='Overflow', field_type='number', max_value=Decimal('100000000000000.0000')),
            dict(field_key='k15', label='Bool Num', field_type='number', min_value=True),
            dict(field_key='k16', label='DateTime', field_type='date', min_date=datetime(2025, 1, 1, tzinfo=timezone.utc)),
        ]
        for kwargs in invalid_calls:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(GameListingFieldValidationError):
                    create_game_listing_field(game.id, **kwargs, session=self.session)

        # UNSET vs None clearing on update
        field = create_game_listing_field(
            game.id,
            'tag_line',
            'Tag Line',
            'text',
            help_text='Help',
            placeholder='Placeholder',
            min_length=2,
            max_length=20,
            regex_pattern='^[a-z]+$',
            session=self.session,
        )
        partial = update_game_listing_field(field.id, label='Tag Line V2', session=self.session)
        self.assertEqual(partial.help_text, 'Help')
        self.assertEqual(partial.placeholder, 'Placeholder')
        self.assertEqual(partial.regex_pattern, '^[a-z]+$')

        cleared = update_game_listing_field(
            field.id,
            help_text=None,
            placeholder=None,
            regex_pattern=None,
            min_length=None,
            session=self.session,
        )
        self.assertIsNone(cleared.help_text)
        self.assertIsNone(cleared.placeholder)
        self.assertIsNone(cleared.regex_pattern)
        self.assertIsNone(cleared.min_length)
        self.assertEqual(cleared.max_length, 20)

    def test_get_and_list_filters_search_escaping_and_ordering(self):
        game_a, _, gps_a = self._seed_game_with_platforms(suffix='la', platform_count=1)
        game_b, _, _ = self._seed_game_with_platforms(suffix='lb', platform_count=1)

        with self.assertRaises(GameListingFieldValidationError):
            get_game_listing_field('not-a-uuid', session=self.session)
        with self.assertRaises(GameListingFieldNotFoundError):
            get_game_listing_field(uuid.uuid4(), session=self.session)

        f1 = create_game_listing_field(
            game_a.id, 'z_special_pct', '100% Real_Rank \\ Slash', 'text', display_order=5, session=self.session
        )
        f2 = create_game_listing_field(
            game_a.id, 'a_alpha', 'Alpha Field', 'number', display_order=5, session=self.session
        )
        f3 = create_game_listing_field(
            game_a.id,
            'plat_only',
            'Platform Text',
            'text',
            game_platform_id=gps_a[0].id,
            display_order=1,
            session=self.session,
        )
        set_game_listing_field_active(f2.id, False, session=self.session)
        self._mark_field_published(f3.id, gp_id=gps_a[0].id)
        f4 = create_game_listing_field(
            game_b.id, 'other_game', 'Other Game', 'boolean', display_order=0, session=self.session
        )

        # Deterministic ordering: display_order ASC, field_key ASC, id ASC
        res_a = list_game_listing_fields(game_id=game_a.id, session=self.session)
        self.assertIsInstance(res_a, GameListingFieldListResult)
        self.assertEqual([item.id for item in res_a.items], [f3.id, f2.id, f1.id])
        self.assertEqual(res_a.total, 3)

        # Escaped LIKE wildcards %, _, \
        self.assertEqual(
            [i.id for i in list_game_listing_fields(search='100%', session=self.session).items],
            [f1.id],
        )
        self.assertEqual(
            [i.id for i in list_game_listing_fields(search='Real_Rank', session=self.session).items],
            [f1.id],
        )
        self.assertEqual(
            [i.id for i in list_game_listing_fields(search='\\ Slash', session=self.session).items],
            [f1.id],
        )

        # Scope, field_type, is_active, is_published, game_platform_id filters
        self.assertEqual(
            [i.id for i in list_game_listing_fields(scope='game_platform', session=self.session).items],
            [f3.id],
        )
        self.assertEqual(
            [i.id for i in list_game_listing_fields(field_type='boolean', session=self.session).items],
            [f4.id],
        )
        self.assertEqual(
            [i.id for i in list_game_listing_fields(game_id=game_a.id, is_active=False, session=self.session).items],
            [f2.id],
        )
        self.assertEqual(
            [i.id for i in list_game_listing_fields(game_id=game_a.id, is_published=True, session=self.session).items],
            [f3.id],
        )
        self.assertEqual(
            [i.id for i in list_game_listing_fields(game_platform_id=gps_a[0].id, session=self.session).items],
            [f3.id],
        )

        # Pagination + validation errors
        paged = list_game_listing_fields(game_id=game_a.id, page=2, per_page=2, session=self.session)
        self.assertEqual(paged.total, 3)
        self.assertEqual(paged.total_pages, 2)
        self.assertEqual([i.id for i in paged.items], [f1.id])
        empty_page = list_game_listing_fields(game_id=game_a.id, page=5, per_page=2, session=self.session)
        self.assertEqual(empty_page.items, ())

        for invalid_kw in (
            dict(page=0),
            dict(per_page=0),
            dict(per_page=101),
            dict(scope='invalid'),
            dict(field_type='bad'),
            dict(is_active='true'),
            dict(is_published=1),
        ):
            with self.assertRaises(GameListingFieldValidationError):
                list_game_listing_fields(**invalid_kw, session=self.session)

    def test_update_immutability_type_change_dependencies_and_override_compatibility(self):
        actor = self._create_actor()
        game, _, gps = self._seed_game_with_platforms(platform_count=2)

        # Update requires at least one attribute
        field = create_game_listing_field(
            game.id,
            'old_key',
            'Old Label',
            FieldType.TEXT,
            min_length=2,
            max_length=50,
            session=self.session,
        )
        with self.assertRaises(GameListingFieldValidationError):
            update_game_listing_field(field.id, session=self.session)

        # Signature prevents changing game_id / game_platform_id / scope / is_active
        with self.assertRaises(TypeError):
            update_game_listing_field(field.id, scope='game_platform', session=self.session)  # type: ignore[call-arg]

        # Type change in draft without explicitly clearing incompatible rules fails
        with self.assertRaises(GameListingFieldValidationError):
            update_game_listing_field(field.id, field_type='number', session=self.session)

        # Draft field_key and field_type change succeeds when old rules explicitly cleared
        gp0_rev = get_game_platform(gps[0].id, session=self.session).draft_revision
        gp1_rev = get_game_platform(gps[1].id, session=self.session).draft_revision
        changed = update_game_listing_field(
            field.id,
            field_key='new_numeric_key',
            field_type='number',
            min_length=None,
            max_length=None,
            min_value=Decimal('0'),
            max_value=Decimal('99.5'),
            allow_decimal=True,
            actor_user_id=actor.id,
            session=self.session,
        )
        self.assertEqual(changed.field_key, 'new_numeric_key')
        self.assertEqual(changed.field_type, 'number')
        self.assertEqual(get_game_platform(gps[0].id, session=self.session).draft_revision, gp0_rev + 1)
        self.assertEqual(get_game_platform(gps[1].id, session=self.session).draft_revision, gp1_rev + 1)

        # No-op update emits no audit and increments no revision
        audit_count_before = len(self._get_field_audits(field.id))
        gp0_rev_before_noop = get_game_platform(gps[0].id, session=self.session).draft_revision
        noop = update_game_listing_field(
            field.id,
            field_key='NEW_NUMERIC_KEY',
            min_value=0,
            max_value=99.5,
            session=self.session,
        )
        self.assertEqual(noop, changed)
        self.assertEqual(len(self._get_field_audits(field.id)), audit_count_before)
        self.assertEqual(
            get_game_platform(gps[0].id, session=self.session).draft_revision,
            gp0_rev_before_noop,
        )

        # Field override compatibility pre-check blocks incompatible field bounds/type
        override = GamePlatformFieldOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gps[0].id,
            field_id=field.id,
            parent_scope=FieldScope.GAME,
            min_value_override=Decimal('25.0000'),
        )
        self.session.add(override)
        self.session.flush()
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(field.id, max_value=Decimal('10.0000'), session=self.session)
        # Verify persisted field and revisions did not mutate
        self.assertEqual(get_game_listing_field(field.id, session=self.session).max_value, Decimal('99.5000'))
        self.assertEqual(
            get_game_platform(gps[0].id, session=self.session).draft_revision,
            gp0_rev_before_noop,
        )
        # Also test type change blocked by existing min_value_override
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(
                field.id,
                field_type='boolean',
                min_value=None,
                max_value=None,
                allow_decimal=None,
                session=self.session,
            )
        self.session.delete(override)
        self.session.flush()

        # Select -> multi_select allowed with options, select -> text blocked by options or option overrides
        sel_field = create_game_listing_field(
            game.id, 'server_sel', 'Server', 'select', session=self.session
        )
        opt = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=sel_field.id,
            option_value='na',
            option_label='North America',
            display_order=0,
        )
        self.session.add(opt)
        self.session.flush()
        switched = update_game_listing_field(
            sel_field.id, field_type='multi_select', session=self.session
        )
        self.assertEqual(switched.field_type, 'multi_select')
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(sel_field.id, field_type='text', session=self.session)
        self.session.delete(opt)
        self.session.flush()

        added_opt_override = GamePlatformFieldOptionOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gps[0].id,
            field_id=sel_field.id,
            parent_scope=FieldScope.GAME,
            option_id=None,
            added_option_value='eu',
            added_option_label='Europe',
            added_display_order=0,
        )
        self.session.add(added_opt_override)
        self.session.flush()
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(sel_field.id, field_type='text', session=self.session)
        self.session.delete(added_opt_override)
        self.session.flush()

        # Publish field: structural attributes immutable, label/help_text still mutable
        self._mark_field_published(field.id, gp_id=gps[0].id)
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(field.id, field_key='renamed_pub', session=self.session)
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(
                field.id,
                field_type='boolean',
                min_value=None,
                max_value=None,
                allow_decimal=None,
                session=self.session,
            )
        pub_label_update = update_game_listing_field(
            field.id,
            field_key='new_numeric_key',
            label='Published New Label',
            session=self.session,
        )
        self.assertEqual(pub_label_update.label, 'Published New Label')
        self.assertTrue(pub_label_update.is_published)

    def test_revision_fanout_publication_preservation_and_status_transitions(self):
        actor = self._create_actor()
        game_a, _, gps_a = self._seed_game_with_platforms(suffix='fa', platform_count=3)
        game_b, _, gps_b = self._seed_game_with_platforms(suffix='fb', platform_count=1)

        # Deactivate one platform of game_a; inactive GamePlatforms must still receive fanout!
        set_game_platform_active(gps_a[2].id, False, session=self.session)
        self._mark_gp_published(gps_a[0].id)

        pub_gp_before = get_game_platform(gps_a[0].id, session=self.session)
        other_gp_before = get_game_platform(gps_b[0].id, session=self.session)

        # 1. Create common field -> all 3 GPs on game_a bump +1; game_b unchanged
        common = create_game_listing_field(
            game_a.id, 'rank_score', 'Rank Score', 'number', session=self.session
        )
        for gp in gps_a:
            expected = 2 if gp.id == pub_gp_before.id else 2
            self.assertEqual(get_game_platform(gp.id, session=self.session).draft_revision, expected)
        self.assertEqual(
            get_game_platform(gps_b[0].id, session=self.session).draft_revision,
            other_gp_before.draft_revision,
        )

        # Snapshot/publication metadata preserved
        pub_gp_after = get_game_platform(gps_a[0].id, session=self.session)
        self.assertEqual(pub_gp_after.current_config_version, pub_gp_before.current_config_version)
        self.assertEqual(pub_gp_after.published_revision, pub_gp_before.published_revision)

        # 2. Update common field -> +1 to all 3 GPs
        update_game_listing_field(common.id, label='Updated Score', session=self.session)
        for gp in gps_a:
            self.assertEqual(get_game_platform(gp.id, session=self.session).draft_revision, 3)

        # 3. Set active/inactive common field + reject non-bool + suppress repeat
        with self.assertRaises(GameListingFieldValidationError):
            set_game_listing_field_active(common.id, 0, session=self.session)  # type: ignore[arg-type]

        deactivated = set_game_listing_field_active(
            common.id, False, actor_user_id=actor.id, session=self.session
        )
        self.assertFalse(deactivated.is_active)
        for gp in gps_a:
            self.assertEqual(get_game_platform(gp.id, session=self.session).draft_revision, 4)

        repeated = set_game_listing_field_active(common.id, False, session=self.session)
        self.assertEqual(repeated, deactivated)
        for gp in gps_a:
            self.assertEqual(get_game_platform(gp.id, session=self.session).draft_revision, 4)

        # 4. Delete common field -> +1 to all 3 GPs (even when gps_a[0] is published!)
        delete_game_listing_field(common.id, actor_user_id=actor.id, session=self.session)
        for gp in gps_a:
            self.assertEqual(get_game_platform(gp.id, session=self.session).draft_revision, 5)
        with self.assertRaises(GameListingFieldNotFoundError):
            get_game_listing_field(common.id, session=self.session)

        # 5. Platform-specific operations affect ONLY owning GamePlatform
        plat_field = create_game_listing_field(
            game_a.id,
            'psn_handle',
            'PSN Handle',
            'text',
            game_platform_id=gps_a[1].id,
            session=self.session,
        )
        self.assertEqual(get_game_platform(gps_a[0].id, session=self.session).draft_revision, 5)
        self.assertEqual(get_game_platform(gps_a[1].id, session=self.session).draft_revision, 6)
        self.assertEqual(get_game_platform(gps_a[2].id, session=self.session).draft_revision, 5)

        update_game_listing_field(plat_field.id, label='PSN ID', session=self.session)
        self.assertEqual(get_game_platform(gps_a[1].id, session=self.session).draft_revision, 7)

        set_game_listing_field_active(plat_field.id, False, session=self.session)
        self.assertEqual(get_game_platform(gps_a[1].id, session=self.session).draft_revision, 8)

        delete_game_listing_field(plat_field.id, session=self.session)
        self.assertEqual(get_game_platform(gps_a[1].id, session=self.session).draft_revision, 9)
        self.assertEqual(get_game_platform(gps_a[0].id, session=self.session).draft_revision, 5)

        # Published GamePlatformConfigVersion untouched
        cfg_count = self.session.execute(
            select(GamePlatformConfigVersion).where(
                GamePlatformConfigVersion.game_platform_id == gps_a[0].id
            )
        ).scalars().all()
        self.assertEqual(len(cfg_count), 1)
        self.assertEqual(cfg_count[0].version_number, 1)

    def test_deletion_restrictions_persisted_pending_dirty_and_scheduled_deletions(self):
        actor = self._create_actor()
        game, _, gps = self._seed_game_with_platforms(platform_count=2)

        # 1. Draft common field with persisted/pending/dirty deps cannot be deleted
        sel_common = create_game_listing_field(
            game.id, 'tier_select', 'Tier Select', 'select', session=self.session
        )
        opt = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=sel_common.id,
            option_value='gold',
            option_label='Gold',
            display_order=0,
        )
        self.session.add(opt)
        self.session.flush()
        with self.assertRaises(GameListingFieldDependencyError):
            delete_game_listing_field(sel_common.id, session=self.session)

        # Scheduled deletion of child unblocks field deletion
        self.session.delete(opt)
        delete_game_listing_field(sel_common.id, actor_user_id=actor.id, session=self.session)

        # 2. Pending and dirty field_override / option_override block deletion
        common2 = create_game_listing_field(
            game.id, 'ovr_blocked', 'Override Blocked', 'select', session=self.session
        )
        pending_ovr = GamePlatformFieldOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gps[0].id,
            field_id=common2.id,
            parent_scope=FieldScope.GAME,
            label_override='Pending Override',
        )
        self.session.add(pending_ovr)
        with self.assertRaises(GameListingFieldDependencyError):
            delete_game_listing_field(common2.id, session=self.session)
        self.session.expunge(pending_ovr)

        other_common = create_game_listing_field(
            game.id, 'other_common', 'Other Common', 'select', session=self.session
        )
        dirty_ovr = GamePlatformFieldOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gps[0].id,
            field_id=other_common.id,
            parent_scope=FieldScope.GAME,
            label_override='Moved Later',
        )
        self.session.add(dirty_ovr)
        self.session.flush()
        dirty_ovr.field_id = common2.id
        with self.assertRaises(GameListingFieldDependencyError):
            delete_game_listing_field(common2.id, session=self.session)
        self.session.delete(dirty_ovr)
        self.session.flush()

        # 3. Draft platform-scoped field on PUBLISHED GamePlatform is blocked by model rule
        plat_draft_on_pub = create_game_listing_field(
            game.id,
            'pub_gp_draft_field',
            'Draft on Pub GP',
            'text',
            game_platform_id=gps[0].id,
            session=self.session,
        )
        self._mark_gp_published(gps[0].id)
        with self.assertRaises(GameListingFieldDependencyError):
            delete_game_listing_field(plat_draft_on_pub.id, session=self.session)

        # 4. Published common field is blocked
        pub_common = create_game_listing_field(
            game.id, 'pub_common', 'Pub Common', 'boolean', session=self.session
        )
        self._mark_field_published(pub_common.id)
        with self.assertRaises(GameListingFieldDependencyError):
            delete_game_listing_field(pub_common.id, session=self.session)

    def test_transaction_ownership_and_audit_atomicity(self):
        actor = self._create_actor()
        game, _, gps = self._seed_game_with_platforms(platform_count=2)

        # Standalone commit (session=None) + rollback on audit failure
        standalone_game = create_game('SA Game', f'sa-game-{uuid.uuid4().hex[:6]}')
        standalone_plat = create_platform('SA Plat', f'sa-plat-{uuid.uuid4().hex[:6]}')
        sa_gp = create_game_platform(standalone_game.id, standalone_plat.id)
        sa_field = None

        try:
            sa_field = create_game_listing_field(
                standalone_game.id,
                'sa_field',
                'SA Field',
                'number',
                min_value=Decimal('5.25'),
                actor_user_id=actor.id,
            )
            self.assertEqual(get_game_platform(sa_gp.id).draft_revision, 2)
            self.assertEqual(len(self._get_field_audits(sa_field.id)), 1)

            with patch(
                'app.services.catalogue.field_service.record_audit_event',
                side_effect=AuditLoggingPersistenceError("audit down"),
            ):
                with self.assertRaises(GameListingFieldPersistenceError):
                    create_game_listing_field(
                        standalone_game.id, 'fail_sa', 'Fail SA', 'text'
                    )
                with self.assertRaises(GameListingFieldPersistenceError):
                    update_game_listing_field(sa_field.id, label='Never Saved')
                with self.assertRaises(GameListingFieldPersistenceError):
                    set_game_listing_field_active(sa_field.id, False)
                with self.assertRaises(GameListingFieldPersistenceError):
                    delete_game_listing_field(sa_field.id)

            # Verify standalone state was rolled back cleanly on all failures
            self.assertEqual(get_game_platform(sa_gp.id).draft_revision, 2)
            self.assertEqual(get_game_listing_field(sa_field.id).label, 'SA Field')
            self.assertTrue(get_game_listing_field(sa_field.id).is_active)

            # Caller-owned Session never commits/rolls back/closes/begin_nested and restores on active failure
            caller_s = Session(
                bind=self.connection,
                expire_on_commit=False,
                join_transaction_mode='create_savepoint',
            )
            try:
                created_c = create_game_listing_field(
                    game.id, 'caller_f', 'Caller Field', 'text', session=caller_s
                )
                self.assertTrue(caller_s.in_transaction())
                gp0_rev_before = get_game_platform(gps[0].id, session=caller_s).draft_revision

                with patch.object(caller_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                     patch.object(caller_s, 'rollback', side_effect=AssertionError("rollback forbidden")), \
                     patch.object(caller_s, 'close', side_effect=AssertionError("close forbidden")), \
                     patch.object(caller_s, 'begin_nested', side_effect=AssertionError("begin_nested forbidden")):
                    updated_c = update_game_listing_field(
                        created_c.id, label='Caller Updated', session=caller_s
                    )
                    self.assertEqual(updated_c.label, 'Caller Updated')
                    self.assertEqual(
                        get_game_platform(gps[0].id, session=caller_s).draft_revision,
                        gp0_rev_before + 1,
                    )

                # Mocked audit failure restores both field and gp.draft_revision in active caller tx
                gp0_rev_mid = get_game_platform(gps[0].id, session=caller_s).draft_revision
                with patch(
                    'app.services.catalogue.field_service.record_audit_event',
                    side_effect=AuditLoggingPersistenceError("audit down"),
                ):
                    with self.assertRaises(GameListingFieldPersistenceError):
                        update_game_listing_field(
                            created_c.id, label='Reverted In Memory', session=caller_s
                        )
                self.assertEqual(
                    get_game_listing_field(created_c.id, session=caller_s).label,
                    'Caller Updated',
                )
                self.assertEqual(
                    get_game_platform(gps[0].id, session=caller_s).draft_revision,
                    gp0_rev_mid,
                )

                # Outer caller rollback undoes created_c, updates, revisions, and audit records
                caller_s.rollback()
                with self.assertRaises(GameListingFieldNotFoundError):
                    get_game_listing_field(created_c.id, session=caller_s)
                self.assertEqual(self._get_field_audits(created_c.id, session=caller_s), [])
            finally:
                if caller_s.in_transaction():
                    caller_s.rollback()
                caller_s.close()

            # Real SQL flush failure (invalid FK actor_user_id) puts caller Session into PendingRollbackError
            fail_s = Session(
                bind=self.connection,
                expire_on_commit=False,
                join_transaction_mode='create_savepoint',
            )
            missing_actor_id = uuid.uuid4()
            try:
                with self.assertRaises(GameListingFieldPersistenceError):
                    create_game_listing_field(
                        game.id,
                        'db_fail_f',
                        'DB Fail',
                        'text',
                        actor_user_id=missing_actor_id,
                        session=fail_s,
                    )
                with self.assertRaises(PendingRollbackError):
                    fail_s.execute(select(GameListingField.id).limit(1))
            finally:
                fail_s.rollback()
                fail_s.close()
        finally:
            if sa_field is not None:
                delete_game_listing_field(sa_field.id)
            delete_game_platform(sa_gp.id)
            delete_game(standalone_game.id)
            delete_platform(standalone_plat.id)

    def test_set_active_and_delete_model_hook_exception_translation(self):
        actor = self._create_actor('hook_admin')
        game, _, gps = self._seed_game_with_platforms(platform_count=2)

        # Common field with valid persisted bounds + attached override
        field = create_game_listing_field(
            game.id,
            'bounded_text',
            'Bounded Text',
            'text',
            min_length=2,
            max_length=10,
            actor_user_id=actor.id,
            session=self.session,
        )
        override = GamePlatformFieldOverride(
            id=uuid.uuid4(),
            game_id=game.id,
            game_platform_id=gps[0].id,
            field_id=field.id,
            parent_scope=FieldScope.GAME,
            min_length_override=5,
        )
        self.session.add(override)
        self.session.flush()

        # Case 3: Deactivation with an attached override that violates model validation rules
        # (real SQLAlchemy Session before_flush listener `_guard_field_override_on_before_flush`
        # raises ValueError on flush when dirty override conflicts with parent max_length).
        gp0_rev_before = get_game_platform(gps[0].id, session=self.session).draft_revision
        audits_before = len(self._get_field_audits(field.id))
        override.min_length_override = 20  # conflicts with field.max_length == 10 on flush
        with self.assertRaises(GameListingFieldConflictError):
            set_game_listing_field_active(
                field.id, False, actor_user_id=actor.id, session=self.session
            )
        # In-memory state, draft_revision, and unsaved AuditLog were restored/expunged
        self.assertTrue(get_game_listing_field(field.id, session=self.session).is_active)
        self.assertEqual(
            get_game_platform(gps[0].id, session=self.session).draft_revision,
            gp0_rev_before,
        )
        self.assertEqual(len(self._get_field_audits(field.id)), audits_before)
        self.assertFalse(
            any(isinstance(obj, AuditLog) for obj in self.session.new)
        )
        override.min_length_override = 5
        self.session.flush()

        # Case 8: No-op deactivation/activation after status change emits no audit and no revision bump
        set_game_listing_field_active(field.id, False, actor_user_id=actor.id, session=self.session)
        rev_after_deact = get_game_platform(gps[0].id, session=self.session).draft_revision
        audits_after_deact = len(self._get_field_audits(field.id))
        noop_res = set_game_listing_field_active(
            field.id, False, actor_user_id=actor.id, session=self.session
        )
        self.assertFalse(noop_res.is_active)
        self.assertEqual(
            get_game_platform(gps[0].id, session=self.session).draft_revision,
            rev_after_deact,
        )
        self.assertEqual(len(self._get_field_audits(field.id)), audits_after_deact)

        # Case 1: Activation where catalogue model invariant hooks fire ON THE TARGET FIELD
        # (`_guard_published_field_delete_before_cascades` -> `enforce_publication_marker_and_immutability`)
        # raising CatalogueImmutabilityError and TypeError -> must become
        # GameListingFieldConflictError (NOT ValidationError), and real immutability enforcement
        # on published target field via update_game_listing_field raises GameListingFieldConflictError.
        self._mark_gp_published(gps[0].id)
        now = datetime.now(timezone.utc)
        with authorize_first_publication(self.session, override, now):
            override.first_published_at = now
            self.session.flush()
        draft_common = create_game_listing_field(
            game.id, 'draft_hook_test', 'Draft Hook Test', 'text', session=self.session
        )
        set_game_listing_field_active(draft_common.id, False, session=self.session)

        target_hook_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            with patch(
                'app.models.game_listing_field.enforce_publication_marker_and_immutability',
                side_effect=CatalogueImmutabilityError("Target field marker locked."),
            ):
                with self.assertRaises(GameListingFieldConflictError):
                    set_game_listing_field_active(draft_common.id, True, session=target_hook_s)
            with patch(
                'app.models.game_listing_field.enforce_publication_marker_and_immutability',
                side_effect=TypeError("GameListingField.first_published_at must be a datetime instance or None."),
            ):
                with self.assertRaises(GameListingFieldConflictError):
                    set_game_listing_field_active(draft_common.id, True, session=target_hook_s)
        finally:
            if target_hook_s.in_transaction():
                target_hook_s.rollback()
            target_hook_s.close()

        # Real target-field published immutability violation via update_game_listing_field
        sel_f = create_game_listing_field(
            game.id, 'sel_immut', 'Sel Immut', 'select', session=self.session
        )
        set_game_listing_field_active(sel_f.id, False, session=self.session)
        self._mark_field_published(sel_f.id)
        with self.assertRaises(GameListingFieldConflictError):
            update_game_listing_field(sel_f.id, field_key='tampered_published_key', session=self.session)

        # Attribution Regression A (Activation + Phase 1 Deletion):
        # Unrelated pending invariant hook failure on another object (`opt_row` on `sel_f`,
        # unrelated `GameListingField` `unrel_f`, or `unrelated_override` on `other_b`) must
        # propagate its original exception UNMASKED rather than misattributing it to `draft_common`.
        opt_row = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=sel_f.id,
            option_value='v1',
            option_label='V1',
            display_order=0,
        )
        self.session.add(opt_row)
        self.session.flush()

        unrel_f = create_game_listing_field(
            game.id, 'unrel_field', 'Unrelated Field', 'text', session=self.session
        )

        attr_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            opt_in_s = attr_s.execute(
                select(GameListingFieldOption).where(GameListingFieldOption.id == opt_row.id)
            ).scalar_one()
            draft_rev_before = get_game_platform(gps[0].id, session=attr_s).draft_revision
            opt_in_s.first_published_at = now

            with patch.object(attr_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(attr_s, 'rollback', side_effect=AssertionError("rollback forbidden")):
                with self.assertRaises(CatalogueImmutabilityError) as act_unrel_ctx:
                    set_game_listing_field_active(draft_common.id, True, session=attr_s)
                self.assertNotIsInstance(act_unrel_ctx.exception, GameListingFieldServiceError)
                self.assertTrue(attr_s.in_transaction())
                self.assertIn(opt_in_s, attr_s.dirty)
                self.assertFalse(get_game_listing_field(draft_common.id, session=attr_s).is_active)
                self.assertEqual(
                    get_game_platform(gps[0].id, session=attr_s).draft_revision,
                    draft_rev_before,
                )
                self.assertFalse(any(isinstance(o, AuditLog) for o in attr_s.new))

                # Unrelated invariant-hook exception during delete_game_listing_field Phase 1
                with self.assertRaises(CatalogueImmutabilityError) as del_unrel_ctx:
                    delete_game_listing_field(draft_common.id, session=attr_s)
                self.assertNotIsInstance(del_unrel_ctx.exception, GameListingFieldServiceError)
                self.assertTrue(attr_s.in_transaction())
                self.assertIn(opt_in_s, attr_s.dirty)
                self.assertEqual(get_game_listing_field(draft_common.id, session=attr_s).id, draft_common.id)
                self.assertEqual(
                    get_game_platform(gps[0].id, session=attr_s).draft_revision,
                    draft_rev_before,
                )
                self.assertFalse(any(isinstance(o, AuditLog) for o in attr_s.new))

                # Reachable TypeError on unrelated option also propagates unmasked
                opt_in_s.first_published_at = 'not-a-datetime'  # type: ignore[assignment]
                with self.assertRaises(TypeError) as act_type_ctx:
                    set_game_listing_field_active(draft_common.id, True, session=attr_s)
                self.assertNotIsInstance(act_type_ctx.exception, GameListingFieldServiceError)
                with self.assertRaises(TypeError) as del_type_ctx:
                    delete_game_listing_field(draft_common.id, session=attr_s)
                self.assertNotIsInstance(del_type_ctx.exception, GameListingFieldServiceError)

            opt_in_s.first_published_at = None
            attr_s.flush()

            # Unrelated GameListingField (`unrel_f`, same model class!) with invalid marker
            unrel_in_s = attr_s.execute(
                select(GameListingField).where(GameListingField.id == unrel_f.id)
            ).scalar_one()
            unrel_in_s.first_published_at = now
            with self.assertRaises(CatalogueImmutabilityError) as unrel_f_act_ctx:
                set_game_listing_field_active(draft_common.id, True, session=attr_s)
            self.assertNotIsInstance(unrel_f_act_ctx.exception, GameListingFieldServiceError)
            with self.assertRaises(CatalogueImmutabilityError) as unrel_f_del_ctx:
                delete_game_listing_field(draft_common.id, session=attr_s)
            self.assertNotIsInstance(unrel_f_del_ctx.exception, GameListingFieldServiceError)
            unrel_in_s.first_published_at = None
            attr_s.flush()

            # Unrelated override compatibility ValueError on ANOTHER field (`other_b`) must also
            # propagate unmasked during both activation and Phase 1 deletion of `draft_common`.
            other_b = create_game_listing_field(
                game.id, 'other_b_bounds', 'Other B', 'text', min_length=1, max_length=8, session=attr_s
            )
            other_ov = GamePlatformFieldOverride(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=gps[0].id,
                field_id=other_b.id,
                parent_scope=FieldScope.GAME,
                min_length_override=50,  # exceeds other_b.max_length == 8
            )
            attr_s.add(other_ov)
            with self.assertRaises(ValueError) as unrel_ov_act_ctx:
                set_game_listing_field_active(draft_common.id, True, session=attr_s)
            self.assertNotIsInstance(unrel_ov_act_ctx.exception, GameListingFieldServiceError)
            with self.assertRaises(ValueError) as unrel_ov_del_ctx:
                delete_game_listing_field(draft_common.id, session=attr_s)
            self.assertNotIsInstance(unrel_ov_del_ctx.exception, GameListingFieldServiceError)
            self.assertIn(other_ov, attr_s.new)
            attr_s.expunge(other_ov)

            # Attribution Regression B (Unrelated pending deletion guard during Phase 1 & activation):
            # Scheduling deletion of an unrelated published object (`override` or published `sel_f`)
            # in the caller's Session must NOT become GameListingFieldDependencyError / ConflictError
            # when deleting or activating `draft_common`. Caller transaction remains active and
            # unrelated deleted object stays staged in `session.deleted`.
            pub_ovr_in_s = attr_s.execute(
                select(GamePlatformFieldOverride).where(
                    GamePlatformFieldOverride.id == override.id
                )
            ).scalar_one()
            attr_s.delete(pub_ovr_in_s)
            rev_before_del_guard = get_game_platform(gps[0].id, session=attr_s).draft_revision
            with patch.object(attr_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(attr_s, 'rollback', side_effect=AssertionError("rollback forbidden")):
                with self.assertRaises(CatalogueImmutabilityError) as ph1_del_guard_ctx:
                    delete_game_listing_field(draft_common.id, session=attr_s)
                self.assertNotIsInstance(
                    ph1_del_guard_ctx.exception, GameListingFieldServiceError
                )
                self.assertTrue(attr_s.in_transaction())
                self.assertIn(pub_ovr_in_s, attr_s.deleted)
                self.assertEqual(
                    get_game_listing_field(draft_common.id, session=attr_s).id,
                    draft_common.id,
                )
                self.assertEqual(
                    get_game_platform(gps[0].id, session=attr_s).draft_revision,
                    rev_before_del_guard,
                )
                self.assertFalse(any(isinstance(o, AuditLog) for o in attr_s.new))

                # Activation must not translate unrelated deletion guards either
                with self.assertRaises(CatalogueImmutabilityError) as act_del_guard_ctx:
                    set_game_listing_field_active(draft_common.id, True, session=attr_s)
                self.assertNotIsInstance(
                    act_del_guard_ctx.exception, GameListingFieldServiceError
                )
                self.assertIn(pub_ovr_in_s, attr_s.deleted)
            attr_s.rollback()

            # Attribution Regression C (Unrelated failure on an affected GamePlatform during activation):
            # 1. Scheduling deletion of an affected published GamePlatform (`gps[0]`) for a
            #    common field (`draft_common`) triggers `_assert_game_platform_deletable` during
            #    flush, but must propagate unmasked with `draft_common.is_active` and `draft_revision`
            #    restored in memory.
            gp0_in_s = attr_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[0].id)
            ).scalar_one()
            gp0_rev_before = int(gp0_in_s.draft_revision)
            attr_s.delete(gp0_in_s)
            with patch.object(attr_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(attr_s, 'rollback', side_effect=AssertionError("rollback forbidden")):
                with self.assertRaises(CatalogueImmutabilityError) as gp_del_ctx:
                    set_game_listing_field_active(draft_common.id, True, session=attr_s)
                self.assertNotIsInstance(gp_del_ctx.exception, GameListingFieldServiceError)
                self.assertTrue(attr_s.in_transaction())
                self.assertIn(gp0_in_s, attr_s.deleted)
                self.assertFalse(get_game_listing_field(draft_common.id, session=attr_s).is_active)
                self.assertEqual(int(gp0_in_s.draft_revision), gp0_rev_before)
                self.assertFalse(any(isinstance(o, AuditLog) for o in attr_s.new))
            attr_s.rollback()

            # 2. An unrelated dirty change / invariant hook involving an affected GamePlatform (`gps[0]`)
            #    must NOT be misattributed as a conflict for `draft_common` during activation.
            gp0_dirty_s = attr_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[0].id)
            ).scalar_one()
            gp0_dirty_rev_before = int(gp0_dirty_s.draft_revision)

            def _gp_unrelated_invariant(_mapper, _conn, target):
                if target.id == gp0_dirty_s.id:
                    raise ValueError("Unrelated GamePlatform invariant failure.")

            event.listen(GamePlatform, 'before_update', _gp_unrelated_invariant)
            try:
                with self.assertRaises(ValueError) as gp_inv_ctx:
                    set_game_listing_field_active(draft_common.id, True, session=attr_s)
                self.assertNotIsInstance(gp_inv_ctx.exception, GameListingFieldServiceError)
            finally:
                event.remove(GamePlatform, 'before_update', _gp_unrelated_invariant)
            attr_s.rollback()
            self.assertEqual(
                get_game_platform(gps[0].id, session=attr_s).draft_revision,
                gp0_dirty_rev_before,
            )

            # 3. Also test a real unrelated dirty `GameListingField` scoped to affected `gps[0]`
            #    plus confirm directly that a catalogue hook traceback whose subject is `gps[0]`
            #    does not falsely attribute a target-field conflict.
            plat_other = create_game_listing_field(
                game.id,
                'plat_unrel_gp0',
                'Unrelated On GP0',
                'text',
                game_platform_id=gps[0].id,
                session=attr_s,
            )
            attr_s.flush()
            plat_other_orm = attr_s.execute(
                select(GameListingField).where(GameListingField.id == plat_other.id)
            ).scalar_one()
            plat_other_orm.first_published_at = now
            with self.assertRaises(CatalogueImmutabilityError) as plat_other_ctx:
                set_game_listing_field_active(draft_common.id, True, session=attr_s)
            self.assertNotIsInstance(plat_other_ctx.exception, GameListingFieldServiceError)
            attr_s.rollback()

            try:
                from app.models.game_platform import _assert_game_platform_deletable
                gp0_check = attr_s.execute(
                    select(GamePlatform).where(GamePlatform.id == gps[0].id)
                ).scalar_one()
                try:
                    _assert_game_platform_deletable(attr_s, gp0_check)
                except CatalogueImmutabilityError as real_gp_exc:
                    target_field_orm = attr_s.execute(
                        select(GameListingField).where(GameListingField.id == draft_common.id)
                    ).scalar_one()
                    self.assertFalse(
                        field_service._is_catalogue_invariant_hook_for_target(
                            real_gp_exc, field=target_field_orm
                        )
                    )
            finally:
                attr_s.rollback()
        finally:
            if attr_s.in_transaction():
                attr_s.rollback()
            attr_s.close()

        # Also test unrelated published GameListingField scheduled for deletion during Phase 1
        pub_f_del_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            pub_sel_in_s = pub_f_del_s.execute(
                select(GameListingField).where(GameListingField.id == sel_f.id)
            ).scalar_one()
            pub_f_del_s.delete(pub_sel_in_s)
            with self.assertRaises(CatalogueImmutabilityError) as pub_f_ctx:
                delete_game_listing_field(draft_common.id, session=pub_f_del_s)
            self.assertNotIsInstance(pub_f_ctx.exception, GameListingFieldServiceError)
            self.assertTrue(pub_f_del_s.in_transaction())
            self.assertIn(pub_sel_in_s, pub_f_del_s.deleted)
        finally:
            if pub_f_del_s.in_transaction():
                pub_f_del_s.rollback()
            pub_f_del_s.close()

        # In Phase 2 (deletion flush) too, an unrelated option failure (with record_audit_event
        # mocked out) must propagate unmasked instead of misattributing to `draft_common`.
        phase2_inv_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            opt_in_p2 = phase2_inv_s.execute(
                select(GameListingFieldOption).where(GameListingFieldOption.id == opt_row.id)
            ).scalar_one()
            opt_in_p2.first_published_at = now
            with patch('app.services.catalogue.field_service.record_audit_event', return_value=None):
                with self.assertRaises(CatalogueImmutabilityError) as p2_unrel_ctx:
                    delete_game_listing_field(draft_common.id, session=phase2_inv_s)
                self.assertNotIsInstance(p2_unrel_ctx.exception, GameListingFieldServiceError)
        finally:
            if phase2_inv_s.in_transaction():
                phase2_inv_s.rollback()
            phase2_inv_s.close()

        # Clean up option before testing target deletion-prohibition hooks
        self.session.delete(opt_row)
        self.session.flush()

        # Case 4: Deletion where actual catalogue deletion-prohibition hook (`_assert_field_deletable`
        # via `_guard_published_field_delete_before_cascades` & `_prevent_published_field_delete`)
        # raises CatalogueImmutabilityError on the target field -> GameListingFieldDependencyError.
        hook_del_pub_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            with patch(
                'app.services.catalogue.field_service._assert_field_can_be_deleted',
                return_value=None,
            ):
                with self.assertRaises(GameListingFieldDependencyError):
                    delete_game_listing_field(sel_f.id, session=hook_del_pub_s)
        finally:
            if hook_del_pub_s.in_transaction():
                hook_del_pub_s.rollback()
            hook_del_pub_s.close()

        # Genuine DB IntegrityError during Phase 2 target deletion flush -> DependencyError
        sel_draft = create_game_listing_field(
            game.id, 'sel_fk_dep', 'Sel FK Dep', 'select', session=self.session
        )
        fk_opt = GameListingFieldOption(
            id=uuid.uuid4(),
            field_id=sel_draft.id,
            option_value='k1',
            option_label='K1',
            display_order=0,
        )
        self.session.add(fk_opt)
        self.session.flush()
        fk_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        orig_flush = Session.flush

        def _fail_second_flush(sess_self, objects=None):
            if any(
                isinstance(o, GameListingField) and o.id == sel_draft.id
                for o in sess_self.deleted
            ):
                raise IntegrityError("DELETE", {}, Exception("RESTRICT"))
            return orig_flush(sess_self, objects=objects)

        try:
            with patch(
                'app.services.catalogue.field_service._assert_field_can_be_deleted',
                return_value=None,
            ), patch.object(Session, 'flush', _fail_second_flush):
                with self.assertRaises(GameListingFieldDependencyError):
                    delete_game_listing_field(sel_draft.id, session=fk_s)
        finally:
            if fk_s.in_transaction():
                fk_s.rollback()
            fk_s.close()
        self.session.delete(fk_opt)
        self.session.flush()

        # Case 5a: Deletion where actual deletion-prohibition guard (`_assert_field_deletable` ->
        # `_resolve_gp_instance`) raises raw ValueError -> GameListingFieldDependencyError.
        game2, _, _ = self._seed_game_with_platforms(suffix='hk2', platform_count=1)
        deletable = create_game_listing_field(
            game2.id, 'hook_del', 'Hook Del', 'text', session=self.session
        )
        hook_s4 = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            with patch(
                'app.models.game_listing_field._assert_field_deletable',
                side_effect=ValueError("Referenced GamePlatform is marked for deletion."),
            ):
                with self.assertRaises(GameListingFieldDependencyError):
                    delete_game_listing_field(deletable.id, session=hook_s4)
        finally:
            if hook_s4.in_transaction():
                hook_s4.rollback()
            hook_s4.close()

        # Case 5b: Unrelated SQLAlchemy event listeners (Session before_flush, mapper before_update,
        # and mapper before_delete) raising ValueError (even containing 'delete' and 'option') must NOT
        # be classified as GGX catalogue model hooks -> propagate unmasked as raw ValueError.
        def _unrelated_before_flush(_sess, _ctx, _inst):
            raise ValueError("Unrelated listener failure mentioning option and delete.")

        def _unrelated_before_update(_mapper, _conn, _target):
            raise ValueError("Unrelated update listener mentioning option and publish.")

        def _unrelated_before_delete(_mapper, _conn, _target):
            raise ValueError("Unrelated delete listener mentioning option and delete.")

        ext_s1 = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        event.listen(Session, 'before_flush', _unrelated_before_flush)
        try:
            with self.assertRaises(ValueError) as ext_ctx1:
                set_game_listing_field_active(deletable.id, False, session=ext_s1)
            self.assertNotIsInstance(ext_ctx1.exception, GameListingFieldServiceError)
            with self.assertRaises(ValueError) as ext_ctx2:
                delete_game_listing_field(deletable.id, session=ext_s1)
            self.assertNotIsInstance(ext_ctx2.exception, GameListingFieldServiceError)
        finally:
            event.remove(Session, 'before_flush', _unrelated_before_flush)
            if ext_s1.in_transaction():
                ext_s1.rollback()
            ext_s1.close()

        ext_s2 = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        event.listen(GameListingField, 'before_update', _unrelated_before_update)
        try:
            with self.assertRaises(ValueError) as ext_upd_ctx:
                set_game_listing_field_active(deletable.id, False, session=ext_s2)
            self.assertNotIsInstance(ext_upd_ctx.exception, GameListingFieldServiceError)
            with self.assertRaises(PendingRollbackError):
                ext_s2.execute(select(GameListingField.id).limit(1))
        finally:
            event.remove(GameListingField, 'before_update', _unrelated_before_update)
            ext_s2.rollback()
            ext_s2.close()

        ext_s3 = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        event.listen(GameListingField, 'before_delete', _unrelated_before_delete)
        try:
            with self.assertRaises(ValueError) as ext_del_ctx:
                delete_game_listing_field(deletable.id, session=ext_s3)
            self.assertNotIsInstance(ext_del_ctx.exception, GameListingFieldServiceError)
            with self.assertRaises(PendingRollbackError):
                ext_s3.execute(select(GameListingField.id).limit(1))
        finally:
            event.remove(GameListingField, 'before_delete', _unrelated_before_delete)
            ext_s3.rollback()
            ext_s3.close()
        self.assertEqual(get_game_listing_field(deletable.id, session=self.session).id, deletable.id)

        # Case 5c: Unrelated ValueError / TypeError (even containing words like 'option',
        # 'delete', or 'publish') in audit phase or Session.flush mock must NOT be masked as
        # GameListingFieldDependencyError, GameListingFieldConflictError, or ValidationError.
        deletable2 = create_game_listing_field(
            game2.id, 'hook_del2', 'Hook Del 2', 'text', session=self.session
        )
        with patch(
            'app.services.catalogue.field_service.record_audit_event',
            side_effect=ValueError("unrelated audit option delete publish failure"),
        ):
            with self.assertRaises(ValueError) as ctx_audit:
                delete_game_listing_field(deletable2.id, session=self.session)
            self.assertNotIsInstance(ctx_audit.exception, GameListingFieldServiceError)

        flush_mock_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            with patch.object(
                Session,
                'flush',
                side_effect=ValueError("cannot parse option metadata or delete publish cache"),
            ):
                with self.assertRaises(ValueError) as ctx_flush_mock:
                    delete_game_listing_field(deletable2.id, session=flush_mock_s)
                self.assertNotIsInstance(ctx_flush_mock.exception, GameListingFieldServiceError)
                with self.assertRaises(ValueError) as ctx_act_mock:
                    set_game_listing_field_active(deletable2.id, False, session=flush_mock_s)
                self.assertNotIsInstance(ctx_act_mock.exception, GameListingFieldServiceError)
        finally:
            if flush_mock_s.in_transaction():
                flush_mock_s.rollback()
            flush_mock_s.close()

        with patch(
            'app.services.catalogue.field_service._field_audit_state',
            side_effect=ValueError("internal serializer programming bug"),
        ):
            with self.assertRaises(ValueError) as ctx:
                delete_game_listing_field(deletable2.id, session=self.session)
            self.assertNotIsInstance(ctx.exception, GameListingFieldServiceError)

        with patch(
            'app.services.catalogue.field_service._field_metadata',
            side_effect=TypeError("unexpected internal NoneType"),
        ):
            with self.assertRaises(TypeError) as ctx2:
                set_game_listing_field_active(deletable2.id, False, session=self.session)
            self.assertNotIsInstance(ctx2.exception, GameListingFieldServiceError)

        # Case 6 & 9: Genuine audit/database persistence failures (missing actor_user_id FK ->
        # real SQL flush failure) in BOTH set_game_listing_field_active and delete_game_listing_field
        # are wrapped by record_audit_event() into AuditLoggingPersistenceError (subclass of
        # AuditLoggingServiceError), which translates to GameListingFieldPersistenceError (NOT
        # DependencyError!) and leaves the caller Session needing rollback.
        missing_actor_id = uuid.uuid4()
        for fn_name in ('status', 'delete'):
            fail_s = Session(
                bind=self.connection,
                expire_on_commit=False,
                join_transaction_mode='create_savepoint',
            )
            try:
                if fn_name == 'status':
                    with self.assertRaises(GameListingFieldPersistenceError) as pers_ctx:
                        set_game_listing_field_active(
                            deletable2.id,
                            False,
                            actor_user_id=missing_actor_id,
                            session=fail_s,
                        )
                else:
                    with self.assertRaises(GameListingFieldPersistenceError) as pers_ctx:
                        delete_game_listing_field(
                            deletable2.id,
                            actor_user_id=missing_actor_id,
                            session=fail_s,
                        )
                self.assertIsInstance(pers_ctx.exception.__cause__, AuditLoggingServiceError)
                self.assertIsInstance(pers_ctx.exception.__cause__, AuditLoggingPersistenceError)
                self.assertIsInstance(pers_ctx.exception.__cause__.__cause__, IntegrityError)
                with self.assertRaises(PendingRollbackError):
                    fail_s.execute(select(GameListingField.id).limit(1))
            finally:
                fail_s.rollback()
                fail_s.close()

        # Case 7: Existing domain exceptions propagate unchanged
        with self.assertRaises(GameListingFieldValidationError):
            set_game_listing_field_active(deletable2.id, 'yes', session=self.session)  # type: ignore[arg-type]
        with self.assertRaises(GameListingFieldNotFoundError):
            set_game_listing_field_active(uuid.uuid4(), False, session=self.session)
        with self.assertRaises(GameListingFieldNotFoundError):
            delete_game_listing_field(uuid.uuid4(), session=self.session)
        with self.assertRaises(GamePlatformNotFoundError):
            with patch(
                'app.services.catalogue.field_service._lock_field_hierarchy',
                side_effect=GamePlatformNotFoundError("GamePlatform missing"),
            ):
                delete_game_listing_field(deletable2.id, session=self.session)

        # Case 8: Audit exception classification (Validation vs Persistence vs Other) &
        # Phase 2 in-memory draft_revision restoration when transaction remains active.
        aud_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            g_aud, _, gps_aud = self._seed_game_with_platforms(
                suffix='audcls', platform_count=1, session=aud_s
            )
            f_aud = create_game_listing_field(
                g_aud.id, 'aud_cls_field', 'Aud Cls', 'text', session=aud_s
            )
            aud_s.flush()
            gp_aud_orm = aud_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps_aud[0].id)
            ).scalar_one()
            f_aud_orm = aud_s.execute(
                select(GameListingField).where(GameListingField.id == f_aud.id)
            ).scalar_one()
            rev_before_aud = int(gp_aud_orm.draft_revision)

            # 8a. Real record_audit_event() AuditLoggingValidationError (SensitiveAuditDataError)
            # during activation and deletion Phase 1 must NOT become PersistenceError.
            with patch(
                'app.services.catalogue.field_service._field_metadata',
                return_value={'api_key': 'secret-must-fail-validation'},
            ):
                with self.assertRaises(SensitiveAuditDataError) as sens_act_ctx:
                    set_game_listing_field_active(f_aud.id, False, session=aud_s)
                self.assertIsInstance(sens_act_ctx.exception, AuditLoggingValidationError)
                self.assertNotIsInstance(sens_act_ctx.exception, GameListingFieldPersistenceError)
                self.assertTrue(aud_s.in_transaction())
                self.assertTrue(f_aud_orm.is_active)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)
                self.assertFalse(any(isinstance(o, AuditLog) for o in aud_s.new))

                with self.assertRaises(SensitiveAuditDataError) as sens_del_ctx:
                    delete_game_listing_field(f_aud.id, session=aud_s)
                self.assertIsInstance(sens_del_ctx.exception, AuditLoggingValidationError)
                self.assertNotIsInstance(sens_del_ctx.exception, GameListingFieldPersistenceError)
                self.assertTrue(aud_s.in_transaction())
                self.assertNotIn(f_aud_orm, aud_s.deleted)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)
                self.assertFalse(any(isinstance(o, AuditLog) for o in aud_s.new))

            # 8b. Mocked AuditLoggingValidationError across create/update/status/delete(Phase 1)
            # must NOT map to GameListingFieldPersistenceError and restores in-memory state.
            with patch(
                'app.services.catalogue.field_service.record_audit_event',
                side_effect=AuditLoggingValidationError("invalid audit action payload"),
            ):
                with self.assertRaises(AuditLoggingValidationError) as cr_aud_val:
                    create_game_listing_field(
                        g_aud.id, 'aud_val_create', 'Aud Val Create', 'text', session=aud_s
                    )
                self.assertNotIsInstance(cr_aud_val.exception, GameListingFieldPersistenceError)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

                with self.assertRaises(AuditLoggingValidationError) as up_aud_val:
                    update_game_listing_field(
                        f_aud.id, label='Never Applied', session=aud_s
                    )
                self.assertNotIsInstance(up_aud_val.exception, GameListingFieldPersistenceError)
                self.assertEqual(f_aud_orm.label, 'Aud Cls')
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

                with self.assertRaises(AuditLoggingValidationError) as st_aud_val:
                    set_game_listing_field_active(f_aud.id, False, session=aud_s)
                self.assertNotIsInstance(st_aud_val.exception, GameListingFieldPersistenceError)
                self.assertTrue(f_aud_orm.is_active)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

                with self.assertRaises(AuditLoggingValidationError) as dl_aud_val:
                    delete_game_listing_field(f_aud.id, session=aud_s)
                self.assertNotIsInstance(dl_aud_val.exception, GameListingFieldPersistenceError)
                self.assertNotIn(f_aud_orm, aud_s.deleted)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

            # 8c. Other (non-persistence) AuditLoggingServiceError subclass/instance is not
            # mislabeled as GameListingFieldPersistenceError.
            class _CustomAuditConfigError(AuditLoggingServiceError):
                pass

            with patch(
                'app.services.catalogue.field_service.record_audit_event',
                side_effect=_CustomAuditConfigError("custom non-db audit failure"),
            ):
                with self.assertRaises(_CustomAuditConfigError) as cust_act_ctx:
                    set_game_listing_field_active(f_aud.id, False, session=aud_s)
                self.assertNotIsInstance(cust_act_ctx.exception, GameListingFieldPersistenceError)
                self.assertTrue(f_aud_orm.is_active)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

                with self.assertRaises(_CustomAuditConfigError) as cust_del_ctx:
                    delete_game_listing_field(f_aud.id, session=aud_s)
                self.assertNotIsInstance(cust_del_ctx.exception, GameListingFieldPersistenceError)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

            # 8d. Mocked AuditLoggingPersistenceError during activation and deletion Phase 1 maps
            # to GameListingFieldPersistenceError with original __cause__ and restores revisions.
            pers_err_act = AuditLoggingPersistenceError("simulated db outage act")
            with patch(
                'app.services.catalogue.field_service.record_audit_event',
                side_effect=pers_err_act,
            ):
                with self.assertRaises(GameListingFieldPersistenceError) as act_pers_ctx:
                    set_game_listing_field_active(f_aud.id, False, session=aud_s)
                self.assertIs(act_pers_ctx.exception.__cause__, pers_err_act)
                self.assertTrue(f_aud_orm.is_active)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

            pers_err_del = AuditLoggingPersistenceError("simulated db outage del")
            with patch(
                'app.services.catalogue.field_service.record_audit_event',
                side_effect=pers_err_del,
            ):
                with self.assertRaises(GameListingFieldPersistenceError) as del_pers_ctx:
                    delete_game_listing_field(f_aud.id, session=aud_s)
                self.assertIs(del_pers_ctx.exception.__cause__, pers_err_del)
                self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)

            # 8e. Failed Phase 2 deletion flush while transaction remains active restores
            # affected GamePlatform.draft_revision in memory.
            orig_p2_flush = Session.flush

            def _fail_p2_flush(sess_self, objects=None):
                if any(
                    isinstance(o, GameListingField) and o.id == f_aud.id
                    for o in sess_self.deleted
                ):
                    raise SQLAlchemyError("simulated phase 2 flush error")
                return orig_p2_flush(sess_self, objects=objects)

            with patch.object(Session, 'flush', _fail_p2_flush):
                with self.assertRaises(GameListingFieldPersistenceError):
                    delete_game_listing_field(f_aud.id, session=aud_s)
            self.assertTrue(aud_s.in_transaction())
            self.assertEqual(int(gp_aud_orm.draft_revision), rev_before_aud)
        finally:
            if aud_s.in_transaction():
                aud_s.rollback()
            aud_s.close()

    def test_final_regression_audit_attribution_and_inspect_states(self):
        """
        Focused regression pass covering Scenarios A-E with real SQLAlchemy `inspect()`
        state verification and minimal mocking.
        """
        actor = self._create_actor('reg_admin')
        game, _, gps = self._seed_game_with_platforms(suffix='regf', platform_count=2)

        # Scenario A: AuditLoggingValidationError & SensitiveAuditDataError vs AuditLoggingPersistenceError
        reg_field = create_game_listing_field(
            game.id,
            'reg_target',
            'Regression Target',
            'text',
            min_length=2,
            max_length=12,
            actor_user_id=actor.id,
            session=self.session,
        )
        reg_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            reg_field_orm = reg_s.execute(
                select(GameListingField).where(GameListingField.id == reg_field.id)
            ).scalar_one()
            gp0_orm = reg_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[0].id)
            ).scalar_one()
            rev_base = int(gp0_orm.draft_revision)
            audits_base = len(self._get_field_audits(reg_field.id, session=reg_s))

            with patch.object(reg_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(reg_s, 'rollback', side_effect=AssertionError("rollback forbidden")), \
                 patch.object(reg_s, 'close', side_effect=AssertionError("close forbidden")):
                # A1. Real record_audit_event() AuditLoggingValidationError (non-JSON object in metadata)
                with patch(
                    'app.services.catalogue.field_service._field_metadata',
                    return_value={'non_json_payload': object()},
                ):
                    with self.assertRaises(AuditLoggingValidationError) as act_val_ctx:
                        set_game_listing_field_active(reg_field.id, False, session=reg_s)
                    self.assertNotIsInstance(act_val_ctx.exception, SensitiveAuditDataError)
                    self.assertNotIsInstance(
                        act_val_ctx.exception, GameListingFieldPersistenceError
                    )
                    self.assertIsNotNone(inspect(reg_field_orm).session)
                    self.assertTrue(inspect(reg_field_orm).persistent)
                    self.assertFalse(inspect(reg_field_orm).deleted)
                    self.assertTrue(reg_field_orm.is_active)
                    self.assertEqual(int(gp0_orm.draft_revision), rev_base)
                    self.assertFalse(any(isinstance(o, AuditLog) for o in reg_s.new))

                    with self.assertRaises(AuditLoggingValidationError) as del_val_ctx:
                        delete_game_listing_field(reg_field.id, session=reg_s)
                    self.assertNotIsInstance(del_val_ctx.exception, SensitiveAuditDataError)
                    self.assertNotIsInstance(
                        del_val_ctx.exception, GameListingFieldPersistenceError
                    )
                    self.assertFalse(inspect(reg_field_orm).deleted)
                    self.assertNotIn(reg_field_orm, reg_s.deleted)
                    self.assertEqual(int(gp0_orm.draft_revision), rev_base)
                    self.assertFalse(any(isinstance(o, AuditLog) for o in reg_s.new))

                # A2. Real record_audit_event() SensitiveAuditDataError
                with patch(
                    'app.services.catalogue.field_service._field_metadata',
                    return_value={'secret_token': 'do-not-log'},
                ):
                    with self.assertRaises(SensitiveAuditDataError) as sens_act:
                        set_game_listing_field_active(reg_field.id, False, session=reg_s)
                    self.assertIsInstance(sens_act.exception, AuditLoggingValidationError)
                    self.assertNotIsInstance(sens_act.exception, GameListingFieldPersistenceError)
                    self.assertTrue(reg_field_orm.is_active)
                    self.assertEqual(int(gp0_orm.draft_revision), rev_base)

                    with self.assertRaises(SensitiveAuditDataError) as sens_del:
                        delete_game_listing_field(reg_field.id, session=reg_s)
                    self.assertIsInstance(sens_del.exception, AuditLoggingValidationError)
                    self.assertNotIsInstance(sens_del.exception, GameListingFieldPersistenceError)
                    self.assertFalse(inspect(reg_field_orm).deleted)
                    self.assertEqual(int(gp0_orm.draft_revision), rev_base)

                # A3/A4. Mocked AuditLoggingPersistenceError preserving underlying SQLAlchemyError chain
                sql_root = OperationalError("INSERT audit_logs", {}, Exception("conn lost"))
                try:
                    raise AuditLoggingPersistenceError("Could not persist audit event.") from sql_root
                except AuditLoggingPersistenceError as chained_pers_err:
                    with patch(
                        'app.services.catalogue.field_service.record_audit_event',
                        side_effect=chained_pers_err,
                    ):
                        with self.assertRaises(GameListingFieldPersistenceError) as act_p:
                            set_game_listing_field_active(reg_field.id, False, session=reg_s)
                        self.assertIs(act_p.exception.__cause__, chained_pers_err)
                        self.assertIs(act_p.exception.__cause__.__cause__, sql_root)
                        self.assertTrue(reg_field_orm.is_active)
                        self.assertEqual(int(gp0_orm.draft_revision), rev_base)

                        with self.assertRaises(GameListingFieldPersistenceError) as del_p:
                            delete_game_listing_field(reg_field.id, session=reg_s)
                        self.assertIs(del_p.exception.__cause__, chained_pers_err)
                        self.assertIs(del_p.exception.__cause__.__cause__, sql_root)
                        self.assertFalse(inspect(reg_field_orm).deleted)
                        self.assertEqual(int(gp0_orm.draft_revision), rev_base)

            self.assertEqual(len(self._get_field_audits(reg_field.id, session=reg_s)), audits_base)
            reg_s.rollback()
        finally:
            if reg_s.in_transaction():
                reg_s.rollback()
            reg_s.close()

        # Scenario B & C: Unrelated pending/dirty object hooks during deletion Phase 1 and activation
        sib_field = create_game_listing_field(
            game.id,
            'sib_platform_f',
            'Sibling On GP0',
            'text',
            game_platform_id=gps[0].id,
            session=self.session,
        )
        pub_marker_f = create_game_listing_field(
            game.id,
            'pub_marker_f',
            'Published Marker Field',
            'text',
            session=self.session,
        )
        self._mark_field_published(pub_marker_f.id, gp_id=gps[1].id)

        bc_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            # Make reg_field inactive first and flush cleanly inside bc_s
            set_game_listing_field_active(reg_field.id, False, session=bc_s)
            bc_s.flush()
            target_orm = bc_s.execute(
                select(GameListingField).where(GameListingField.id == reg_field.id)
            ).scalar_one()
            sib_orm = bc_s.execute(
                select(GameListingField).where(GameListingField.id == sib_field.id)
            ).scalar_one()
            pub_orm = bc_s.execute(
                select(GameListingField).where(GameListingField.id == pub_marker_f.id)
            ).scalar_one()
            gp0_bc = bc_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[0].id)
            ).scalar_one()
            gp1_bc = bc_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[1].id)
            ).scalar_one()
            rev0_bc = int(gp0_bc.draft_revision)
            rev1_bc = int(gp1_bc.draft_revision)

            # B. record_audit_event() flushes the caller's entire Session during deletion Phase 1;
            # scheduling deletion of an unrelated published GameListingField (`pub_orm`) triggers
            # the model's `_assert_field_deletable` hook on `pub_orm` (not `target_orm`).
            bc_s.delete(pub_orm)
            with patch.object(bc_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(bc_s, 'rollback', side_effect=AssertionError("rollback forbidden")), \
                 patch.object(bc_s, 'close', side_effect=AssertionError("close forbidden")):
                with self.assertRaises(CatalogueImmutabilityError) as ph1_b_ctx:
                    delete_game_listing_field(reg_field.id, session=bc_s)
                self.assertNotIsInstance(ph1_b_ctx.exception, GameListingFieldServiceError)
                self.assertFalse(inspect(target_orm).deleted)
                self.assertNotIn(target_orm, bc_s.deleted)
                self.assertIn(pub_orm, bc_s.deleted)
                self.assertTrue(inspect(pub_orm).persistent)
                self.assertFalse(inspect(pub_orm).deleted)
                self.assertEqual(int(gp0_bc.draft_revision), rev0_bc)
                self.assertEqual(int(gp1_bc.draft_revision), rev1_bc)
                self.assertFalse(any(isinstance(o, AuditLog) for o in bc_s.new))

                # Undo staging on pub_orm via rollback of savepoint-backed bc_s, verify consistency
            bc_s.rollback()

            # Re-deactivate target_orm in clean bc_s state for Scenario C checks
            set_game_listing_field_active(reg_field.id, False, session=bc_s)
            bc_s.flush()
            target_orm = bc_s.execute(
                select(GameListingField).where(GameListingField.id == reg_field.id)
            ).scalar_one()
            sib_orm = bc_s.execute(
                select(GameListingField).where(GameListingField.id == sib_field.id)
            ).scalar_one()
            gp1_bc = bc_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[1].id)
            ).scalar_one()
            rev1_c = int(gp1_bc.draft_revision)

            # C1. Unrelated dirty published-marker attempt on sibling field attached to affected gps[0]
            sib_orm.first_published_at = datetime.now(timezone.utc)
            with patch.object(bc_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(bc_s, 'rollback', side_effect=AssertionError("rollback forbidden")), \
                 patch.object(bc_s, 'close', side_effect=AssertionError("close forbidden")):
                with self.assertRaises(CatalogueImmutabilityError) as act_c1_ctx:
                    set_game_listing_field_active(reg_field.id, True, session=bc_s)
                self.assertNotIsInstance(act_c1_ctx.exception, GameListingFieldServiceError)
                self.assertFalse(target_orm.is_active)
                self.assertEqual(int(gp1_bc.draft_revision), rev1_c)
                self.assertFalse(any(isinstance(o, AuditLog) for o in bc_s.new))
            bc_s.rollback()

            # C2. Unrelated pending deletion on affected published GamePlatform (`gps[1]`) triggers
            # `_guard_published_game_platform_delete_before_cascades` -> `_assert_game_platform_deletable`.
            # Membership of `gps[1]` in `affected_gps` must NOT attribute failure to `reg_field`.
            set_game_listing_field_active(reg_field.id, False, session=bc_s)
            bc_s.flush()
            target_orm = bc_s.execute(
                select(GameListingField).where(GameListingField.id == reg_field.id)
            ).scalar_one()
            gp1_bc = bc_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[1].id)
            ).scalar_one()
            rev1_c2 = int(gp1_bc.draft_revision)
            bc_s.delete(gp1_bc)
            with patch.object(bc_s, 'commit', side_effect=AssertionError("commit forbidden")), \
                 patch.object(bc_s, 'rollback', side_effect=AssertionError("rollback forbidden")), \
                 patch.object(bc_s, 'close', side_effect=AssertionError("close forbidden")):
                with self.assertRaises(CatalogueImmutabilityError) as act_c2_ctx:
                    set_game_listing_field_active(reg_field.id, True, session=bc_s)
                self.assertNotIsInstance(act_c2_ctx.exception, GameListingFieldServiceError)
                self.assertFalse(target_orm.is_active)
                self.assertEqual(int(gp1_bc.draft_revision), rev1_c2)
                self.assertIn(gp1_bc, bc_s.deleted)
                self.assertFalse(any(isinstance(o, AuditLog) for o in bc_s.new))
            bc_s.rollback()
        finally:
            if bc_s.in_transaction():
                bc_s.rollback()
            bc_s.close()

        # Scenario D & E: Genuine target-field model hooks + caller rollback recovery
        de_s = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            pub_orm_de = de_s.execute(
                select(GameListingField).where(GameListingField.id == pub_marker_f.id)
            ).scalar_one()
            gp0_de = de_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[0].id)
            ).scalar_one()
            rev0_de = int(gp0_de.draft_revision)

            # D1. Genuine published `GameListingField` invariant raised by actual model hook
            # (`_guard_published_field_delete_before_cascades` -> `enforce_publication_marker_and_immutability`).
            # Bypass only the service-level first_published_at pre-check by mutating `field_key`
            # in memory on flush while real model hook runs on `pub_orm_de`.
            def _tamper_pub_key_before_flush(sess_self, _ctx, _inst):
                if sess_self is de_s and not inspect(pub_orm_de).expired:
                    pub_orm_de.field_key = 'tampered_by_flush'

            event.listen(Session, 'before_flush', _tamper_pub_key_before_flush, insert=True)
            try:
                with self.assertRaises(GameListingFieldConflictError) as d1_ctx:
                    set_game_listing_field_active(pub_marker_f.id, False, session=de_s)
                self.assertIsInstance(d1_ctx.exception.__cause__, CatalogueImmutabilityError)
                self.assertTrue(pub_orm_de.is_active)
                self.assertEqual(int(gp0_de.draft_revision), rev0_de)
                self.assertFalse(any(isinstance(o, AuditLog) for o in de_s.new))
            finally:
                event.remove(Session, 'before_flush', _tamper_pub_key_before_flush)
            de_s.rollback()

            # D2. Genuine `GamePlatformFieldOverride` compatibility invariant referencing target `reg_field`
            target_ov = GamePlatformFieldOverride(
                id=uuid.uuid4(),
                game_id=game.id,
                game_platform_id=gps[0].id,
                field_id=reg_field.id,
                parent_scope=FieldScope.GAME,
                min_length_override=6,
            )
            de_s.add(target_ov)
            de_s.flush()
            target_de = de_s.execute(
                select(GameListingField).where(GameListingField.id == reg_field.id)
            ).scalar_one()
            gp0_de = de_s.execute(
                select(GamePlatform).where(GamePlatform.id == gps[0].id)
            ).scalar_one()
            rev0_d2 = int(gp0_de.draft_revision)
            target_ov.min_length_override = 99  # exceeds target_de.max_length == 12
            with self.assertRaises(GameListingFieldConflictError) as d2_ctx:
                set_game_listing_field_active(reg_field.id, False, session=de_s)
            self.assertIsInstance(d2_ctx.exception.__cause__, ValueError)
            self.assertTrue(target_de.is_active)
            self.assertEqual(int(gp0_de.draft_revision), rev0_d2)
            self.assertFalse(any(isinstance(o, AuditLog) for o in de_s.new))
            de_s.rollback()

            # D3. Genuine target deletion restriction raised by actual `_assert_field_deletable` hook
            pub_orm_d3 = de_s.execute(
                select(GameListingField).where(GameListingField.id == pub_marker_f.id)
            ).scalar_one()
            with patch(
                'app.services.catalogue.field_service._assert_field_can_be_deleted',
                return_value=None,
            ):
                with self.assertRaises(GameListingFieldDependencyError) as d3_ctx:
                    delete_game_listing_field(pub_marker_f.id, session=de_s)
                self.assertIsInstance(d3_ctx.exception.__cause__, CatalogueImmutabilityError)
            self.assertEqual(int(gp0_de.draft_revision), rev0_d2)
            self.assertIn(pub_orm_d3, de_s.deleted)
            self.assertFalse(inspect(pub_orm_d3).deleted)
            de_s.rollback()
            self.assertNotIn(pub_orm_d3, de_s.deleted)
            self.assertEqual(
                get_game_listing_field(pub_marker_f.id, session=de_s).id,
                pub_marker_f.id,
            )

            # E. Caller rollback after failed real DB flush (invalid actor FK -> PendingRollbackError)
            # cleanly recovers consistent DB state for both target field and audit logs.
            missing_actor_id = uuid.uuid4()
            audit_count_before = len(self._get_field_audits(reg_field.id, session=de_s))
            with self.assertRaises(GameListingFieldPersistenceError) as e_ctx:
                update_game_listing_field(
                    reg_field.id,
                    label='Should Not Persist',
                    actor_user_id=missing_actor_id,
                    session=de_s,
                )
            self.assertIsInstance(e_ctx.exception.__cause__, AuditLoggingPersistenceError)
            with self.assertRaises(PendingRollbackError):
                de_s.execute(select(GameListingField.id).limit(1))
            de_s.rollback()

            recovered = get_game_listing_field(reg_field.id, session=de_s)
            self.assertEqual(recovered.label, 'Regression Target')
            self.assertEqual(get_game_platform(gps[0].id, session=de_s).draft_revision, rev0_de)
            self.assertEqual(
                len(self._get_field_audits(reg_field.id, session=de_s)),
                audit_count_before,
            )
        finally:
            if de_s.in_transaction():
                de_s.rollback()
            de_s.close()

    def _require_postgres_disposable(self) -> str:
        if not self.is_postgresql:
            self.skipTest(
                "PostgreSQL-only concurrency test requires PostgreSQL row locks and MVCC."
            )
        current_db = self.session.execute(text("SELECT current_database();")).scalar_one()
        return _assert_disposable_pg_database(current_db)

    def _cleanup_committed_graph(
        self,
        *,
        field_ids: tuple[uuid.UUID, ...] = (),
        gp_ids: tuple[uuid.UUID, ...] = (),
        game_ids: tuple[uuid.UUID, ...] = (),
        platform_ids: tuple[uuid.UUID, ...] = (),
    ) -> None:
        cleanup_s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            for fid in field_ids:
                if (
                    cleanup_s.execute(
                        select(GameListingField.id).where(GameListingField.id == fid)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_game_listing_field(fid, session=cleanup_s)
            for gp_id in gp_ids:
                if (
                    cleanup_s.execute(
                        select(GamePlatform.id).where(GamePlatform.id == gp_id)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_game_platform(gp_id, session=cleanup_s)
            for gid in game_ids:
                if (
                    cleanup_s.execute(
                        select(Game.id).where(Game.id == gid)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_game(gid, session=cleanup_s)
            for pid in platform_ids:
                if (
                    cleanup_s.execute(
                        select(Platform.id).where(Platform.id == pid)
                    ).scalar_one_or_none()
                    is not None
                ):
                    delete_platform(pid, session=cleanup_s)
            cleanup_s.commit()
        finally:
            cleanup_s.close()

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

    def test_postgres_concurrency_common_field_no_lost_revision_increments(self):
        self._require_postgres_disposable()
        suffix = uuid.uuid4().hex[:8]
        setup_s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            actor = self._create_actor(f'pg_field_{suffix}', session=setup_s)
            game = create_game(f'PG Field Game {suffix}', f'pg-fgame-{suffix}', session=setup_s)
            plat1 = create_platform(f'PG Plat1 {suffix}', f'pg-p1-{suffix}', session=setup_s)
            plat2 = create_platform(f'PG Plat2 {suffix}', f'pg-p2-{suffix}', session=setup_s)
            gp1 = create_game_platform(game.id, plat1.id, session=setup_s)
            gp2 = create_game_platform(game.id, plat2.id, session=setup_s)
            field_a = create_game_listing_field(
                game.id, 'field_a', 'Field A', 'text', session=setup_s
            )
            setup_s.commit()
        finally:
            setup_s.close()

        stale_loaded = threading.Event()
        first_mutated = threading.Event()
        second_started = threading.Event()
        worker_state: dict[str, object] = {}
        created_field_b_id: list[uuid.UUID] = []

        def _worker():
            with self.app.app_context():
                session_a = Session(bind=self._real_engine, expire_on_commit=False)
                try:
                    worker_state['pid'] = session_a.execute(
                        text("SELECT pg_backend_pid();")
                    ).scalar_one()
                    # Load stale GamePlatform rows into Session A identity map (draft_revision == 2)
                    stale_gps = list(
                        session_a.execute(
                            select(GamePlatform)
                            .where(GamePlatform.game_id == game.id)
                            .order_by(GamePlatform.id.asc())
                        )
                        .scalars()
                        .all()
                    )
                    worker_state['initial_revs'] = [int(gp.draft_revision) for gp in stale_gps]
                    stale_loaded.set()

                    if not first_mutated.wait(timeout=3.0):
                        worker_state['exc'] = TimeoutError("Timed out waiting for Session B update.")
                        return

                    second_started.set()
                    field_b = create_game_listing_field(
                        game.id,
                        'field_b',
                        'Field B',
                        'number',
                        actor_user_id=actor.id,
                        session=session_a,
                    )
                    created_field_b_id.append(field_b.id)
                    worker_state['refreshed_revs'] = [int(gp.draft_revision) for gp in stale_gps]
                    session_a.commit()
                except BaseException as exc:
                    worker_state['exc'] = exc
                finally:
                    if session_a.in_transaction():
                        session_a.rollback()
                    session_a.close()

        worker = threading.Thread(target=_worker)
        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            worker.start()
            self.assertTrue(stale_loaded.wait(timeout=3.0))
            self.assertEqual(worker_state.get('initial_revs'), [2, 2])

            main_pid = session_b.execute(text("SELECT pg_backend_pid();")).scalar_one()
            worker_pid = worker_state['pid']
            self.assertNotEqual(main_pid, worker_pid)

            # Session B updates field_a -> locks Game + gp1 + gp2 (draft_revision -> 3), holds lock
            update_game_listing_field(
                field_a.id, label='Field A Revised', actor_user_id=actor.id, session=session_b
            )
            first_mutated.set()
            self.assertTrue(second_started.wait(timeout=3.0))
            self._wait_until_blocked_by(
                blocked_pid=int(worker_pid),
                blocking_pid=int(main_pid),
            )
            session_b.commit()
            worker.join(timeout=5.0)
            self.assertFalse(worker.is_alive())
            self.assertIsNone(worker_state.get('exc'))

            # Session A observed refreshed revision 3 via populate_existing=True and bumped -> 4!
            self.assertEqual(worker_state.get('refreshed_revs'), [4, 4])
            self.assertEqual(get_game_platform(gp1.id, session=session_b).draft_revision, 4)
            self.assertEqual(get_game_platform(gp2.id, session=session_b).draft_revision, 4)
        finally:
            first_mutated.set()
            if worker.is_alive():
                if session_b.in_transaction():
                    session_b.rollback()
                worker.join(timeout=2.0)
            elif session_b.in_transaction():
                session_b.rollback()
            session_b.close()
            self._cleanup_committed_graph(
                field_ids=tuple([field_a.id, *created_field_b_id]),
                gp_ids=(gp1.id, gp2.id),
                game_ids=(game.id,),
                platform_ids=(plat1.id, plat2.id),
            )

    def test_postgres_concurrency_lock_ordering_and_create_game_platform_serialization(self):
        self._require_postgres_disposable()
        suffix = uuid.uuid4().hex[:8]
        setup_s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            game = create_game(f'PG Lock Game {suffix}', f'pg-lgame-{suffix}', session=setup_s)
            plat1 = create_platform(f'PG Lock P1 {suffix}', f'pg-lp1-{suffix}', session=setup_s)
            plat2 = create_platform(f'PG Lock P2 {suffix}', f'pg-lp2-{suffix}', session=setup_s)
            gp1 = create_game_platform(game.id, plat1.id, session=setup_s)
            setup_s.commit()
        finally:
            setup_s.close()

        # Verify SQL locking order: games -> game_platforms -> game_listing_fields
        with self._real_engine.connect() as lock_conn:
            lock_pid = lock_conn.execute(text("SELECT pg_backend_pid();")).scalar_one()
            lock_conn.commit()
            lock_s = Session(bind=lock_conn, expire_on_commit=False)
            sql_order: list[str] = []
            rel_locks: list[set[str]] = []

            def _capture_sql(_conn, _cursor, statement, _params, _ctx, _many):
                upper = statement.upper()
                if 'FOR UPDATE' in upper and 'SELECT ' in upper:
                    m = re.search(
                        r'\bFROM\s+(games|game_platforms|game_listing_fields)\b',
                        statement,
                        re.IGNORECASE,
                    )
                    if m is not None:
                        sql_order.append(m.group(1).lower())

            def _capture_locks(_conn, _cursor, statement, _params, _ctx, _many):
                upper = statement.upper()
                if 'FOR UPDATE' in upper and 'SELECT ' in upper:
                    with self._real_engine.connect() as obs:
                        held = {
                            row[0]
                            for row in obs.execute(
                                text(
                                    "SELECT DISTINCT c.relname "
                                    "FROM pg_locks l "
                                    "JOIN pg_class c ON c.oid = l.relation "
                                    "WHERE l.pid = :pid AND l.locktype = 'relation' "
                                    "AND l.mode = 'RowShareLock' "
                                    "AND c.relname IN ('games', 'game_platforms', 'game_listing_fields');"
                                ),
                                {'pid': lock_pid},
                            ).fetchall()
                        }
                    rel_locks.append(held)

            event.listen(self._real_engine, 'before_cursor_execute', _capture_sql)
            event.listen(self._real_engine, 'after_cursor_execute', _capture_locks)
            created_field_id = None
            try:
                f = create_game_listing_field(
                    game.id, 'lock_check', 'Lock Check', 'text', session=lock_s
                )
                created_field_id = f.id
                self.assertEqual(sql_order, ['games', 'game_platforms'])
                self.assertEqual(rel_locks, [{'games'}, {'games', 'game_platforms'}])
                lock_s.commit()

                sql_order.clear()
                rel_locks.clear()
                update_game_listing_field(f.id, label='Lock Check 2', session=lock_s)
                self.assertEqual(sql_order, ['games', 'game_platforms', 'game_listing_fields'])
                self.assertEqual(
                    rel_locks,
                    [
                        {'games'},
                        {'games', 'game_platforms'},
                        {'games', 'game_platforms', 'game_listing_fields'},
                    ],
                )
                lock_s.commit()

                sql_order.clear()
                rel_locks.clear()
                delete_game_listing_field(f.id, session=lock_s)
                self.assertEqual(sql_order, ['games', 'game_platforms', 'game_listing_fields'])
                lock_s.commit()
            finally:
                event.remove(self._real_engine, 'before_cursor_execute', _capture_sql)
                event.remove(self._real_engine, 'after_cursor_execute', _capture_locks)
                if lock_s.in_transaction():
                    lock_s.rollback()
                lock_s.close()

        # Verify create_game_platform serializes cleanly behind common-field Game lock (no deadlock)
        setup_common_s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            common_f = create_game_listing_field(
                game.id, 'concurrent_common', 'Common', 'boolean', session=setup_common_s
            )
            setup_common_s.commit()
        finally:
            setup_common_s.close()
        lock_held = threading.Event()
        gp_attempt_started = threading.Event()
        worker_err: list[BaseException] = []
        created_gp2_id: list[uuid.UUID] = []

        worker_pid_ready = threading.Event()
        worker_state_pid: list[int] = []

        def _gp_creator():
            with self.app.app_context():
                session_a = Session(bind=self._real_engine, expire_on_commit=False)
                try:
                    gp_pid = session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()
                    worker_err.clear()
                    worker_state_pid.append(gp_pid)
                    worker_pid_ready.set()
                    lock_held.wait(timeout=3.0)
                    gp_attempt_started.set()
                    new_gp = create_game_platform(game.id, plat2.id, session=session_a)
                    created_gp2_id.append(new_gp.id)
                    session_a.commit()
                except BaseException as exc:
                    worker_err.append(exc)
                finally:
                    worker_pid_ready.set()
                    if session_a.in_transaction():
                        session_a.rollback()
                    session_a.close()

        t = threading.Thread(target=_gp_creator)
        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            t.start()
            self.assertTrue(worker_pid_ready.wait(timeout=3.0))
            main_pid = session_b.execute(text("SELECT pg_backend_pid();")).scalar_one()
            update_game_listing_field(
                common_f.id, label='Common Held', session=session_b
            )
            lock_held.set()
            self.assertTrue(gp_attempt_started.wait(timeout=3.0))
            self._wait_until_blocked_by(
                blocked_pid=worker_state_pid[0], blocking_pid=int(main_pid)
            )
            session_b.commit()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
            self.assertEqual(worker_err, [])
            self.assertEqual(len(created_gp2_id), 1)
        finally:
            lock_held.set()
            if t.is_alive():
                if session_b.in_transaction():
                    session_b.rollback()
                t.join(timeout=2.0)
            elif session_b.in_transaction():
                session_b.rollback()
            session_b.close()
            fids = tuple(x for x in (created_field_id, common_f.id) if x is not None)
            self._cleanup_committed_graph(
                field_ids=fids,
                gp_ids=tuple([gp1.id, *created_gp2_id]),
                game_ids=(game.id,),
                platform_ids=(plat1.id, plat2.id),
            )


if __name__ == '__main__':
    unittest.main(verbosity=2)
