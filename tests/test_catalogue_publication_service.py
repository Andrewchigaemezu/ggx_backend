"""
Comprehensive unit, validation, timestamp-authorization, audit, transaction-ownership,
and PostgreSQL concurrency tests for GGX Phase 3B Catalogue Publication Service
(`app/services/catalogue/publication_service.py`).

Covers:
- First publication, `v1` creation, canonical snapshot JSON v1 & SHA-256 hash
- Changed schema publication (`v2`, `v3`), historical immutability preservation
- Unchanged schema idempotent no-op (no new version, no extra audit event)
- Unchanged schema with revision synchronization (`version_created=False, unchanged=True`)
- Invalid schema rejection & structured `SchemaValidationIssue` reporting
- Inactive parent `Game`, `Platform`, and `GamePlatform` rejection
- `expected_draft_revision` match & `PublicationRevisionMismatchError` handling
- Missing `GamePlatform` (`GamePlatformNotFoundError`)
- Existing, `None`, and nonexistent `actor_user_id` handling
- Authorized `first_published_at` stamping (and strict Mode A / inactive / excluded omission)
- Caller-owned Session unflushed target-change rejection vs unrelated pending preservation
- Standalone vs caller-owned transaction ownership, outer rollback, and retry recovery
- Audit validation error vs persistence error distinction & in-memory state restoration
- Disposable PostgreSQL two-session concurrency & lock-serialization verification

Database safety policy:
- Runs on isolated in-memory SQLite when `TEST_DATABASE_URL` is unset.
- When `TEST_DATABASE_URL` is set, permits ONLY approved disposable PostgreSQL
  databases (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) verified at Alembic
  revision `d8b4e2a19f03`. Protected databases (`ggx_dev`, `ggx_test`, `postgres`,
  `template0`, `template1`) are strictly rejected before engine initialization.
"""
from dataclasses import FrozenInstanceError
from datetime import datetime
import hashlib
import json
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
from sqlalchemy import delete, event, func, select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError, PendingRollbackError
from sqlalchemy.orm import Session

from app.extensions import db
import app.models  # noqa: F401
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
    _PUB_AUTH_SESSION_INFO_KEY,
    CatalogueConfigVersionImmutabilityError,
    CatalogueImmutabilityError,
)
from app.services.audit_logging import (
    AuditLoggingPersistenceError,
    AuditLoggingValidationError,
    SensitiveAuditDataError,
)
from app.services.catalogue import (
    PUBLICATION_AUDIT_ACTION,
    GamePlatformNotFoundError,
    PublicationConflictError,
    PublicationPersistenceError,
    PublicationRevisionMismatchError,
    PublicationServiceError,
    PublicationValidationError,
    PublishGamePlatformConfigResult,
    create_game,
    create_game_listing_field,
    create_game_listing_field_option,
    create_game_platform,
    create_game_platform_field_override,
    create_inherited_option_override,
    create_platform,
    create_platform_added_option,
    delete_game_listing_field_option,
    get_published_listing_schema,
    publish_game_platform_config,
    set_game_active,
    set_game_listing_field_active,
    set_game_listing_field_option_active,
    set_game_platform_active,
    set_platform_active,
    set_platform_added_option_active,
    update_game_listing_field,
    update_game_listing_field_option,
    update_game_platform_field_override,
    update_inherited_option_override,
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


class BasePublicationServiceTestCase(unittest.TestCase):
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

    def _create_actor_user(self, *, suffix: str | None = None) -> User:
        tag = suffix or uuid.uuid4().hex[:8]
        user = User(
            email=f'pub_{tag}@ggx.test',
            username=f'pub_user_{tag}',
            password_hash='pbkdf2:sha256:600000$test$hash',
            first_name='Pub',
            last_name='Admin',
        )
        self.session.add(user)
        self.session.flush()
        return user

    def _create_catalogue_fixture(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'Game {tag}', f'game-{tag}', session=self.session)
        plat1 = create_platform(f'PC {tag}', f'pc-{tag}', session=self.session)
        plat2 = create_platform(f'PS5 {tag}', f'ps5-{tag}', session=self.session)
        gp1 = create_game_platform(game.id, plat1.id, session=self.session)
        gp2 = create_game_platform(game.id, plat2.id, session=self.session)
        return game, plat1, plat2, gp1, gp2


class TestPublicationServiceCore(BasePublicationServiceTestCase):
    """Functional, validation, timestamp, immutability, audit, and tx tests."""

    def test_input_and_actor_validation(self):
        actor = self._create_actor_user()
        _, _, _, gp1, _ = self._create_catalogue_fixture()
        create_game_listing_field(
            gp1.game_id, 'ign', 'IGN', FieldType.TEXT, session=self.session
        )
        self.session.flush()

        with self.assertRaises(TypeError):
            publish_game_platform_config(gp1.id, session='not-a-session')  # type: ignore[arg-type]

        with self.assertRaises(PublicationValidationError):
            publish_game_platform_config('not-a-uuid', session=self.session)

        with self.assertRaises(PublicationValidationError):
            publish_game_platform_config(gp1.id, actor_user_id='bad-actor-uuid', session=self.session)

        for bad_rev in (0, -1, True, '1', 1.5):
            with self.assertRaises(PublicationValidationError):
                publish_game_platform_config(
                    gp1.id,
                    expected_draft_revision=bad_rev,  # type: ignore[arg-type]
                    session=self.session,
                )

        # Nonexistent GamePlatform raises GamePlatformNotFoundError.
        with self.assertRaises(GamePlatformNotFoundError):
            publish_game_platform_config(uuid.uuid4(), session=self.session)

        # Nonexistent actor user is rejected before inserting snapshot or audit row.
        missing_actor_id = uuid.uuid4()
        with self.assertRaises(PublicationValidationError):
            publish_game_platform_config(
                gp1.id,
                actor_user_id=missing_actor_id,
                session=self.session,
            )

        # Pending-deleted actor user is also rejected cleanly.
        self.session.delete(actor)
        with self.assertRaises(PublicationValidationError):
            publish_game_platform_config(
                gp1.id,
                actor_user_id=actor.id,
                session=self.session,
            )

        cfg_count = self.session.execute(
            select(func.count(GamePlatformConfigVersion.id)).where(
                GamePlatformConfigVersion.game_platform_id == gp1.id
            )
        ).scalar_one()
        self.assertEqual(int(cfg_count), 0)

    def test_first_publication_snapshots_hashes_timestamps_and_immutability(self):
        actor = self._create_actor_user()
        game, _, _, gp1, gp2 = self._create_catalogue_fixture()

        common_select = create_game_listing_field(
            game.id,
            'server_region',
            'Server Region',
            FieldType.SELECT,
            display_order=1,
            session=self.session,
        )
        field_override = create_game_platform_field_override(
            gp1.id,
            common_select.id,
            label_override='PC Server Region',
            session=self.session,
        )
        opt_na = create_game_listing_field_option(
            common_select.id, 'na', 'North America', display_order=1, session=self.session
        )
        opt_eu = create_game_listing_field_option(
            common_select.id, 'eu', 'Europe', display_order=2, session=self.session
        )
        opt_inactive_base = create_game_listing_field_option(
            common_select.id, 'legacy', 'Legacy', display_order=3, session=self.session
        )
        set_game_listing_field_option_active(opt_inactive_base.id, False, session=self.session)
        mode_a_override = create_inherited_option_override(
            gp1.id,
            opt_na.id,
            label_override='NA (Steam)',
            session=self.session,
        )
        mode_a_excluded = create_inherited_option_override(
            gp1.id,
            opt_eu.id,
            is_excluded=True,
            session=self.session,
        )
        mode_b_active = create_platform_added_option(
            gp1.id,
            common_select.id,
            'sea',
            'Southeast Asia',
            added_display_order=4,
            session=self.session,
        )
        mode_b_inactive = create_platform_added_option(
            gp1.id,
            common_select.id,
            'hidden',
            'Hidden',
            added_display_order=5,
            session=self.session,
        )
        set_platform_added_option_active(mode_b_inactive.id, False, session=self.session)
        inactive_field = create_game_listing_field(
            game.id,
            'draft_hidden',
            'Draft Hidden',
            FieldType.TEXT,
            display_order=2,
            session=self.session,
        )
        set_game_listing_field_active(inactive_field.id, False, session=self.session)
        gp2_only_field = create_game_listing_field(
            game.id,
            'psn_id',
            'PSN ID',
            FieldType.TEXT,
            game_platform_id=gp2.id,
            session=self.session,
        )
        self.session.flush()

        expected_validation = validate_listing_schema_for_publication(gp1.id, session=self.session)
        self.assertTrue(expected_validation.is_valid)

        gp1_orm = self.session.get(GamePlatform, gp1.id)
        expected_rev = int(gp1_orm.draft_revision)

        result = publish_game_platform_config(
            gp1.id,
            actor_user_id=actor.id,
            expected_draft_revision=expected_rev,
            session=self.session,
        )
        self.assertIsInstance(result, PublishGamePlatformConfigResult)
        with self.assertRaises(FrozenInstanceError):
            result.version_number = 999  # type: ignore[misc]

        self.assertTrue(result.published)
        self.assertTrue(result.version_created)
        self.assertFalse(result.unchanged)
        self.assertEqual(result.game_platform_id, gp1.id)
        self.assertEqual(result.game_id, game.id)
        self.assertEqual(result.platform_id, gp1.platform_id)
        self.assertEqual(result.version_number, 1)
        self.assertEqual(result.draft_revision, expected_rev)
        self.assertEqual(result.published_revision, expected_rev)
        self.assertFalse(result.has_unpublished_changes)
        self.assertEqual(result.created_by, actor.id)
        self.assertIsNotNone(result.created_at)
        self.assertEqual(result.schema_hash, expected_validation.schema_hash)
        self.assertEqual(result.first_published_entities_stamped, 4)

        # Verify persisted GamePlatform state
        self.session.refresh(gp1_orm)
        self.assertEqual(gp1_orm.current_config_version, 1)
        self.assertEqual(gp1_orm.published_revision, expected_rev)
        self.assertFalse(gp1_orm.has_unpublished_changes)

        # Verify published snapshot & hash fidelity
        published = get_published_listing_schema(gp1.id, session=self.session)
        self.assertEqual(result.published_schema, published)
        self.assertEqual(published.version_number, 1)
        self.assertEqual(published.draft_revision_at_publish, expected_rev)
        self.assertEqual(published.created_by, actor.id)
        self.assertEqual(published.schema_snapshot, expected_validation.canonical_snapshot_dict)
        recomputed_hash = hashlib.sha256(
            json.dumps(
                published.schema_snapshot,
                sort_keys=True,
                separators=(',', ':'),
                ensure_ascii=False,
            ).encode('utf-8')
        ).hexdigest()
        self.assertEqual(published.schema_hash, recomputed_hash)

        # Verify authorized first_published_at markers:
        # Stamped: common_select, field_override, opt_na, mode_b_active
        for obj_cls, obj_id in (
            (GameListingField, common_select.id),
            (GamePlatformFieldOverride, field_override.id),
            (GameListingFieldOption, opt_na.id),
            (GamePlatformFieldOptionOverride, mode_b_active.id),
        ):
            row = self.session.get(obj_cls, obj_id)
            self.assertIsNotNone(row.first_published_at, f"Expected timestamp on {obj_cls.__name__}")

        # Unstamped: Mode A rows, excluded base option, inactive entities, gp2 field
        for obj_cls, obj_id in (
            (GamePlatformFieldOptionOverride, mode_a_override.id),
            (GamePlatformFieldOptionOverride, mode_a_excluded.id),
            (GameListingFieldOption, opt_eu.id),
            (GameListingFieldOption, opt_inactive_base.id),
            (GamePlatformFieldOptionOverride, mode_b_inactive.id),
            (GameListingField, inactive_field.id),
            (GameListingField, gp2_only_field.id),
        ):
            row = self.session.get(obj_cls, obj_id)
            self.assertIsNone(row.first_published_at, f"Unexpected timestamp on {obj_cls.__name__}")

        # Session authorization registry must be completely clean after publish
        self.assertNotIn(_PUB_AUTH_SESSION_INFO_KEY, self.session.info)

        # Verify canonical audit event
        audit_rows = self.session.execute(
            select(AuditLog).where(
                AuditLog.action == PUBLICATION_AUDIT_ACTION,
                AuditLog.resource_id == str(gp1.id),
            )
        ).scalars().all()
        self.assertEqual(len(audit_rows), 1)
        audit_row = audit_rows[0]
        self.assertEqual(audit_row.actor_user_id, actor.id)
        self.assertEqual(audit_row.resource_type, 'game_platform')
        self.assertEqual(audit_row.event_metadata['version_created'], True)
        self.assertEqual(audit_row.event_metadata['unchanged'], False)
        self.assertEqual(audit_row.event_metadata['version_number'], 1)
        self.assertEqual(audit_row.event_metadata['config_version_id'], str(result.config_version_id))
        self.assertEqual(audit_row.event_metadata['draft_revision'], expected_rev)
        self.assertEqual(audit_row.event_metadata['published_revision'], expected_rev)
        self.assertEqual(audit_row.event_metadata['schema_hash'], result.schema_hash)
        self.assertEqual(audit_row.event_metadata['first_published_entities_stamped'], 4)

        # Verify historical snapshot immutability and published-field immutability.
        # Commit valid publication into outer test savepoint before testing rollback-raising hooks.
        self.session.commit()

        cfg_orm = self.session.get(GamePlatformConfigVersion, result.config_version_id)
        cfg_orm.schema_hash = '0' * 64
        with self.assertRaises(CatalogueConfigVersionImmutabilityError):
            self.session.flush()
        self.session.rollback()

        pub_field_orm = self.session.get(GameListingField, common_select.id)
        pub_field_orm.field_key = 'tampered_key'
        with self.assertRaises(CatalogueImmutabilityError):
            self.session.flush()
        self.session.rollback()

    def test_changed_schema_creates_v2_and_preserves_existing_timestamps(self):
        actor = self._create_actor_user()
        game, _, _, gp1, _ = self._create_catalogue_fixture()
        f1 = create_game_listing_field(
            game.id, 'rank', 'Rank', FieldType.TEXT, display_order=1, session=self.session
        )
        self.session.flush()

        res1 = publish_game_platform_config(gp1.id, actor_user_id=None, session=self.session)
        self.assertEqual(res1.version_number, 1)
        self.assertIsNone(res1.created_by)
        f1_first_pub_ts = self.session.get(GameListingField, f1.id).first_published_at
        self.assertIsNotNone(f1_first_pub_ts)

        # Add second active field -> draft_revision increments -> v2 created
        f2 = create_game_listing_field(
            game.id, 'hours', 'Hours Played', FieldType.NUMBER, display_order=2, session=self.session
        )
        self.session.flush()

        res2 = publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertTrue(res2.version_created)
        self.assertFalse(res2.unchanged)
        self.assertEqual(res2.version_number, 2)
        self.assertNotEqual(res2.schema_hash, res1.schema_hash)
        self.assertEqual(res2.first_published_entities_stamped, 1)
        self.assertEqual(res2.created_by, actor.id)

        # f1 timestamp was NOT overwritten; f2 timestamp is now populated.
        self.assertEqual(
            self.session.get(GameListingField, f1.id).first_published_at,
            f1_first_pub_ts,
        )
        self.assertIsNotNone(self.session.get(GameListingField, f2.id).first_published_at)

        # Both historical v1 and current v2 are independently retrievable.
        v1 = get_published_listing_schema(gp1.id, version_number=1, session=self.session)
        v2 = get_published_listing_schema(gp1.id, version_number=2, session=self.session)
        self.assertEqual(len(v1.schema_snapshot['fields']), 1)
        self.assertEqual(len(v2.schema_snapshot['fields']), 2)

    def test_unchanged_schema_idempotent_noop_and_revision_sync(self):
        actor = self._create_actor_user()
        game, _, _, gp1, _ = self._create_catalogue_fixture()
        f1 = create_game_listing_field(
            game.id, 'tier', 'Tier', FieldType.SELECT, session=self.session
        )
        opt1 = create_game_listing_field_option(
            f1.id, 'gold', 'Gold', session=self.session
        )
        self.session.flush()

        res1 = publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertEqual(res1.version_number, 1)

        audit_count_after_v1 = int(
            self.session.execute(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == PUBLICATION_AUDIT_ACTION,
                    AuditLog.resource_id == str(gp1.id),
                )
            ).scalar_one()
        )
        self.assertEqual(audit_count_after_v1, 1)

        # 1. Idempotent re-publish when draft_revision == published_revision -> no-op, no audit.
        noop_res = publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertTrue(noop_res.published)
        self.assertFalse(noop_res.version_created)
        self.assertTrue(noop_res.unchanged)
        self.assertEqual(noop_res.version_number, 1)
        self.assertEqual(noop_res.config_version_id, res1.config_version_id)
        self.assertEqual(noop_res.first_published_entities_stamped, 0)
        self.assertFalse(noop_res.has_unpublished_changes)
        audit_count_after_noop = int(
            self.session.execute(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == PUBLICATION_AUDIT_ACTION,
                    AuditLog.resource_id == str(gp1.id),
                )
            ).scalar_one()
        )
        self.assertEqual(audit_count_after_noop, 1)

        # 2. Draft edit that leaves effective schema identical (create & delete unused draft opt,
        # plus add inactive field) increments draft_revision while keeping schema_hash identical.
        opt2 = create_game_listing_field_option(f1.id, 'plat', 'Platinum', session=self.session)
        delete_game_listing_field_option(opt2.id, session=self.session)
        inactive_draft = create_game_listing_field(
            game.id, 'inactive_draft', 'Hidden', FieldType.TEXT, session=self.session
        )
        set_game_listing_field_active(inactive_draft.id, False, session=self.session)
        self.session.flush()

        gp1_orm = self.session.get(GamePlatform, gp1.id)
        self.assertGreater(gp1_orm.draft_revision, gp1_orm.published_revision)
        self.assertTrue(gp1_orm.has_unpublished_changes)

        sync_res = publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertTrue(sync_res.published)
        self.assertFalse(sync_res.version_created)
        self.assertTrue(sync_res.unchanged)
        self.assertEqual(sync_res.config_version_id, res1.config_version_id)
        self.assertEqual(sync_res.version_number, 1)
        self.assertEqual(sync_res.draft_revision, gp1_orm.draft_revision)
        self.assertEqual(sync_res.published_revision, gp1_orm.draft_revision)
        self.assertFalse(sync_res.has_unpublished_changes)
        self.assertEqual(sync_res.first_published_entities_stamped, 0)

        # No redundant GamePlatformConfigVersion row was created.
        total_versions = int(
            self.session.execute(
                select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == gp1.id
                )
            ).scalar_one()
        )
        self.assertEqual(total_versions, 1)

        # Audit event emitted for sync with version_created=False, unchanged=True.
        sync_audits = self.session.execute(
            select(AuditLog).where(
                AuditLog.action == PUBLICATION_AUDIT_ACTION,
                AuditLog.resource_id == str(gp1.id),
            )
        ).scalars().all()
        self.assertEqual(len(sync_audits), 2)
        sync_events = [a for a in sync_audits if not a.event_metadata['version_created']]
        self.assertEqual(len(sync_events), 1)
        self.assertEqual(sync_events[0].event_metadata['version_created'], False)
        self.assertEqual(sync_events[0].event_metadata['unchanged'], True)
        self.assertEqual(sync_events[0].event_metadata['version_number'], 1)
        self.assertEqual(sync_events[0].event_metadata['first_published_entities_stamped'], 0)

    def test_invalid_schema_inactive_entities_and_expected_revision_mismatch(self):
        game, plat1, _, gp1, _ = self._create_catalogue_fixture()

        # 0 active fields -> PublicationValidationError with structured issues.
        with self.assertRaises(PublicationValidationError) as ctx:
            publish_game_platform_config(gp1.id, session=self.session)
        self.assertTrue(ctx.exception.issues)
        self.assertEqual(self.session.get(GamePlatform, gp1.id).current_config_version, 0)
        self.assertIsNone(self.session.get(GamePlatform, gp1.id).published_revision)

        # Add active select field with 0 active options -> also rejected without mutation.
        sel_field = create_game_listing_field(
            game.id, 'faction', 'Faction', FieldType.SELECT, session=self.session
        )
        self.session.flush()
        with self.assertRaises(PublicationValidationError) as ctx2:
            publish_game_platform_config(gp1.id, session=self.session)
        self.assertTrue(any(i.severity == 'error' for i in ctx2.exception.issues))
        self.assertIsNone(self.session.get(GameListingField, sel_field.id).first_published_at)

        # Add valid option; verify inactive Game / Platform / GamePlatform rejection.
        create_game_listing_field_option(sel_field.id, 'ally', 'Alliance', session=self.session)
        self.session.flush()

        set_game_platform_active(gp1.id, False, session=self.session)
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        set_game_platform_active(gp1.id, True, session=self.session)

        set_platform_active(plat1.id, False, session=self.session)
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        set_platform_active(plat1.id, True, session=self.session)

        set_game_active(game.id, False, session=self.session)
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        set_game_active(game.id, True, session=self.session)

        # expected_draft_revision mismatch -> PublicationRevisionMismatchError (subclass of PublicationConflictError).
        actual_rev = int(self.session.get(GamePlatform, gp1.id).draft_revision)
        with self.assertRaises(PublicationRevisionMismatchError) as mismatch_ctx:
            publish_game_platform_config(
                gp1.id,
                expected_draft_revision=actual_rev + 10,
                session=self.session,
            )
        self.assertIsInstance(mismatch_ctx.exception, PublicationConflictError)
        self.assertEqual(mismatch_ctx.exception.expected_draft_revision, actual_rev + 10)
        self.assertEqual(mismatch_ctx.exception.actual_draft_revision, actual_rev)

        # Matching expected_draft_revision succeeds cleanly.
        ok_res = publish_game_platform_config(
            gp1.id,
            expected_draft_revision=actual_rev,
            session=self.session,
        )
        self.assertEqual(ok_res.version_number, 1)

    def test_unflushed_target_changes_rejected_while_unrelated_pending_allowed(self):
        game, plat1, _, gp1, gp2 = self._create_catalogue_fixture()
        field = create_game_listing_field(
            game.id, 'mode_f', 'Mode Field', FieldType.SELECT, session=self.session
        )
        opt = create_game_listing_field_option(field.id, 'a', 'A', session=self.session)
        fov = create_game_platform_field_override(
            gp1.id, field.id, label_override='PC Mode', session=self.session
        )
        oov = create_inherited_option_override(
            gp1.id, opt.id, label_override='Opt A', session=self.session
        )
        self.session.flush()

        # 1. Dirty parent Game
        game_orm = self.session.get(Game, game.id)
        game_orm.description = 'dirty game'
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.assertEqual(game_orm.description, 'dirty game')  # Not discarded by populate_existing!
        self.session.expire(game_orm)

        # 2. Dirty parent Platform
        plat_orm = self.session.get(Platform, plat1.id)
        plat_orm.description = 'dirty plat'
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.assertEqual(plat_orm.description, 'dirty plat')
        self.session.expire(plat_orm)

        # 3. Dirty target GamePlatform
        gp_orm = self.session.get(GamePlatform, gp1.id)
        gp_orm.is_active = False
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.assertFalse(gp_orm.is_active)
        self.session.expire(gp_orm)

        # 4. Dirty common GameListingField
        f_orm = self.session.get(GameListingField, field.id)
        f_orm.label = 'Dirty Field'
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.assertEqual(f_orm.label, 'Dirty Field')
        self.session.expire(f_orm)

        # 5. Dirty base GameListingFieldOption
        opt_orm = self.session.get(GameListingFieldOption, opt.id)
        opt_orm.option_label = 'Dirty Option'
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.session.expire(opt_orm)

        # 6. Dirty GamePlatformFieldOverride
        fov_orm = self.session.get(GamePlatformFieldOverride, fov.id)
        fov_orm.label_override = 'Dirty Override'
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.session.expire(fov_orm)

        # 7. Dirty Mode A GamePlatformFieldOptionOverride
        oov_orm = self.session.get(GamePlatformFieldOptionOverride, oov.id)
        oov_orm.label_override = 'Dirty Opt Override'
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.session.expire(oov_orm)

        # 8. Unflushed NEW GameListingField on target gp1
        unflushed_new = GameListingField(
            game_id=game.id,
            game_platform_id=gp1.id,
            scope=FieldScope.GAME_PLATFORM,
            field_key='unflushed_new_f',
            label='Unflushed New',
            field_type=FieldType.TEXT,
        )
        self.session.add(unflushed_new)
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(gp1.id, session=self.session)
        self.session.expunge(unflushed_new)

        # 9. Unflushed target GamePlatform in session.new
        brand_new_plat = create_platform('NewP', 'newp-' + uuid.uuid4().hex[:6], session=self.session)
        brand_new_gp = GamePlatform(id=uuid.uuid4(), game_id=game.id, platform_id=brand_new_plat.id)
        self.session.add(brand_new_gp)
        with self.assertRaises(PublicationConflictError):
            publish_game_platform_config(brand_new_gp.id, session=self.session)
        self.session.expunge(brand_new_gp)

        # 10. Unrelated pending objects (different Game AND gp2 platform-specific field) do NOT block!
        unrelated_game = Game(name='Unrelated ' + uuid.uuid4().hex[:6], slug='unrel-' + uuid.uuid4().hex[:6])
        unrelated_gp2_field = GameListingField(
            game_id=game.id,
            game_platform_id=gp2.id,
            scope=FieldScope.GAME_PLATFORM,
            field_key='gp2_pending',
            label='GP2 Pending',
            field_type=FieldType.TEXT,
        )
        self.session.add(unrelated_game)
        self.session.add(unrelated_gp2_field)

        res = publish_game_platform_config(gp1.id, session=self.session)
        self.assertEqual(res.version_number, 1)
        self.assertIn(unrelated_game, self.session)
        self.assertIn(unrelated_gp2_field, self.session)

    def test_caller_session_ownership_audit_errors_and_retry_recovery(self):
        actor = self._create_actor_user()
        game, _, _, gp1, _ = self._create_catalogue_fixture()
        field = create_game_listing_field(
            game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session
        )
        self.session.commit()

        caller = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        self.addCleanup(caller.close)

        # Audit validation errors must NOT be masked as PublicationPersistenceError,
        # and staged in-memory mutations must be restored cleanly.
        for audit_exc in (
            AuditLoggingValidationError("bad action payload"),
            SensitiveAuditDataError("forbidden secret"),
        ):
            with patch(
                'app.services.catalogue.publication_service.record_audit_event',
                side_effect=audit_exc,
            ):
                with self.assertRaises(type(audit_exc)):
                    publish_game_platform_config(
                        gp1.id,
                        actor_user_id=actor.id,
                        session=caller,
                    )
            self.assertEqual(caller.get(GamePlatform, gp1.id).current_config_version, 0)
            self.assertIsNone(caller.get(GamePlatform, gp1.id).published_revision)
            self.assertIsNone(caller.get(GameListingField, field.id).first_published_at)
            self.assertNotIn(_PUB_AUTH_SESSION_INFO_KEY, caller.info)
            self.assertEqual(
                int(caller.execute(select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == gp1.id
                )).scalar_one()),
                0,
            )

        # Audit persistence error maps to PublicationPersistenceError with __cause__ preserved.
        root_db_err = OperationalError("INSERT", {}, Exception("disk full"))
        persist_exc = AuditLoggingPersistenceError("audit failed")
        persist_exc.__cause__ = root_db_err
        with patch(
            'app.services.catalogue.publication_service.record_audit_event',
            side_effect=persist_exc,
        ):
            with self.assertRaises(PublicationPersistenceError) as p_ctx:
                publish_game_platform_config(
                    gp1.id,
                    actor_user_id=actor.id,
                    session=caller,
                )
        self.assertIs(p_ctx.exception.__cause__, persist_exc)
        self.assertEqual(caller.get(GamePlatform, gp1.id).current_config_version, 0)
        self.assertNotIn(_PUB_AUTH_SESSION_INFO_KEY, caller.info)

        # Retry after transient failure creates contiguous v1 cleanly.
        # Verify caller Session commit / rollback / close / begin_nested are NEVER called.
        with (
            patch.object(caller, 'commit', side_effect=AssertionError("commit forbidden")),
            patch.object(caller, 'rollback', side_effect=AssertionError("rollback forbidden")),
            patch.object(caller, 'close', side_effect=AssertionError("close forbidden")),
            patch.object(caller, 'begin_nested', side_effect=AssertionError("begin_nested forbidden")),
        ):
            res_retry = publish_game_platform_config(
                gp1.id,
                actor_user_id=actor.id,
                session=caller,
            )
        self.assertEqual(res_retry.version_number, 1)

        # Caller outer rollback reverts version, markers, published_revision, and audit.
        caller.rollback()
        self.assertEqual(caller.get(GamePlatform, gp1.id).current_config_version, 0)
        self.assertIsNone(caller.get(GamePlatform, gp1.id).published_revision)
        self.assertIsNone(caller.get(GameListingField, field.id).first_published_at)
        self.assertEqual(
            int(caller.execute(select(func.count(GamePlatformConfigVersion.id)).where(
                GamePlatformConfigVersion.game_platform_id == gp1.id
            )).scalar_one()),
            0,
        )
        self.assertEqual(
            int(caller.execute(select(func.count(AuditLog.id)).where(
                AuditLog.action == PUBLICATION_AUDIT_ACTION,
                AuditLog.resource_id == str(gp1.id),
            )).scalar_one()),
            0,
        )

    def test_standalone_session_commits_and_rolls_back_atomically(self):
        actor = self._create_actor_user()
        game, _, _, gp1, _ = self._create_catalogue_fixture()
        field = create_game_listing_field(
            game.id, 'region', 'Region', FieldType.TEXT, session=self.session
        )
        self.session.commit()

        # Failure in standalone mode rolls back atomically.
        with patch(
            'app.services.catalogue.publication_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError("standalone audit failure"),
        ):
            with self.assertRaises(PublicationPersistenceError):
                publish_game_platform_config(gp1.id, actor_user_id=actor.id)

        check_s = Session(bind=self.connection, join_transaction_mode='create_savepoint')
        try:
            self.assertEqual(check_s.get(GamePlatform, gp1.id).current_config_version, 0)
            self.assertIsNone(check_s.get(GameListingField, field.id).first_published_at)
        finally:
            check_s.close()

        # Success in standalone mode commits cleanly.
        res = publish_game_platform_config(gp1.id, actor_user_id=actor.id)
        self.assertEqual(res.version_number, 1)

        verify_s = Session(bind=self.connection, join_transaction_mode='create_savepoint')
        try:
            gp_after = verify_s.get(GamePlatform, gp1.id)
            self.assertEqual(gp_after.current_config_version, 1)
            self.assertEqual(gp_after.published_revision, gp_after.draft_revision)
            self.assertIsNotNone(verify_s.get(GameListingField, field.id).first_published_at)
        finally:
            verify_s.close()

    def test_database_version_conflict_and_actor_fk_mapping(self):
        from app.services.catalogue.publication_service import _translate_and_raise_flush_error

        gp_id = uuid.uuid4()
        sqlite_ver_err = IntegrityError(
            "INSERT INTO game_platform_config_versions",
            {},
            Exception("UNIQUE constraint failed: game_platform_config_versions.game_platform_id, game_platform_config_versions.version_number"),
        )
        with self.assertRaises(PublicationConflictError):
            _translate_and_raise_flush_error(sqlite_ver_err, game_platform_id=gp_id)

        unrelated_fk_err = IntegrityError(
            "INSERT",
            {},
            Exception("FOREIGN KEY constraint failed"),
        )
        with self.assertRaises(PublicationPersistenceError):
            _translate_and_raise_flush_error(unrelated_fk_err, game_platform_id=gp_id)

        for protected in ('ggx_dev', 'ggx_test', 'postgres', 'template0', 'template1', 'random_db'):
            with self.assertRaises(RuntimeError):
                _assert_disposable_pg_database(protected, context='guard_check')

    def test_persisted_version_number_consistency_enforcement(self):
        actor = self._create_actor_user()
        game, _, _, gp1, _ = self._create_catalogue_fixture()
        f1 = create_game_listing_field(
            game.id, 'server', 'Server', FieldType.TEXT, session=self.session
        )
        self.session.flush()

        # Inconsistency case 1: no GamePlatformConfigVersion row exists, yet current_config_version > 0.
        self.session.execute(
            update(GamePlatform)
            .where(GamePlatform.id == gp1.id)
            .values(current_config_version=2)
        )
        self.session.expire_all()
        with self.assertRaises(PublicationPersistenceError) as inc_ctx1:
            publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertIn("inconsistent", str(inc_ctx1.exception).lower())
        self.assertEqual(self.session.get(GamePlatform, gp1.id).current_config_version, 2)
        self.assertEqual(
            int(self.session.execute(
                select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == gp1.id
                )
            ).scalar_one()),
            0,
        )
        self.assertEqual(
            int(self.session.execute(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == PUBLICATION_AUDIT_ACTION,
                    AuditLog.resource_id == str(gp1.id),
                )
            ).scalar_one()),
            0,
        )

        # Normal case 1: reset to consistent pre-publish state (0 versions, current_config_version == 0) -> v1 succeeds.
        self.session.execute(
            update(GamePlatform)
            .where(GamePlatform.id == gp1.id)
            .values(current_config_version=0)
        )
        self.session.expire_all()
        v1 = publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertEqual(v1.version_number, 1)

        # Inconsistency case 2: latest version is v1, yet current_config_version differs (2).
        self.session.execute(
            update(GamePlatform)
            .where(GamePlatform.id == gp1.id)
            .values(current_config_version=2)
        )
        self.session.expire_all()
        with self.assertRaises(PublicationPersistenceError) as inc_ctx2:
            publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertIn("inconsistent", str(inc_ctx2.exception).lower())
        # Must not silently repair metadata, alter historical v1, create v3, or log an audit event.
        self.assertEqual(self.session.get(GamePlatform, gp1.id).current_config_version, 2)
        self.assertEqual(
            int(self.session.execute(
                select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == gp1.id
                )
            ).scalar_one()),
            1,
        )
        self.assertEqual(
            self.session.get(GamePlatformConfigVersion, v1.config_version_id).schema_hash,
            v1.schema_hash,
        )
        self.assertEqual(
            int(self.session.execute(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == PUBLICATION_AUDIT_ACTION,
                    AuditLog.resource_id == str(gp1.id),
                )
            ).scalar_one()),
            1,
        )

        # Normal case 2: restore consistent current_config_version == 1, mutate draft -> v2 succeeds.
        self.session.execute(
            update(GamePlatform)
            .where(GamePlatform.id == gp1.id)
            .values(current_config_version=1)
        )
        self.session.expire_all()
        create_game_listing_field(
            game.id, 'region', 'Region', FieldType.TEXT, session=self.session
        )
        v2 = publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=self.session)
        self.assertEqual(v2.version_number, 2)

    def test_unflushed_guard_relationship_fk_scope_and_option_moves(self):
        game, plat1, plat2, gp1, gp2 = self._create_catalogue_fixture()
        target_sel = create_game_listing_field(
            game.id, 'target_sel', 'Target Select', FieldType.SELECT, session=self.session
        )
        create_game_listing_field_option(
            target_sel.id, 'base_opt', 'Base Opt', session=self.session
        )
        gp2_sel = create_game_listing_field(
            game.id, 'gp2_sel', 'GP2 Select', FieldType.SELECT, game_platform_id=gp2.id, session=self.session
        )
        gp2_opt = create_game_listing_field_option(
            gp2_sel.id, 'gp2_o', 'GP2 Option', session=self.session
        )
        target_opt_for_move = create_game_listing_field_option(
            target_sel.id, 'movable_target', 'Movable', session=self.session
        )
        gp2_opt_del = create_game_listing_field_option(
            gp2_sel.id, 'gp2_del', 'GP2 Del', session=self.session
        )
        unrelated_game = create_game('Unrel G ' + uuid.uuid4().hex[:6], 'unrel-g-' + uuid.uuid4().hex[:6], session=self.session)
        unrelated_plat = create_platform('Unrel P ' + uuid.uuid4().hex[:6], 'unrel-p-' + uuid.uuid4().hex[:6], session=self.session)
        self.session.commit()

        caller = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        self.addCleanup(caller.close)

        def _assert_rejected(fn):
            fn()
            with self.assertRaises(PublicationConflictError):
                publish_game_platform_config(gp1.id, session=caller)
            with caller.no_autoflush:
                self.assertEqual(caller.get(GamePlatform, gp1.id).current_config_version, 0)
                self.assertIsNone(caller.get(GamePlatform, gp1.id).published_revision)
                self.assertEqual(
                    int(caller.execute(
                        select(func.count(GamePlatformConfigVersion.id)).where(
                            GamePlatformConfigVersion.game_platform_id == gp1.id
                        )
                    ).scalar_one()),
                    0,
                )
            caller.rollback()

        # A. New fields via relationships and FKs
        def _new_common_via_game_rel():
            caller.add(GameListingField(
                game=caller.get(Game, game.id),
                scope=FieldScope.GAME,
                field_key='new_common_rel',
                label='New Common Rel',
                field_type=FieldType.TEXT,
            ))
        _assert_rejected(_new_common_via_game_rel)

        def _new_plat_via_gp_rel():
            caller.add(GameListingField(
                game_platform=caller.get(GamePlatform, gp1.id),
                scope=FieldScope.GAME_PLATFORM,
                field_key='new_plat_rel',
                label='New Plat Rel',
                field_type=FieldType.TEXT,
            ))
        _assert_rejected(_new_plat_via_gp_rel)

        def _new_common_via_fk():
            caller.add(GameListingField(
                game_id=game.id,
                scope=FieldScope.GAME,
                field_key='new_common_fk',
                label='New Common FK',
                field_type=FieldType.TEXT,
            ))
        _assert_rejected(_new_common_via_fk)

        def _new_plat_via_fk():
            caller.add(GameListingField(
                game_id=game.id,
                game_platform_id=gp1.id,
                scope=FieldScope.GAME_PLATFORM,
                field_key='new_plat_fk',
                label='New Plat FK',
                field_type=FieldType.TEXT,
            ))
        _assert_rejected(_new_plat_via_fk)

        # B. New options via relationship, FK, and new unflushed target field
        def _new_opt_via_rel():
            caller.add(GameListingFieldOption(
                field=caller.get(GameListingField, target_sel.id),
                option_value='new_rel_o',
                option_label='New Rel O',
            ))
        _assert_rejected(_new_opt_via_rel)

        def _new_opt_via_fk():
            caller.add(GameListingFieldOption(
                field_id=target_sel.id,
                option_value='new_fk_o',
                option_label='New FK O',
            ))
        _assert_rejected(_new_opt_via_fk)

        def _new_opt_on_new_target_field():
            nf = GameListingField(
                game=caller.get(Game, game.id),
                scope=FieldScope.GAME,
                field_key='new_sel_with_opt',
                label='New Sel With Opt',
                field_type=FieldType.SELECT,
            )
            no = GameListingFieldOption(field=nf, option_value='nested', option_label='Nested')
            caller.add_all([no, nf])
        _assert_rejected(_new_opt_on_new_target_field)

        # C. Existing options moved between fields (via relationship and FK)
        def _move_unrelated_opt_into_target_via_rel():
            opt_row = caller.get(GameListingFieldOption, gp2_opt.id)
            _ = opt_row.field  # ensure previous relationship is loaded
            opt_row.field = caller.get(GameListingField, target_sel.id)
        _assert_rejected(_move_unrelated_opt_into_target_via_rel)

        def _move_unrelated_opt_into_target_via_fk():
            opt_row = caller.get(GameListingFieldOption, gp2_opt.id)
            _ = opt_row.field  # loaded pointing to gp2_sel, while FK changes to target_sel
            opt_row.field_id = target_sel.id
        _assert_rejected(_move_unrelated_opt_into_target_via_fk)

        def _move_target_opt_out_via_rel():
            opt_row = caller.get(GameListingFieldOption, target_opt_for_move.id)
            opt_row.field = caller.get(GameListingField, gp2_sel.id)
        _assert_rejected(_move_target_opt_out_via_rel)

        def _move_target_opt_out_via_fk():
            opt_row = caller.get(GameListingFieldOption, target_opt_for_move.id)
            opt_row.field_id = gp2_sel.id
        _assert_rejected(_move_target_opt_out_via_fk)

        # D. Fields moved between scopes (in both directions, via relationship and FK)
        def _move_common_field_to_gp2_via_rel():
            f_row = caller.get(GameListingField, target_sel.id)
            gp2_target = caller.get(GamePlatform, gp2.id)
            f_row.scope = FieldScope.GAME_PLATFORM
            f_row.game_platform = gp2_target
        _assert_rejected(_move_common_field_to_gp2_via_rel)

        def _move_gp2_field_to_common_via_rel():
            f_row = caller.get(GameListingField, gp2_sel.id)
            _ = f_row.game_platform
            f_row.scope = FieldScope.GAME
            f_row.game_platform = None
        _assert_rejected(_move_gp2_field_to_common_via_rel)

        def _move_gp2_field_to_common_via_fk_while_rel_loaded():
            f_row = caller.get(GameListingField, gp2_sel.id)
            _ = f_row.game_platform  # stale loaded rel pointing to gp2!
            f_row.scope = FieldScope.GAME
            f_row.game_platform_id = None
        _assert_rejected(_move_gp2_field_to_common_via_fk_while_rel_loaded)

        # E. Unrelated pending (new, dirty, deleted) objects do NOT block when targets are clean
        gp2_for_unrel = caller.get(GamePlatform, gp2.id)
        dirty_unrel_game = caller.get(Game, unrelated_game.id)
        deleted_gp2_opt = caller.get(GameListingFieldOption, gp2_opt_del.id)

        unrel_new_game = Game(name='Pend Unrel G ' + uuid.uuid4().hex[:6], slug='pug-' + uuid.uuid4().hex[:6])
        unrel_new_plat = Platform(name='Pend Unrel P ' + uuid.uuid4().hex[:6], slug='pup-' + uuid.uuid4().hex[:6])
        unrel_new_gp = GamePlatform(game=unrel_new_game, platform=unrel_new_plat)
        unrel_new_gp2_field = GameListingField(
            game_id=game.id,
            game_platform=gp2_for_unrel,
            scope=FieldScope.GAME_PLATFORM,
            field_key='gp2_extra_ok',
            label='GP2 Extra OK',
            field_type=FieldType.SELECT,
        )
        unrel_new_gp2_opt = GameListingFieldOption(
            field=unrel_new_gp2_field,
            option_value='ok_v',
            option_label='OK V',
        )
        dirty_unrel_game.description = 'dirty unrelated ok'

        caller.add_all([unrel_new_game, unrel_new_plat, unrel_new_gp, unrel_new_gp2_field, unrel_new_gp2_opt])
        caller.delete(deleted_gp2_opt)

        res = publish_game_platform_config(gp1.id, session=caller)
        self.assertEqual(res.version_number, 1)
        self.assertIn(unrel_new_game, caller)
        self.assertIn(unrel_new_gp, caller)
        self.assertIn(unrel_new_gp2_field, caller)
        self.assertIn(unrel_new_gp2_opt, caller)

    def test_failure_paths_caller_and_standalone_sessions(self):
        actor = self._create_actor_user()
        game, _, _, gp1, _ = self._create_catalogue_fixture()
        field = create_game_listing_field(
            game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session
        )
        self.session.commit()

        orig_close = Session.close
        closed_sessions: list[Session] = []

        def _spy_close(session_self):
            closed_sessions.append(session_self)
            return orig_close(session_self)

        def _make_failing_sql_hook(sql_substring: str, *, raise_exc: Exception):
            def _listener(conn, cursor, statement, parameters, context, executemany):
                if sql_substring.lower() in statement.lower():
                    raise raise_exc
            return _listener

        # 1 & 3a: Caller-owned Session DB flush failures (config version INSERT, audit INSERT, stamping followed by fail)
        for scenario_name, sql_match in (
            ('config_version_insert', 'insert into game_platform_config_versions'),
            ('audit_insert_after_stamping', 'insert into audit_logs'),
        ):
            with self.subTest(caller_failure=scenario_name):
                caller = Session(
                    bind=self.connection,
                    expire_on_commit=False,
                    join_transaction_mode='create_savepoint',
                )
                hook = _make_failing_sql_hook(
                    sql_match,
                    raise_exc=RuntimeError(f"simulated {scenario_name} failure"),
                )
                event.listen(self.connection, 'before_cursor_execute', hook)
                try:
                    with (
                        patch.object(Session, 'close', _spy_close),
                        patch.object(caller, 'commit', side_effect=AssertionError("commit forbidden")),
                        patch.object(caller, 'rollback', side_effect=AssertionError("rollback forbidden")),
                    ):
                        closed_sessions.clear()
                        with self.assertRaises(PublicationPersistenceError):
                            publish_game_platform_config(
                                gp1.id,
                                actor_user_id=actor.id,
                                session=caller,
                            )
                        self.assertEqual(closed_sessions, [])

                    # SQLAlchemy marked transaction as requiring rollback; service must not hide it.
                    self.assertFalse(caller.get_transaction().is_active)
                    self.assertNotIn(_PUB_AUTH_SESSION_INFO_KEY, caller.info)
                    with self.assertRaises(PendingRollbackError):
                        caller.execute(select(func.count(GamePlatformConfigVersion.id)))

                    caller.rollback()
                    self.assertEqual(caller.get(GamePlatform, gp1.id).current_config_version, 0)
                    self.assertIsNone(caller.get(GamePlatform, gp1.id).published_revision)
                    self.assertIsNone(caller.get(GameListingField, field.id).first_published_at)
                    self.assertEqual(
                        int(caller.execute(select(func.count(GamePlatformConfigVersion.id)).where(
                            GamePlatformConfigVersion.game_platform_id == gp1.id
                        )).scalar_one()),
                        0,
                    )
                    self.assertEqual(
                        int(caller.execute(select(func.count(AuditLog.id)).where(
                            AuditLog.action == PUBLICATION_AUDIT_ACTION,
                            AuditLog.resource_id == str(gp1.id),
                        )).scalar_one()),
                        0,
                    )
                finally:
                    event.remove(self.connection, 'before_cursor_execute', hook)
                    caller.close()

        # 1b & 3b: Standalone Session DB flush failures verify atomicity + Session.close() lifecycle.
        for scenario_name, sql_match in (
            ('standalone_version_insert', 'insert into game_platform_config_versions'),
            ('standalone_audit_insert', 'insert into audit_logs'),
        ):
            with self.subTest(standalone_failure=scenario_name):
                hook = _make_failing_sql_hook(
                    sql_match,
                    raise_exc=RuntimeError(f"simulated {scenario_name} failure"),
                )
                event.listen(self.connection, 'before_cursor_execute', hook)
                try:
                    closed_sessions.clear()
                    with patch.object(Session, 'close', _spy_close):
                        with self.assertRaises(PublicationPersistenceError):
                            publish_game_platform_config(gp1.id, actor_user_id=actor.id)
                    self.assertGreaterEqual(len(closed_sessions), 1)
                finally:
                    event.remove(self.connection, 'before_cursor_execute', hook)

                check_s = Session(bind=self.connection, join_transaction_mode='create_savepoint')
                try:
                    self.assertEqual(check_s.get(GamePlatform, gp1.id).current_config_version, 0)
                    self.assertIsNone(check_s.get(GameListingField, field.id).first_published_at)
                    self.assertEqual(
                        int(check_s.execute(select(func.count(GamePlatformConfigVersion.id)).where(
                            GamePlatformConfigVersion.game_platform_id == gp1.id
                        )).scalar_one()),
                        0,
                    )
                finally:
                    check_s.close()

        # Standalone success closes service Session properly, leaving v1 published.
        closed_sessions.clear()
        with patch.object(Session, 'close', _spy_close):
            v1_res = publish_game_platform_config(gp1.id, actor_user_id=actor.id)
        self.assertEqual(v1_res.version_number, 1)
        self.assertGreaterEqual(len(closed_sessions), 1)

        # 4: Failure during unchanged-hash revision synchronization (both caller and standalone).
        draft_hidden = create_game_listing_field(
            game.id, 'hidden_sync_test', 'Hidden Sync', FieldType.TEXT, session=self.session
        )
        set_game_listing_field_active(draft_hidden.id, False, session=self.session)
        self.session.commit()
        expected_v1_rev = v1_res.published_revision

        # Caller-owned pre-flush failure during sync leaves published_revision unchanged in memory & active tx.
        caller_sync = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        try:
            with patch(
                'app.services.catalogue.publication_service.record_audit_event',
                side_effect=AuditLoggingValidationError("sync pre-flush failure"),
            ):
                with self.assertRaises(AuditLoggingValidationError):
                    publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=caller_sync)
            self.assertTrue(caller_sync.get_transaction().is_active)
            self.assertEqual(caller_sync.get(GamePlatform, gp1.id).published_revision, expected_v1_rev)
        finally:
            caller_sync.close()

        # Caller-owned DB flush failure during sync leaves DB rolled back cleanly.
        caller_sync_db = Session(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode='create_savepoint',
        )
        hook_sync = _make_failing_sql_hook(
            'insert into audit_logs',
            raise_exc=RuntimeError("simulated sync audit insert failure"),
        )
        event.listen(self.connection, 'before_cursor_execute', hook_sync)
        try:
            with self.assertRaises(PublicationPersistenceError):
                publish_game_platform_config(gp1.id, actor_user_id=actor.id, session=caller_sync_db)
            self.assertFalse(caller_sync_db.get_transaction().is_active)
            caller_sync_db.rollback()
            self.assertEqual(caller_sync_db.get(GamePlatform, gp1.id).published_revision, expected_v1_rev)
        finally:
            event.remove(self.connection, 'before_cursor_execute', hook_sync)
            caller_sync_db.close()

        # Standalone DB flush failure during sync rolls back cleanly & closes Session.
        event.listen(self.connection, 'before_cursor_execute', hook_sync)
        try:
            closed_sessions.clear()
            with patch.object(Session, 'close', _spy_close):
                with self.assertRaises(PublicationPersistenceError):
                    publish_game_platform_config(gp1.id, actor_user_id=actor.id)
            self.assertGreaterEqual(len(closed_sessions), 1)
        finally:
            event.remove(self.connection, 'before_cursor_execute', hook_sync)

        check_sync_s = Session(bind=self.connection, join_transaction_mode='create_savepoint')
        try:
            gp_sync_check = check_sync_s.get(GamePlatform, gp1.id)
            self.assertEqual(gp_sync_check.published_revision, expected_v1_rev)
            self.assertEqual(gp_sync_check.current_config_version, 1)
        finally:
            check_sync_s.close()


class TestPublicationPostgreSQLConcurrency(unittest.TestCase):
    """PostgreSQL-only two-session concurrency & lock serialization verification."""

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

    def _setup_pg_catalogue_fixture(self):
        setup_s = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            suffix = uuid.uuid4().hex[:8]
            actor = User(
                email=f'pgpub_{suffix}@ggx.test',
                username=f'pgpub_{suffix}',
                password_hash='pbkdf2:sha256:600000$test$hash',
                first_name='PG',
                last_name='Pub',
            )
            setup_s.add(actor)
            game = create_game(f'PG Pub Game {suffix}', f'pg-pub-g-{suffix}', session=setup_s)
            plat = create_platform(f'PG Pub Plat {suffix}', f'pg-pub-p-{suffix}', session=setup_s)
            gp = create_game_platform(game.id, plat.id, session=setup_s)
            field = create_game_listing_field(
                game.id, f'region_{suffix}', 'Region', FieldType.SELECT, session=setup_s
            )
            opt = create_game_listing_field_option(
                field.id, 'na', 'North America', display_order=1, session=setup_s
            )
            opt2 = create_game_listing_field_option(
                field.id, 'eu', 'Europe', display_order=2, session=setup_s
            )
            fov = create_game_platform_field_override(
                gp.id, field.id, label_override='Platform Region', session=setup_s
            )
            oov = create_inherited_option_override(
                gp.id, opt.id, label_override='NA Override', session=setup_s
            )
            setup_s.commit()
            ids = {
                'actor_id': actor.id,
                'game_id': game.id,
                'plat_id': plat.id,
                'gp_id': gp.id,
                'field_id': field.id,
                'opt_id': opt.id,
                'opt2_id': opt2.id,
                'fov_id': fov.id,
                'oov_id': oov.id,
            }
        finally:
            setup_s.close()

        def _cleanup_pg():
            # Skip deleting append-only AuditLog / immutable GamePlatformConfigVersion
            # rows; disposable database ggx_cat_* is dropped after verification.
            cs = Session(bind=self._real_engine)
            try:
                gp_row = cs.get(GamePlatform, ids['gp_id'])
                if gp_row is not None and gp_row.current_config_version == 0:
                    cs.execute(delete(GamePlatformFieldOptionOverride).where(GamePlatformFieldOptionOverride.game_platform_id == ids['gp_id']))
                    cs.execute(delete(GamePlatformFieldOverride).where(GamePlatformFieldOverride.game_platform_id == ids['gp_id']))
                    cs.execute(delete(GameListingFieldOption).where(GameListingFieldOption.field_id == ids['field_id']))
                    cs.execute(delete(GameListingField).where(GameListingField.game_id == ids['game_id']))
                    cs.execute(delete(GamePlatform).where(GamePlatform.id == ids['gp_id']))
                    cs.execute(delete(Platform).where(Platform.id == ids['plat_id']))
                    cs.execute(delete(Game).where(Game.id == ids['game_id']))
                    cs.commit()
            finally:
                cs.close()

        self.addCleanup(_cleanup_pg)
        return ids

    def test_concurrent_dual_publication_serializes_cleanly_on_postgres(self):
        if self._real_engine is None:
            self.skipTest("PostgreSQL concurrency test requires disposable TEST_DATABASE_URL.")

        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        ids = self._setup_pg_catalogue_fixture()

        worker_started = threading.Event()
        worker_pid: list[int] = []
        worker_results: list[PublishGamePlatformConfigResult] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                worker_pid.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                worker_started.set()
                res = publish_game_platform_config(
                    ids['gp_id'],
                    actor_user_id=ids['actor_id'],
                    session=session_a,
                )
                session_a.commit()
                worker_results.append(res)
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)
            finally:
                session_a.close()

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            main_pid = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            res_b = publish_game_platform_config(
                ids['gp_id'],
                actor_user_id=ids['actor_id'],
                session=session_b,
            )
            self.assertTrue(res_b.version_created)

            thread = threading.Thread(target=_worker, daemon=True)
            thread.start()
            self.assertTrue(worker_started.wait(timeout=5.0))
            self._wait_until_blocked_by(main_pid, worker_pid[0])

            session_b.commit()
            thread.join(timeout=5.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(worker_errors, [])
            self.assertEqual(len(worker_results), 1)

            res_a = worker_results[0]
            self.assertTrue(res_a.published)
            self.assertFalse(res_a.version_created)
            self.assertTrue(res_a.unchanged)
            self.assertEqual(res_a.version_number, 1)
            self.assertEqual(res_a.config_version_id, res_b.config_version_id)
        finally:
            session_b.close()

        verify_s = Session(bind=self._real_engine)
        try:
            cnt = verify_s.execute(
                select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == ids['gp_id']
                )
            ).scalar_one()
            self.assertEqual(int(cnt), 1)
        finally:
            verify_s.close()

    def test_concurrent_parent_game_deactivation_rejects_publication_on_postgres(self):
        if self._real_engine is None:
            self.skipTest("PostgreSQL concurrency test requires disposable TEST_DATABASE_URL.")

        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        ids = self._setup_pg_catalogue_fixture()

        worker_loaded = threading.Event()
        release_worker = threading.Event()
        worker_pid: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                worker_pid.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                # Preload active parent Game/Platform/GP into Session A identity map.
                self.assertTrue(session_a.get(Game, ids['game_id']).is_active)
                self.assertTrue(session_a.get(Platform, ids['plat_id']).is_active)
                self.assertTrue(session_a.get(GamePlatform, ids['gp_id']).is_active)
                worker_loaded.set()
                self.assertTrue(release_worker.wait(timeout=5.0))

                publish_game_platform_config(
                    ids['gp_id'],
                    actor_user_id=ids['actor_id'],
                    session=session_a,
                )
                session_a.commit()
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)
            finally:
                session_a.close()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        self.assertTrue(worker_loaded.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            main_pid = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            set_game_active(ids['game_id'], False, session=session_b)
            release_worker.set()
            self._wait_until_blocked_by(main_pid, worker_pid[0])
            session_b.commit()
        finally:
            session_b.close()

        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], PublicationConflictError)

    def test_concurrent_parent_platform_deactivation_rejects_publication_on_postgres(self):
        if self._real_engine is None:
            self.skipTest("PostgreSQL concurrency test requires disposable TEST_DATABASE_URL.")

        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        ids = self._setup_pg_catalogue_fixture()

        worker_loaded = threading.Event()
        release_worker = threading.Event()
        worker_pid: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                worker_pid.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                self.assertTrue(session_a.get(Game, ids['game_id']).is_active)
                self.assertTrue(session_a.get(Platform, ids['plat_id']).is_active)
                self.assertTrue(session_a.get(GamePlatform, ids['gp_id']).is_active)
                worker_loaded.set()
                self.assertTrue(release_worker.wait(timeout=5.0))

                publish_game_platform_config(
                    ids['gp_id'],
                    actor_user_id=ids['actor_id'],
                    session=session_a,
                )
                session_a.commit()
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)
            finally:
                session_a.close()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        self.assertTrue(worker_loaded.wait(timeout=5.0))

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            main_pid = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            set_platform_active(ids['plat_id'], False, session=session_b)
            release_worker.set()
            self._wait_until_blocked_by(main_pid, worker_pid[0])
            session_b.commit()
        finally:
            session_b.close()

        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], PublicationConflictError)

    def test_concurrent_expected_draft_revision_stale_rejects_on_postgres(self):
        if self._real_engine is None:
            self.skipTest("PostgreSQL concurrency test requires disposable TEST_DATABASE_URL.")

        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        ids = self._setup_pg_catalogue_fixture()

        check_s = Session(bind=self._real_engine)
        try:
            stale_rev = int(check_s.get(GamePlatform, ids['gp_id']).draft_revision)
        finally:
            check_s.close()

        worker_ready = threading.Event()
        worker_pid: list[int] = []
        worker_errors: list[BaseException] = []

        def _worker():
            session_a = Session(bind=self._real_engine, expire_on_commit=False)
            try:
                worker_pid.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                worker_ready.set()
                publish_game_platform_config(
                    ids['gp_id'],
                    actor_user_id=ids['actor_id'],
                    expected_draft_revision=stale_rev,
                    session=session_a,
                )
                session_a.commit()
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)
            finally:
                session_a.close()

        session_b = Session(bind=self._real_engine, expire_on_commit=False)
        try:
            main_pid = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
            update_game_listing_field(ids['field_id'], help_text='Concurrent bump', session=session_b)
            expected_actual_rev = int(session_b.get(GamePlatform, ids['gp_id']).draft_revision)

            thread = threading.Thread(target=_worker, daemon=True)
            thread.start()
            self.assertTrue(worker_ready.wait(timeout=5.0))
            self._wait_until_blocked_by(main_pid, worker_pid[0])

            session_b.commit()
        finally:
            session_b.close()

        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(worker_errors), 1)
        self.assertIsInstance(worker_errors[0], PublicationRevisionMismatchError)
        self.assertEqual(worker_errors[0].expected_draft_revision, stale_rev)
        self.assertEqual(worker_errors[0].actual_draft_revision, expected_actual_rev)

    def test_concurrent_child_mutations_serialize_with_publication_on_postgres(self):
        if self._real_engine is None:
            self.skipTest("PostgreSQL concurrency test requires disposable TEST_DATABASE_URL.")

        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        ids = self._setup_pg_catalogue_fixture()

        scenarios = [
            ('field', lambda sb: update_game_listing_field(ids['field_id'], help_text='Conc Field Help', session=sb)),
            ('option', lambda sb: update_game_listing_field_option(ids['opt2_id'], option_label='Conc Opt2 Label', session=sb)),
            ('field_override', lambda sb: update_game_platform_field_override(ids['fov_id'], label_override='Conc Override Label', session=sb)),
            ('mode_a_option_override', lambda sb: update_inherited_option_override(ids['oov_id'], label_override='Conc Mode A Label', session=sb)),
            ('mode_b_platform_added_option', lambda sb: create_platform_added_option(ids['gp_id'], ids['field_id'], 'sea', 'Conc Mode B SEA', added_display_order=3, session=sb)),
        ]

        for idx, (label, mutate_fn) in enumerate(scenarios, start=1):
            with self.subTest(mutation=label):
                worker_ready = threading.Event()
                worker_pid: list[int] = []
                worker_results: list[PublishGamePlatformConfigResult] = []
                worker_errors: list[BaseException] = []

                def _worker():
                    session_a = Session(bind=self._real_engine, expire_on_commit=False)
                    try:
                        worker_pid.append(int(session_a.execute(text("SELECT pg_backend_pid();")).scalar_one()))
                        worker_ready.set()
                        res = publish_game_platform_config(
                            ids['gp_id'],
                            actor_user_id=ids['actor_id'],
                            session=session_a,
                        )
                        session_a.commit()
                        worker_results.append(res)
                    except BaseException as exc:  # noqa: BLE001
                        worker_errors.append(exc)
                    finally:
                        session_a.close()

                session_b = Session(bind=self._real_engine, expire_on_commit=False)
                try:
                    main_pid = int(session_b.execute(text("SELECT pg_backend_pid();")).scalar_one())
                    mutate_fn(session_b)
                    expected_rev_after_mutation = int(session_b.get(GamePlatform, ids['gp_id']).draft_revision)

                    thread = threading.Thread(target=_worker, daemon=True)
                    thread.start()
                    self.assertTrue(worker_ready.wait(timeout=5.0))
                    self._wait_until_blocked_by(main_pid, worker_pid[0])

                    session_b.commit()
                finally:
                    session_b.close()

                thread.join(timeout=5.0)
                self.assertFalse(thread.is_alive())
                self.assertEqual(worker_errors, [])
                self.assertEqual(len(worker_results), 1)

                pub_res = worker_results[0]
                self.assertEqual(pub_res.draft_revision, expected_rev_after_mutation)
                self.assertEqual(pub_res.published_revision, expected_rev_after_mutation)
                self.assertEqual(pub_res.version_number, idx)
                snap_field = pub_res.published_schema.schema_snapshot['fields'][0]
                if label == 'field':
                    self.assertEqual(snap_field['help_text'], 'Conc Field Help')
                elif label == 'option':
                    opt_labels = {o['option_value']: o['option_label'] for o in snap_field['options']}
                    self.assertEqual(opt_labels['eu'], 'Conc Opt2 Label')
                elif label == 'field_override':
                    self.assertEqual(snap_field['label'], 'Conc Override Label')
                elif label == 'mode_a_option_override':
                    opt_labels = {o['option_value']: o['option_label'] for o in snap_field['options']}
                    self.assertEqual(opt_labels['na'], 'Conc Mode A Label')
                elif label == 'mode_b_platform_added_option':
                    opt_labels = {o['option_value']: o['option_label'] for o in snap_field['options']}
                    self.assertEqual(opt_labels['sea'], 'Conc Mode B SEA')


if __name__ == '__main__':
    unittest.main()
