"""
Automated unit/integration tests for GGX Phase 2E Audit Logging model,
service layer, and migration definition.

Safety & Isolation:
- Requires `TEST_DATABASE_URL` pointing strictly to the migrated local
  PostgreSQL test database `ggx_test`.
- Refuses to run against `ggx_dev`, `DATABASE_URL`, SQLite, or an unmigrated schema.
- Never calls `db.drop_all()` or `db.create_all()`.
- Isolates each test inside an outer PostgreSQL transaction bound to a single
  connection with `join_transaction_mode='create_savepoint'`, rolling back cleanly
  after every test so triggers, constraints, and Alembic history remain intact.
"""
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import importlib.util
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import g
from sqlalchemy import delete, inspect, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app import create_app
from app.config import config_by_name
from app.extensions import db
from app.models.audit_log import AuditLog, AuditLogImmutabilityError
from app.models.user import AccountStatus, User
from app.services.audit_logging import (
    AuditLoggingValidationError,
    SensitiveAuditDataError,
    get_resource_audit_history,
    list_audit_logs,
    record_audit_event,
)

EXPECTED_AUDIT_MIGRATION_REVISION = 'd8b4e2a19f03'
ALLOWED_AUDIT_MIGRATION_REVISIONS = frozenset({'c7a1f3e9b402', 'd8b4e2a19f03'})


def _normalize_postgres_test_url(raw_url: str) -> str:
    if raw_url.startswith('postgres://'):
        return raw_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if raw_url.startswith('postgresql://') and not raw_url.startswith('postgresql+psycopg://'):
        return raw_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    return raw_url


def _resolve_verified_ggx_test_url() -> str:
    test_db_url = os.getenv('TEST_DATABASE_URL')
    dev_db_url = os.getenv('DATABASE_URL', '')

    if not test_db_url or not test_db_url.strip():
        raise RuntimeError(
            "SAFETY ERROR: TEST_DATABASE_URL must be set to run audit logging tests against ggx_test."
        )

    trimmed = test_db_url.strip()
    parsed = urlparse(trimmed)
    target_db = parsed.path.lstrip('/')
    if (
        'ggx_dev' in trimmed
        or (dev_db_url and trimmed == dev_db_url.strip())
        or not parsed.scheme.startswith('postgresql')
        or target_db != 'ggx_test'
    ):
        raise RuntimeError(
            "SAFETY ERROR: TEST_DATABASE_URL must point strictly to the dedicated "
            "PostgreSQL test database 'ggx_test' (not ggx_dev or SQLite)."
        )
    return _normalize_postgres_test_url(trimmed)


def _create_migrated_test_app():
    normalized_url = _resolve_verified_ggx_test_url()
    with patch.object(config_by_name['testing'], 'SQLALCHEMY_DATABASE_URI', normalized_url):
        app = create_app('testing')

    with app.app_context():
        real_engine = db.engine
        with real_engine.connect() as conn:
            current_db = conn.execute(text("SELECT current_database();")).scalar_one()
            if current_db != 'ggx_test':
                raise RuntimeError(
                    f"SAFETY ERROR: Active database is '{current_db}', expected 'ggx_test'."
                )
            existing_tables = set(
                conn.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = 'public';"
                    )
                ).scalars().all()
            )
            required_tables = {'users', 'roles', 'permissions', 'audit_logs', 'alembic_version'}
            missing = required_tables - existing_tables
            if missing:
                raise RuntimeError(
                    f"Migrated tables missing in ggx_test: {sorted(missing)}. "
                    "Apply Phase 2E migrations to ggx_test before running tests."
                )
            alembic_rev = conn.execute(text("SELECT version_num FROM alembic_version;")).scalar_one_or_none()
            if alembic_rev not in ALLOWED_AUDIT_MIGRATION_REVISIONS:
                raise RuntimeError(
                    f"ggx_test Alembic revision is '{alembic_rev}', expected one of "
                    f"{sorted(ALLOWED_AUDIT_MIGRATION_REVISIONS)}."
                )

    return app, real_engine


class TestAuditLogModelAndService(unittest.TestCase):
    """Covers AuditLog ORM behavior, immutability, service contracts, and retrieval."""

    app = None
    _real_engine = None

    @classmethod
    def setUpClass(cls):
        cls.app, cls._real_engine = _create_migrated_test_app()

    @classmethod
    def tearDownClass(cls):
        if cls.app is not None and cls._real_engine is not None:
            with cls.app.app_context():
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

    def _create_user(self, suffix: str = '1') -> User:
        unique = f"{suffix}_{uuid.uuid4().hex[:8]}"
        user = User(
            email=f'audituser_{unique}@example.com',
            username=f'audituser_{unique}',
            password_hash='scrypt:32768:8:1$testsalt$testhash',
            first_name='Audit',
            last_name='Tester',
            account_status=AccountStatus.ACTIVE,
        )
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                session.add(user)
                session.flush()
                session.refresh(user)
        return user

    def test_model_uuid_json_nullable_actor_and_fk_set_null(self):
        inspector = inspect(self._real_engine)
        cols = {col['name']: col for col in inspector.get_columns('audit_logs')}
        self.assertIn('metadata', cols)
        self.assertNotIn('updated_at', cols)
        self.assertEqual(str(cols['metadata']['type']).lower(), 'jsonb')

        user = self._create_user('fk')
        snapshot = record_audit_event(
            'user.profile_updated',
            actor_user_id=user.id,
            resource_type='user',
            resource_id=str(user.id),
            old_values={'username': 'old'},
            new_values={'username': 'new'},
            metadata={'changed_fields': ['username']},
        )
        self.assertIsInstance(snapshot.id, uuid.UUID)
        self.assertEqual(snapshot.actor_user_id, user.id)

        anon = record_audit_event(
            'auth.login_failed',
            actor_user_id=None,
            resource_type='user',
            resource_id=None,
            metadata={'reason': 'invalid_credentials'},
        )
        self.assertIsNone(anon.actor_user_id)

        with Session(bind=db.engine) as session:
            with session.begin():
                persisted_user = session.get(User, user.id)
                session.delete(persisted_user)

        with Session(bind=db.engine) as read_session:
            surviving = read_session.get(AuditLog, snapshot.id)
            self.assertIsNotNone(surviving)
            self.assertIsNone(surviving.actor_user_id)

    def test_required_action_validation(self):
        with self.assertRaises(ValueError):
            AuditLog(action='   ')
        with self.assertRaises(AuditLoggingValidationError):
            record_audit_event('   ')
        with self.assertRaises(AuditLoggingValidationError):
            record_audit_event('invalid_without_module')

    def test_append_only_orm_and_postgres_trigger_protections(self):
        record = record_audit_event('auth.logout', description='test immutability')

        with Session(bind=db.engine) as session:
            entry = session.get(AuditLog, record.id)
            entry.description = 'tampered'
            with self.assertRaises(AuditLogImmutabilityError):
                session.flush()
            session.rollback()

        with Session(bind=db.engine) as session:
            entry = session.get(AuditLog, record.id)
            session.delete(entry)
            with self.assertRaises(AuditLogImmutabilityError):
                session.flush()
            session.rollback()

        with Session(bind=db.engine) as session:
            with self.assertRaises(AuditLogImmutabilityError):
                session.execute(
                    update(AuditLog)
                    .where(AuditLog.id == record.id)
                    .values(description='bulk tampered')
                )
            with self.assertRaises(AuditLogImmutabilityError):
                session.execute(
                    delete(AuditLog).where(AuditLog.id == record.id)
                )

        # Direct SQL UPDATE/DELETE must be rejected by PostgreSQL trigger trg_audit_logs_prevent_mutation
        with self.assertRaises(ProgrammingError) as update_ctx:
            with Session(bind=db.engine) as session:
                with session.begin():
                    session.execute(
                        text("UPDATE audit_logs SET description = 'sql tampered' WHERE id = :id"),
                        {'id': record.id},
                    )
        self.assertIn('append-only', str(update_ctx.exception).lower())

        with self.assertRaises(ProgrammingError) as delete_ctx:
            with Session(bind=db.engine) as session:
                with session.begin():
                    session.execute(
                        text("DELETE FROM audit_logs WHERE id = :id"),
                        {'id': record.id},
                    )
        self.assertIn('append-only', str(delete_ctx.exception).lower())

    def test_caller_owned_session_and_rollback_atomicity(self):
        user = self._create_user('tx')
        baseline_total = list_audit_logs().total

        with Session(bind=db.engine, expire_on_commit=False) as session:
            with self.assertRaises(RuntimeError):
                with session.begin():
                    record_audit_event(
                        'user.profile_updated',
                        actor_user_id=user.id,
                        resource_type='user',
                        resource_id=str(user.id),
                        session=session,
                    )
                    raise RuntimeError("Force rollback")

        results = list_audit_logs()
        self.assertEqual(results.total, baseline_total)

        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                snap = record_audit_event(
                    'user.profile_updated',
                    actor_user_id=user.id,
                    resource_type='user',
                    resource_id=str(user.id),
                    session=session,
                )
                in_tx = session.get(AuditLog, snap.id)
                self.assertIsNotNone(in_tx)

        after_commit = list_audit_logs()
        self.assertEqual(after_commit.total, baseline_total + 1)

    def test_sensitive_key_rejection_including_nested(self):
        bad_payloads = [
            {'password': 'secret'},
            {'passwordHash': 'scrypt:...'},
            {'PASSWORDHASH': 'scrypt:...'},
            {'PasswordHash': 'scrypt:...'},
            {'nested': {'current_password': 'old'}},
            {'items': [{'new-password': 'new'}]},
            {'Access Token': 'jwt'},
            {'meta': {'refresh_token': 'jwt'}},
            {'auth': {'reset_token': 'rst'}},
            {'verify': {'verification_token': 'vrf'}},
            {'hdr': {'bearer_token': 'brr'}},
            {'raw': {'raw_token': 'abc'}},
            {'hash': {'token_hash': 'def'}},
            {'cfg': {'secret': 'xyz'}},
            {'oauth': {'client_secret': 'cs'}},
            {'keys': {'api_key': 'ak', 'private_key': 'pk'}},
            {'headers': {'Authorization': 'Bearer 123'}},
            {'hdr2': {'authorization_header': 'Bearer 123'}},
            {'cookies': {'cookie': 'abc'}},
            {'jwt_val': {'jwt': 'x', 'jti': 'y'}},
            {'plain': {'token': 'raw'}},
        ]
        for bad in bad_payloads:
            with self.subTest(bad=bad):
                with self.assertRaises(SensitiveAuditDataError):
                    record_audit_event('auth.login_failed', metadata=bad)

    def test_request_metadata_extraction_and_sanitization(self):
        long_ua = 'Agent\tInjected/' + ('x' * 700)
        with self.app.test_request_context(
            '/api/auth/login',
            headers={
                'User-Agent': long_ua,
                'X-Forwarded-For': '203.0.113.99',
                'X-Request-ID': 'untrusted-client-id',
            },
            environ_base={'REMOTE_ADDR': '192.0.2.10'},
        ):
            self.app.preprocess_request()
            expected_req_id = g.request_id
            snap = record_audit_event('auth.login_failed')

        self.assertEqual(snap.ip_address, '192.0.2.10')
        self.assertEqual(snap.request_id, expected_req_id)
        self.assertNotEqual(snap.request_id, 'untrusted-client-id')
        self.assertNotIn('\t', snap.user_agent)
        self.assertEqual(len(snap.user_agent), 512)

    def test_filtering_pagination_date_validation_and_resource_history(self):
        u1 = self._create_user('f1')
        u2 = self._create_user('f2')
        now = datetime.now(timezone.utc)
        resource_ref = f"LST-{uuid.uuid4().hex[:8]}"

        r1 = record_audit_event(
            'user.profile_updated',
            actor_user_id=u1.id,
            resource_type='user',
            resource_id=str(u1.id),
        )
        r2 = record_audit_event(
            'auth.login_succeeded',
            actor_user_id=u2.id,
            resource_type='user',
            resource_id=str(u2.id),
        )
        r3 = record_audit_event(
            'listing.moderated',
            actor_user_id=u2.id,
            resource_type='listing',
            resource_id=resource_ref,
        )

        # Immutable snapshot guard
        with self.assertRaises(FrozenInstanceError):
            r1.action = 'tamper'  # type: ignore[misc]

        # Records inserted within the same PostgreSQL outer transaction share
        # transaction_timestamp() (`now()`), exercising deterministic
        # `(created_at DESC, id DESC)` tie-breaking across pages.
        self.assertEqual(r2.created_at, r3.created_at)
        expected_u2_order = sorted(
            (r2, r3),
            key=lambda rec: (rec.created_at, rec.id),
            reverse=True,
        )
        self.assertGreater(expected_u2_order[0].id, expected_u2_order[1].id)

        actor_filtered = list_audit_logs(actor_user_id=u2.id)
        self.assertEqual(actor_filtered.total, 2)
        self.assertEqual(
            [item.id for item in actor_filtered.items],
            [rec.id for rec in expected_u2_order],
        )

        action_filtered = list_audit_logs(
            actor_user_id=u2.id,
            action='auth.login_succeeded',
        )
        self.assertEqual(action_filtered.total, 1)
        self.assertEqual(action_filtered.items[0].id, r2.id)

        history = get_resource_audit_history('listing', resource_ref)
        self.assertEqual(history.total, 1)
        self.assertEqual(history.items[0].id, r3.id)

        paged_p1 = list_audit_logs(actor_user_id=u2.id, page=1, per_page=1)
        self.assertEqual(paged_p1.total, 2)
        self.assertEqual(paged_p1.total_pages, 2)
        self.assertEqual(len(paged_p1.items), 1)
        self.assertEqual(paged_p1.items[0].id, expected_u2_order[0].id)

        paged_p2 = list_audit_logs(actor_user_id=u2.id, page=2, per_page=1)
        self.assertEqual(paged_p2.total, 2)
        self.assertEqual(paged_p2.total_pages, 2)
        self.assertEqual(len(paged_p2.items), 1)
        self.assertEqual(paged_p2.items[0].id, expected_u2_order[1].id)
        self.assertNotEqual(paged_p1.items[0].id, paged_p2.items[0].id)
        self.assertEqual(
            {paged_p1.items[0].id, paged_p2.items[0].id},
            {r2.id, r3.id},
        )

        with self.assertRaises(AuditLoggingValidationError):
            list_audit_logs(
                created_from=now + timedelta(hours=1),
                created_to=now,
            )
        with self.assertRaises(AuditLoggingValidationError):
            list_audit_logs(created_from=datetime.utcnow())

    def test_migration_revision_and_postgres_trigger_definition(self):
        migration_path = os.path.abspath(
            os.path.join(
                os.path.dirname(__file__),
                '..',
                'migrations',
                'versions',
                'c7a1f3e9b402_add_audit_logs_table.py',
            )
        )
        spec = importlib.util.spec_from_file_location('audit_migration', migration_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        self.assertEqual(module.revision, 'c7a1f3e9b402')
        self.assertEqual(module.down_revision, 'b19e437d37ac')
        self.assertIn('prevent_audit_logs_mutation', module._IMMUTABILITY_FUNCTION_SQL)
        self.assertIn('BEFORE UPDATE OR DELETE ON audit_logs', module._IMMUTABILITY_TRIGGER_SQL)


if __name__ == '__main__':
    unittest.main()
