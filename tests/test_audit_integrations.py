"""
Automated integration tests for GGX Phase 2E Audit Logging HTTP endpoint and
User Management / Authentication event integrations.

Safety & Isolation:
- Requires `TEST_DATABASE_URL` pointing strictly to the migrated local
  PostgreSQL test database `ggx_test`.
- Refuses to run against `ggx_dev`, `DATABASE_URL`, SQLite, or an unmigrated schema.
- Never calls `db.drop_all()`, `db.create_all()`, or global seeders.
- Isolates each test inside an outer PostgreSQL transaction bound to a single
  connection with `join_transaction_mode='create_savepoint'`, reusing existing
  seeded RBAC records (creating missing ones only within the rolled-back test
  transaction if unseeded).
"""
from datetime import datetime, timedelta, timezone
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import g
from flask_jwt_extended import decode_token
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import create_app
from app.config import config_by_name
from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role, SystemRole
from app.models.role_permission import RolePermission
from app.models.user import AccountStatus, User
from app.models.user_action_token import UserActionTokenPurpose
from app.models.user_role import UserRole
from app.seed import INITIAL_PERMISSIONS, INITIAL_SYSTEM_ROLES, ROLE_PERMISSION_MATRIX
from app.services.audit_logging import AuditLoggingPersistenceError, list_audit_logs
from app.services.authentication.action_token_service import issue_action_token
from app.services.authentication.authentication_service import (
    InvalidCredentialsError,
    change_password,
    confirm_password_reset,
    login_user,
    logout_all_sessions,
    logout_user,
    request_password_reset,
)
from app.services.authentication.password_service import hash_password
from app.services.authentication.token_service import create_access_token_for_user
from app.services.user_management import (
    UserManagementPersistenceError,
    deactivate_user_account,
    reactivate_user_account,
    suspend_user_account,
    update_own_profile,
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
            "SAFETY ERROR: TEST_DATABASE_URL must be set to run audit integration tests against ggx_test."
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


def _setup_migrated_test_app():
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
            required_tables = {
                'users',
                'roles',
                'permissions',
                'user_roles',
                'role_permissions',
                'token_blocklist',
                'user_action_tokens',
                'audit_logs',
                'alembic_version',
            }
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

    @app.teardown_request
    def _clear_shared_context_request_state(_exception=None):
        for key in [k for k in g if k.startswith('_jwt_') or k == 'request_id']:
            g.pop(key, None)
        db.session.expire_all()

    return app, real_engine


def _resolve_or_prepare_test_rbac(session: Session) -> dict[str, Role]:
    """
    Reuse existing seeded RBAC records in `ggx_test` when present. Only create
    missing foundational entries inside the rolled-back test transaction if the
    database has not yet been seeded.
    """
    roles_by_name: dict[str, Role] = {}
    for spec in INITIAL_SYSTEM_ROLES:
        role_name = spec['name']
        existing_role = session.execute(
            select(Role).where(func.lower(Role.name) == role_name.lower())
        ).scalar_one_or_none()
        if existing_role is None:
            existing_role = Role(
                name=role_name,
                description=spec['description'],
                is_system=spec['is_system'],
            )
            session.add(existing_role)
            session.flush()
        roles_by_name[role_name] = existing_role

    perms_by_name: dict[str, Permission] = {}
    for spec in INITIAL_PERMISSIONS:
        perm_name = spec['name']
        existing_perm = session.execute(
            select(Permission).where(func.lower(Permission._name) == perm_name.lower())
        ).scalar_one_or_none()
        if existing_perm is None:
            existing_perm = Permission(
                name=perm_name,
                description=spec['description'],
            )
            session.add(existing_perm)
            session.flush()
        perms_by_name[perm_name] = existing_perm

    for role_name, perm_names in ROLE_PERMISSION_MATRIX.items():
        role = roles_by_name[role_name]
        existing_perm_ids = set(
            session.execute(
                select(RolePermission.permission_id).where(RolePermission.role_id == role.id)
            ).scalars().all()
        )
        for perm_name in perm_names:
            perm = perms_by_name[perm_name]
            if perm.id not in existing_perm_ids:
                session.add(RolePermission(role_id=role.id, permission_id=perm.id))
                existing_perm_ids.add(perm.id)
    session.flush()
    return roles_by_name


class TestAuditRouteAndIntegrations(unittest.TestCase):
    """Covers /api/audit-logs, User Management audit events, and Auth audit events."""

    app = None
    _real_engine = None

    @classmethod
    def setUpClass(cls):
        cls.app, cls._real_engine = _setup_migrated_test_app()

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

        with Session(bind=db.engine, expire_on_commit=False) as rbac_session:
            with rbac_session.begin():
                self.roles = _resolve_or_prepare_test_rbac(rbac_session)

        self.client = self.app.test_client()

    def _create_user_with_role(
        self,
        username_prefix: str,
        role_name: str,
        *,
        password: str = 'StrongPass123!',
        verified: bool = True,
        account_status: str = AccountStatus.ACTIVE,
    ) -> User:
        unique_name = f"{username_prefix}_{uuid.uuid4().hex[:8]}"
        user = User(
            email=f'{unique_name}@example.com',
            username=unique_name,
            password_hash=hash_password(password),
            first_name='Test',
            last_name='User',
            account_status=account_status,
            email_verified_at=datetime.now(timezone.utc) if verified else None,
        )
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                session.add(user)
                session.flush()
                session.add(UserRole(user_id=user.id, role_id=self.roles[role_name].id))
                session.flush()
                session.refresh(user)
        return user

    def test_audit_logs_route_rbac_filters_and_serialization(self):
        buyer = self._create_user_with_role('buyer1', SystemRole.BUYER)
        seller = self._create_user_with_role('seller1', SystemRole.SELLER)
        staff = self._create_user_with_role('staff1', SystemRole.OPERATIONS_STAFF)
        admin = self._create_user_with_role('admin1', SystemRole.SUPER_ADMIN)

        buyer_token = create_access_token_for_user(buyer)
        seller_token = create_access_token_for_user(seller)
        staff_token = create_access_token_for_user(staff)
        admin_token = create_access_token_for_user(admin)

        self.assertEqual(self.client.get('/api/audit-logs').status_code, 401)
        self.assertEqual(
            self.client.get(
                '/api/audit-logs',
                headers={'Authorization': f'Bearer {buyer_token}'},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(
                '/api/audit-logs',
                headers={'Authorization': f'Bearer {seller_token}'},
            ).status_code,
            403,
        )

        # Generate an authentic audited action via HTTP PATCH /api/users/me
        patch_resp = self.client.patch(
            '/api/users/me',
            json={'first_name': 'Updated'},
            headers={
                'Authorization': f'Bearer {buyer_token}',
                'X-Request-ID': 'spoofed-client-req-id',
            },
        )
        self.assertEqual(patch_resp.status_code, 200)

        for token in (staff_token, admin_token):
            resp = self.client.get(
                f'/api/audit-logs?action=user.profile_updated&actor_user_id={buyer.id}',
                headers={'Authorization': f'Bearer {token}'},
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.get_json()
            self.assertEqual(body['status'], 'success')
            self.assertEqual(len(body['data']['audit_logs']), 1)
            entry = body['data']['audit_logs'][0]
            self.assertEqual(entry['action'], 'user.profile_updated')
            self.assertIsNotNone(entry['request_id'])
            self.assertNotEqual(entry['request_id'], 'spoofed-client-req-id')
            self.assertEqual(body['data']['pagination']['total'], 1)

        bad_uuid = self.client.get(
            '/api/audit-logs?actor_user_id=not-a-uuid',
            headers={'Authorization': f'Bearer {staff_token}'},
        )
        self.assertEqual(bad_uuid.status_code, 400)

        now = datetime.now(timezone.utc)
        bad_range = self.client.get(
            f'/api/audit-logs?created_from={(now + timedelta(hours=1)).isoformat()}&created_to={now.isoformat()}',
            headers={'Authorization': f'Bearer {staff_token}'},
        )
        self.assertEqual(bad_range.status_code, 400)

    def test_user_management_profile_and_status_auditing_and_atomicity(self):
        buyer = self._create_user_with_role('buyer2', SystemRole.BUYER)
        staff = self._create_user_with_role('staff2', SystemRole.OPERATIONS_STAFF)

        # Unchanged profile creates no event
        update_own_profile(buyer.id, first_name='Test')
        self.assertEqual(
            list_audit_logs(actor_user_id=buyer.id, action='user.profile_updated').total,
            0,
        )

        # Changed field records only diff
        update_own_profile(buyer.id, first_name='Test', last_name='Renamed')
        updated_logs = list_audit_logs(actor_user_id=buyer.id, action='user.profile_updated')
        self.assertEqual(updated_logs.total, 1)
        self.assertEqual(updated_logs.items[0].old_values, {'last_name': 'User'})
        self.assertEqual(updated_logs.items[0].new_values, {'last_name': 'Renamed'})
        self.assertEqual(updated_logs.items[0].actor_user_id, buyer.id)
        self.assertEqual(updated_logs.items[0].resource_type, 'user')
        self.assertEqual(updated_logs.items[0].resource_id, str(buyer.id))

        # Status transitions with admin actor attribution
        suspend_user_account(buyer.id, actor_user_id=staff.id)
        deactivate_user_account(buyer.id, actor_user_id=staff.id)
        reactivate_user_account(buyer.id, actor_user_id=staff.id)

        susp = list_audit_logs(
            actor_user_id=staff.id,
            action='user.account_suspended',
            resource_id=str(buyer.id),
        ).items[0]
        self.assertEqual(susp.actor_user_id, staff.id)
        self.assertEqual(susp.resource_id, str(buyer.id))
        self.assertEqual(susp.old_values, {'account_status': 'active'})
        self.assertEqual(susp.new_values, {'account_status': 'suspended'})
        self.assertEqual(susp.metadata, {'sessions_invalidated': True})

        deact = list_audit_logs(
            actor_user_id=staff.id,
            action='user.account_deactivated',
            resource_id=str(buyer.id),
        ).items[0]
        self.assertEqual(deact.metadata, {'sessions_invalidated': False})

        react = list_audit_logs(
            actor_user_id=staff.id,
            action='user.account_reactivated',
            resource_id=str(buyer.id),
        ).items[0]
        self.assertEqual(react.actor_user_id, staff.id)
        self.assertEqual(react.metadata, {'sessions_invalidated': False})

        # Audit failure rolls back status mutation
        with patch(
            'app.services.user_management.user_management_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError('forced audit failure'),
        ):
            with self.assertRaises(UserManagementPersistenceError):
                suspend_user_account(buyer.id, actor_user_id=staff.id)

        with Session(bind=db.engine) as check_session:
            fresh_buyer = check_session.get(User, buyer.id)
            self.assertEqual(fresh_buyer.account_status, AccountStatus.ACTIVE)

    def test_authentication_lifecycle_auditing_and_privacy(self):
        user = self._create_user_with_role('authuser', SystemRole.BUYER, password='Password123!')

        # Login succeeded
        login_res = login_user(user.email, 'Password123!')
        succeeded = list_audit_logs(actor_user_id=user.id, action='auth.login_succeeded')
        self.assertEqual(succeeded.total, 1)
        self.assertEqual(succeeded.items[0].actor_user_id, user.id)
        self.assertEqual(succeeded.items[0].resource_id, str(user.id))

        # Login failed (privacy preserved, and audit failure does not mask InvalidCredentialsError)
        failed_baseline = list_audit_logs(action='auth.login_failed').total
        with self.assertRaises(InvalidCredentialsError):
            login_user(user.email, 'WrongPassword!')
        failed = list_audit_logs(action='auth.login_failed')
        self.assertEqual(failed.total, failed_baseline + 1)
        self.assertIsNone(failed.items[0].actor_user_id)
        self.assertIsNone(failed.items[0].resource_id)
        self.assertEqual(failed.items[0].metadata, {'reason': 'invalid_credentials'})

        with patch(
            'app.services.authentication.authentication_service.record_audit_event',
            side_effect=AuditLoggingPersistenceError('audit db down'),
        ):
            with self.assertRaises(InvalidCredentialsError):
                login_user(user.email, 'WrongPassword!')

        # Single-token logout (no JTI/token stored)
        access_claims = decode_token(login_res.access_token)
        logout_user(
            user_id=user.id,
            jti=access_claims['jti'],
            token_type='access',
            expires_at=access_claims['exp'],
        )
        single_logout = list_audit_logs(action='auth.logout', actor_user_id=user.id)
        self.assertEqual(single_logout.total, 1)
        self.assertEqual(
            single_logout.items[0].metadata,
            {'token_type': 'access', 'scope': 'single_token'},
        )
        self.assertNotIn('jti', single_logout.items[0].metadata)

        # Logout all sessions
        logout_all_sessions(user.id)
        all_logouts = list_audit_logs(action='auth.logout', actor_user_id=user.id)
        self.assertEqual(all_logouts.total, 2)

        # Password change
        change_password(user.id, 'Password123!', 'NewPassword123!')
        pw_changed = list_audit_logs(actor_user_id=user.id, action='auth.password_changed')
        self.assertEqual(pw_changed.total, 1)
        self.assertEqual(pw_changed.items[0].actor_user_id, user.id)
        self.assertIsNone(pw_changed.items[0].old_values)
        self.assertIsNone(pw_changed.items[0].new_values)

        # Password recovery request (non-enumerating, no metadata/delivery_status)
        recovery_baseline = list_audit_logs(action='auth.password_recovery_requested').total
        request_password_reset(f'nonexistent_{uuid.uuid4().hex[:8]}@example.com')
        req_logs = list_audit_logs(action='auth.password_recovery_requested')
        self.assertEqual(req_logs.total, recovery_baseline + 1)
        self.assertIsNone(req_logs.items[0].actor_user_id)
        self.assertIsNone(req_logs.items[0].resource_id)
        self.assertIsNone(req_logs.items[0].metadata)

        # Password recovery completed
        with Session(bind=db.engine, expire_on_commit=False) as token_session:
            with token_session.begin():
                generated = issue_action_token(
                    user.id,
                    UserActionTokenPurpose.PASSWORD_RESET,
                    timedelta(minutes=30),
                    session=token_session,
                )
        confirm_password_reset(generated.raw_token, 'RecoveredPass123!')
        rec_done = list_audit_logs(
            actor_user_id=user.id,
            action='auth.password_recovery_completed',
        )
        self.assertEqual(rec_done.total, 1)
        self.assertEqual(rec_done.items[0].actor_user_id, user.id)
        self.assertEqual(rec_done.items[0].resource_id, str(user.id))


if __name__ == '__main__':
    unittest.main()
