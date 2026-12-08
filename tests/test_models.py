"""
Permanent automated test suite for GGX Identity & Access models.

Covers all five models:
- User
- Role
- Permission
- UserRole
- RolePermission
along with their relational graph and constraint integrity.
"""
import os
import sys
import unittest
from urllib.parse import urlparse
import uuid

# Ensure ggx_backend is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import inspect, text, event
from sqlalchemy.exc import IntegrityError
from app.extensions import db
from app.models.user import User, AccountStatus
from app.models.role import Role, SystemRole
from app.models.permission import Permission
from app.models.user_role import UserRole
from app.models.role_permission import RolePermission


_PROTECTED_DB_NAMES = frozenset({'ggx_dev', 'ggx_test', 'postgres', 'template0', 'template1'})
_ALLOWED_DISPOSABLE_PREFIXES = ('ggx_models_', 'ggx_disposable_', 'ggx_cat_')


def _normalize_postgres_url(raw_url: str) -> str:
    if raw_url.startswith('postgres://'):
        return raw_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if raw_url.startswith('postgresql://') and not raw_url.startswith('postgresql+psycopg://'):
        return raw_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    return raw_url


def _is_approved_disposable_db(db_name: str) -> bool:
    return (
        bool(db_name)
        and db_name not in _PROTECTED_DB_NAMES
        and 'prod' not in db_name.lower()
        and any(db_name.startswith(prefix) for prefix in _ALLOWED_DISPOSABLE_PREFIXES)
    )


class BaseModelTestCase(unittest.TestCase):
    """
    Base test case establishing application context and database connection.
    Supports running on an isolated in-memory SQLite database or an explicitly
    approved disposable PostgreSQL test database.
    Never executes destructive schema operations against ggx_dev, ggx_test, or production databases.
    """
    app = None
    is_postgresql = False
    _disposable_pg_db = None

    @classmethod
    def _assert_safe_disposable_pg(cls):
        active_db = db.session.execute(text("SELECT current_database();")).scalar_one()
        if (
            active_db in _PROTECTED_DB_NAMES
            or active_db != cls._disposable_pg_db
            or not _is_approved_disposable_db(active_db)
        ):
            raise RuntimeError(
                f"SAFETY ERROR: Refusing destructive schema operation against protected/unapproved database '{active_db}'."
            )

    @classmethod
    def setUpClass(cls):
        test_db_url = os.getenv('TEST_DATABASE_URL')
        dev_db_url = os.getenv('DATABASE_URL', '')

        # Safety Guard: Never allow ggx_dev, persistent ggx_test, or non-disposable DBs
        if test_db_url and test_db_url.strip():
            trimmed = test_db_url.strip()
            parsed = urlparse(trimmed)
            target_db = parsed.path.lstrip('/')
            if (
                'ggx_dev' in trimmed
                or 'ggx_test' in trimmed
                or (dev_db_url and trimmed == dev_db_url.strip())
                or not parsed.scheme.startswith('postgresql')
                or not _is_approved_disposable_db(target_db)
            ):
                raise RuntimeError(
                    "SAFETY ERROR: test_models.py performs create_all/drop_all and must only run against "
                    "SQLite ':memory:' (unset TEST_DATABASE_URL) or an explicitly approved disposable PostgreSQL "
                    "database ('ggx_models_*', 'ggx_disposable_*', or 'ggx_cat_*'), never ggx_dev or ggx_test."
                )
            cls.is_postgresql = True
            cls._disposable_pg_db = target_db
            db_uri = _normalize_postgres_url(trimmed)
        else:
            cls.is_postgresql = False
            cls._disposable_pg_db = None
            db_uri = 'sqlite:///:memory:'

        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = db_uri
        app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
        app.config['TESTING'] = True
        db.init_app(app)

        with app.app_context():
            # If SQLite, enable foreign keys and register split_part
            if not cls.is_postgresql:
                @event.listens_for(db.engine, "connect")
                def setup_sqlite_connection(dbapi_connection, connection_record):
                    cursor = dbapi_connection.cursor()
                    cursor.execute("PRAGMA foreign_keys=ON")
                    cursor.close()

                    def split_part(string, delimiter, index):
                        if string is None:
                            return None
                        parts = string.split(delimiter)
                        idx = int(index) - 1
                        if 0 <= idx < len(parts):
                            return parts[idx]
                        return ""
                    dbapi_connection.create_function("split_part", 3, split_part)
            else:
                cls._assert_safe_disposable_pg()

            db.create_all()

        cls.app = app

    @classmethod
    def tearDownClass(cls):
        if cls.app:
            with cls.app.app_context():
                db.session.remove()
                # Safe teardown: only drop tables on SQLite or verified disposable PostgreSQL DB
                if cls.is_postgresql:
                    cls._assert_safe_disposable_pg()
                db.drop_all()
                db.engine.dispose()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.rollback()
        # Clean rows between test executions
        for table in reversed(db.metadata.sorted_tables):
            db.session.execute(table.delete())
        db.session.commit()
        self.ctx.pop()


class UserModelTests(BaseModelTestCase):
    """Unit and integrity tests for the User model."""

    def test_user_creation_and_uuid_generation(self):
        """1. User creation and UUID generation."""
        user = User(
            email='gamer@ggx.test',
            username='GamerOne',
            password_hash='hashed_sec_pw',
            first_name='Gamer',
            last_name='One'
        )
        db.session.add(user)
        db.session.commit()

        self.assertIsInstance(user.id, uuid.UUID)
        self.assertEqual(user.email, 'gamer@ggx.test')
        self.assertEqual(user.username, 'GamerOne')

    def test_default_account_status(self):
        """2. Default account status."""
        user = User(
            email='active_user@ggx.test',
            username='ActiveUser',
            password_hash='pw',
            first_name='Active',
            last_name='User'
        )
        db.session.add(user)
        db.session.commit()

        self.assertEqual(user.account_status, AccountStatus.ACTIVE)
        self.assertIn(AccountStatus.ACTIVE, AccountStatus.ALL)
        self.assertIn(AccountStatus.SUSPENDED, AccountStatus.ALL)
        self.assertIn(AccountStatus.DEACTIVATED, AccountStatus.ALL)

        # Invalid account status raises ValueError
        with self.assertRaises(ValueError):
            user.account_status = 'banned'

    def test_email_and_username_normalization(self):
        """3. Email and username normalization."""
        user = User(
            email='  GAMER_CAPS@GGX.TEST  ',
            username='  GamerCapitalized  ',
            password_hash='pw',
            first_name='A',
            last_name='B'
        )
        # Email: stripped and lowercased
        self.assertEqual(user.email, 'gamer_caps@ggx.test')
        # Username: stripped, original capitalization preserved
        self.assertEqual(user.username, 'GamerCapitalized')

        # Empty email or username rejected
        with self.assertRaises(ValueError):
            User(email='', username='ValidUname', password_hash='pw', first_name='A', last_name='B')
        with self.assertRaises(ValueError):
            User(email='valid@ggx.test', username='', password_hash='pw', first_name='A', last_name='B')
        with self.assertRaises(TypeError):
            User(email=123, username='ValidUname', password_hash='pw', first_name='A', last_name='B')
        with self.assertRaises(TypeError):
            User(email='valid@ggx.test', username=123, password_hash='pw', first_name='A', last_name='B')

    def test_case_insensitive_email_uniqueness(self):
        """4. Case-insensitive email uniqueness."""
        u1 = User(
            email='unique_email@ggx.test',
            username='UserA',
            password_hash='pw',
            first_name='A',
            last_name='B'
        )
        db.session.add(u1)
        db.session.commit()

        u2 = User(
            email='UNIQUE_EMAIL@GGX.TEST',
            username='UserB',
            password_hash='pw',
            first_name='C',
            last_name='D'
        )
        db.session.add(u2)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_case_insensitive_username_uniqueness(self):
        """5. Case-insensitive username uniqueness."""
        u1 = User(
            email='user1@ggx.test',
            username='UniqueGamer',
            password_hash='pw',
            first_name='A',
            last_name='B'
        )
        db.session.add(u1)
        db.session.commit()

        u2 = User(
            email='user2@ggx.test',
            username='uniquegamer',
            password_hash='pw',
            first_name='C',
            last_name='D'
        )
        db.session.add(u2)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_account_status_check_constraint(self):
        """6. Account status check constraint at database level."""
        if not self.is_postgresql:
            self.skipTest(
                "PostgreSQL-specific constraint test requires dedicated PostgreSQL test database (TEST_DATABASE_URL)."
            )
        u_id = uuid.uuid4()
        with self.assertRaises(IntegrityError):
            db.session.execute(
                text(
                    "INSERT INTO users (id, email, username, password_hash, first_name, last_name, account_status) "
                    "VALUES (:id, 'chk_status@ggx.test', 'ChkStatus', 'pw', 'F', 'L', 'invalid_status')"
                ),
                {'id': u_id}
            )
            db.session.commit()
        db.session.rollback()

    def test_empty_email_and_username_database_constraints(self):
        """7. Empty email and username database constraints."""
        if not self.is_postgresql:
            self.skipTest(
                "PostgreSQL-specific constraint test requires dedicated PostgreSQL test database (TEST_DATABASE_URL)."
            )
        # Empty / whitespace email
        with self.assertRaises(IntegrityError):
            db.session.execute(
                text(
                    "INSERT INTO users (id, email, username, password_hash, first_name, last_name) "
                    "VALUES (:id, '   ', 'ValidU', 'pw', 'F', 'L')"
                ),
                {'id': uuid.uuid4()}
            )
            db.session.commit()
        db.session.rollback()

        # Empty / whitespace username
        with self.assertRaises(IntegrityError):
            db.session.execute(
                text(
                    "INSERT INTO users (id, email, username, password_hash, first_name, last_name) "
                    "VALUES (:id, 'valid@ggx.test', '   ', 'pw', 'F', 'L')"
                ),
                {'id': uuid.uuid4()}
            )
            db.session.commit()
        db.session.rollback()

    def test_timestamp_defaults(self):
        """8. Timestamp defaults."""
        user = User(
            email='ts_user@ggx.test',
            username='TsUser',
            password_hash='pw',
            first_name='T',
            last_name='S'
        )
        db.session.add(user)
        db.session.commit()

        self.assertIsNotNone(user.created_at)
        self.assertIsNotNone(user.updated_at)


class RoleModelTests(BaseModelTestCase):
    """Unit and integrity tests for the Role model."""

    def test_role_creation_and_uuid_generation(self):
        """1. Role creation and UUID generation."""
        role = Role(name='buyer', description='Marketplace buyer role')
        db.session.add(role)
        db.session.commit()

        self.assertIsInstance(role.id, uuid.UUID)
        self.assertEqual(role.name, 'buyer')
        self.assertEqual(role.description, 'Marketplace buyer role')

    def test_default_is_system_false(self):
        """2. Default is_system=False and no is_active field."""
        role = Role(name='seller')
        db.session.add(role)
        db.session.commit()

        self.assertFalse(role.is_system)
        # Confirm is_active field does not exist
        self.assertFalse(hasattr(role, 'is_active'))

    def test_system_role_constants(self):
        """3. System role constants."""
        self.assertEqual(SystemRole.BUYER, 'buyer')
        self.assertEqual(SystemRole.SELLER, 'seller')
        self.assertEqual(SystemRole.OPERATIONS_STAFF, 'operations_staff')
        self.assertEqual(SystemRole.SUPER_ADMIN, 'super_admin')
        self.assertEqual(
            SystemRole.ALL,
            ('buyer', 'seller', 'operations_staff', 'super_admin')
        )

    def test_name_normalization_and_snake_case_validation(self):
        """4. Name normalization and snake_case validation."""
        role = Role(name='  OPERATIONS_STAFF  ')
        self.assertEqual(role.name, 'operations_staff')

        # Invalid names rejected by fullmatch
        invalid_roles = ['buyer-role', 'buyer role', '123buyer', 'buyer__role', '', '   ', None, 123]
        for inv in invalid_roles:
            with self.subTest(role_name=inv):
                with self.assertRaises((ValueError, TypeError)):
                    Role(name=inv)

    def test_case_insensitive_uniqueness(self):
        """5. Case-insensitive uniqueness."""
        r1 = Role(name='compliance_officer')
        db.session.add(r1)
        db.session.commit()

        r2 = Role(name='COMPLIANCE_OFFICER')
        db.session.add(r2)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_empty_name_database_constraint(self):
        """6. Empty name database constraint."""
        if not self.is_postgresql:
            self.skipTest(
                "PostgreSQL-specific constraint test requires dedicated PostgreSQL test database (TEST_DATABASE_URL)."
            )
        with self.assertRaises(IntegrityError):
            db.session.execute(
                text("INSERT INTO roles (id, name, is_system) VALUES (:id, '   ', false)"),
                {'id': uuid.uuid4()}
            )
            db.session.commit()
        db.session.rollback()

    def test_timestamp_defaults(self):
        """7. Timestamp defaults."""
        role = Role(name='auditor')
        db.session.add(role)
        db.session.commit()

        self.assertIsNotNone(role.created_at)
        self.assertIsNotNone(role.updated_at)


class PermissionModelTests(BaseModelTestCase):
    """Unit and integrity tests for the Permission model."""

    def test_permission_creation(self):
        """1. Permission creation."""
        perm = Permission(name='listing.create', description='Allows creating listings')
        db.session.add(perm)
        db.session.commit()

        self.assertIsInstance(perm.id, uuid.UUID)
        self.assertEqual(perm.name, 'listing.create')
        self.assertEqual(perm.module, 'listing')

    def test_automatic_module_derivation(self):
        """2. Automatic module derivation from permission name."""
        perm = Permission(name='transaction.refund')
        self.assertEqual(perm.module, 'transaction')
        self.assertEqual(perm.name, 'transaction.refund')

    def test_name_normalization(self):
        """3. Name normalization."""
        perm = Permission(name='  ORDER.FULFILL  ')
        self.assertEqual(perm.name, 'order.fulfill')
        self.assertEqual(perm.module, 'order')

    def test_updating_name_updates_module(self):
        """4. Updating Permission.name updates module."""
        perm = Permission(name='listing.create')
        db.session.add(perm)
        db.session.flush()

        perm.name = 'dispute.resolve'
        self.assertEqual(perm.name, 'dispute.resolve')
        self.assertEqual(perm.module, 'dispute')

    def test_invalid_name_assignment_preserves_consistency(self):
        """5. Invalid name assignment does not leave name and module inconsistent."""
        perm = Permission(name='listing.create')
        db.session.add(perm)
        db.session.flush()

        invalid_assignments = [
            'missing_dot',
            '.action',
            'module.',
            'multiple.dots.here',
            'listing.bad-action',
            'bad-module.create',
            '',
            '   ',
            123,
            None,
        ]
        for inv in invalid_assignments:
            with self.subTest(invalid_value=inv):
                with self.assertRaises((ValueError, TypeError)):
                    perm.name = inv
                # Previous values remain strictly intact
                self.assertEqual(perm.name, 'listing.create')
                self.assertEqual(perm.module, 'listing')

    def test_explicit_module_mismatch_rejected(self):
        """6. Explicit module mismatch is rejected."""
        # Conflicting explicit module in constructor rejected
        with self.assertRaises(ValueError):
            Permission(name='listing.create', module='user')

        # Matching explicit module succeeds
        perm = Permission(name='listing.create', module='listing')
        self.assertEqual(perm.name, 'listing.create')
        self.assertEqual(perm.module, 'listing')

        # Manually assigning conflicting module rejected
        with self.assertRaises(ValueError):
            perm.module = 'user'
        self.assertEqual(perm.module, 'listing')

    def test_case_insensitive_uniqueness(self):
        """7. Case-insensitive uniqueness."""
        p1 = Permission(name='badge.award')
        db.session.add(p1)
        db.session.commit()

        p2 = Permission(name='BADGE.AWARD')
        db.session.add(p2)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_database_check_constraints(self):
        """8. Database check constraints."""
        if not self.is_postgresql:
            self.skipTest(
                "PostgreSQL-specific constraint test requires dedicated PostgreSQL test database (TEST_DATABASE_URL)."
            )
        # ck_permissions_module_matches_name (split_part check)
        with self.assertRaises(IntegrityError):
            db.session.execute(
                text("INSERT INTO permissions (id, name, module) VALUES (:id, 'order.cancel', 'wrong_module')"),
                {'id': uuid.uuid4()}
            )
            db.session.commit()
        db.session.rollback()

        # ck_permissions_name_not_empty
        with self.assertRaises(IntegrityError):
            db.session.execute(
                text("INSERT INTO permissions (id, name, module) VALUES (:id, '   ', 'order')"),
                {'id': uuid.uuid4()}
            )
            db.session.commit()
        db.session.rollback()

    def test_querying_using_permission_name(self):
        """9. Querying using Permission.name."""
        perm = Permission(name='report.export')
        db.session.add(perm)
        db.session.commit()

        # filter_by
        res1 = Permission.query.filter_by(name='report.export').first()
        self.assertIsNotNone(res1)
        self.assertEqual(res1.id, perm.id)

        # select / where
        stmt = db.select(Permission).where(Permission.name == 'report.export')
        res2 = db.session.execute(stmt).scalar_one_or_none()
        self.assertIsNotNone(res2)
        self.assertEqual(res2.id, perm.id)

    def test_sqlalchemy_tracks_both_changes(self):
        """10. SQLAlchemy tracks both _name and module changes."""
        perm = Permission(name='listing.create')
        db.session.add(perm)
        db.session.flush()

        perm.name = 'inventory.adjust'
        insp = inspect(perm)
        self.assertTrue(insp.attrs._name.history.has_changes())
        self.assertTrue(insp.attrs.module.history.has_changes())
        self.assertEqual(insp.attrs._name.history.deleted, ['listing.create'])
        self.assertEqual(insp.attrs._name.history.added, ['inventory.adjust'])
        self.assertEqual(insp.attrs.module.history.deleted, ['listing'])
        self.assertEqual(insp.attrs.module.history.added, ['inventory'])
        self.assertIn(perm, db.session.dirty)

    def test_flush_commit_and_reload_preserves_values(self):
        """11. Flush, commit and reload preserve synchronized values."""
        perm = Permission(name='listing.create')
        db.session.add(perm)
        db.session.commit()

        perm_id = perm.id
        perm.name = 'ticket.close'
        db.session.commit()

        db.session.expire_all()
        reloaded = db.session.get(Permission, perm_id)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.name, 'ticket.close')
        self.assertEqual(reloaded.module, 'ticket')
        self.assertEqual(reloaded._name, 'ticket.close')


class UserRoleModelTests(BaseModelTestCase):
    """Unit and integrity tests for the UserRole mapping model."""

    def test_user_role_assignment(self):
        """1. User-role assignment."""
        user = User(email='u@ggx.test', username='U1', password_hash='pw', first_name='A', last_name='B')
        role = Role(name='buyer')
        admin = User(email='adm@ggx.test', username='Adm1', password_hash='pw', first_name='A', last_name='C')
        db.session.add_all([user, role, admin])
        db.session.commit()

        ur = UserRole(user=user, role=role, assigner=admin)
        db.session.add(ur)
        db.session.commit()

        self.assertIsInstance(ur.id, uuid.UUID)
        self.assertEqual(ur.user_id, user.id)
        self.assertEqual(ur.role_id, role.id)
        self.assertEqual(ur.assigned_by, admin.id)
        self.assertIsNotNone(ur.assigned_at)

    def test_user_can_have_both_buyer_and_seller_roles(self):
        """2. A user can have both buyer and seller roles."""
        user = User(email='trader@ggx.test', username='TraderX', password_hash='pw', first_name='T', last_name='X')
        buyer_role = Role(name='buyer')
        seller_role = Role(name='seller')
        db.session.add_all([user, buyer_role, seller_role])
        db.session.commit()

        ur1 = UserRole(user=user, role=buyer_role)
        ur2 = UserRole(user=user, role=seller_role)
        db.session.add_all([ur1, ur2])
        db.session.commit()

        self.assertEqual(len(user.user_roles), 2)
        assigned_names = {ur.role.name for ur in user.user_roles}
        self.assertEqual(assigned_names, {'buyer', 'seller'})

    def test_duplicate_user_role_rejected(self):
        """3. Duplicate user-role assignment is rejected."""
        user = User(email='u@ggx.test', username='U2', password_hash='pw', first_name='A', last_name='B')
        role = Role(name='buyer')
        db.session.add_all([user, role])
        db.session.commit()

        ur1 = UserRole(user=user, role=role)
        db.session.add(ur1)
        db.session.commit()

        ur2 = UserRole(user=user, role=role)
        db.session.add(ur2)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_navigation_from_user_to_role(self):
        """4. Relationship navigation from User to UserRole and Role."""
        user = User(email='u@ggx.test', username='U3', password_hash='pw', first_name='A', last_name='B')
        role = Role(name='operations_staff')
        db.session.add_all([user, role])
        db.session.commit()

        ur = UserRole(user=user, role=role)
        db.session.add(ur)
        db.session.commit()

        self.assertEqual(len(user.user_roles), 1)
        self.assertEqual(user.user_roles[0].role.name, 'operations_staff')

    def test_navigation_from_role_to_user(self):
        """5. Relationship navigation from Role to UserRole and User."""
        user = User(email='u@ggx.test', username='U4', password_hash='pw', first_name='A', last_name='B')
        role = Role(name='super_admin', is_system=True)
        db.session.add_all([user, role])
        db.session.commit()

        ur = UserRole(user=user, role=role)
        db.session.add(ur)
        db.session.commit()

        self.assertEqual(len(role.user_roles), 1)
        self.assertEqual(role.user_roles[0].user.username, 'U4')

    def test_delete_user_cascades_user_roles(self):
        """6. Deleting a user cascades to its UserRole records."""
        user = User(email='u@ggx.test', username='U5', password_hash='pw', first_name='A', last_name='B')
        role = Role(name='buyer')
        db.session.add_all([user, role])
        db.session.commit()

        ur = UserRole(user=user, role=role)
        db.session.add(ur)
        db.session.commit()
        ur_id = ur.id

        db.session.delete(user)
        db.session.commit()

        self.assertIsNone(db.session.get(UserRole, ur_id))

    def test_delete_role_cascades_user_roles(self):
        """7. Deleting a role cascades to its UserRole records."""
        user = User(email='u@ggx.test', username='U6', password_hash='pw', first_name='A', last_name='B')
        role = Role(name='buyer')
        db.session.add_all([user, role])
        db.session.commit()

        ur = UserRole(user=user, role=role)
        db.session.add(ur)
        db.session.commit()
        ur_id = ur.id

        db.session.delete(role)
        db.session.commit()

        self.assertIsNone(db.session.get(UserRole, ur_id))

    def test_delete_assigner_sets_assigned_by_null(self):
        """8. Deleting the assigner sets assigned_by to NULL without deleting the mapping record."""
        user = User(email='u@ggx.test', username='U7', password_hash='pw', first_name='A', last_name='B')
        admin = User(email='adm@ggx.test', username='Adm2', password_hash='pw', first_name='A', last_name='C')
        role = Role(name='buyer')
        db.session.add_all([user, admin, role])
        db.session.commit()

        ur = UserRole(user=user, role=role, assigner=admin)
        db.session.add(ur)
        db.session.commit()
        ur_id = ur.id

        # Delete assigner admin
        db.session.delete(admin)
        db.session.commit()

        reloaded_ur = db.session.get(UserRole, ur_id)
        self.assertIsNotNone(reloaded_ur)
        self.assertIsNone(reloaded_ur.assigned_by)
        self.assertIsNone(reloaded_ur.assigner)


class RolePermissionModelTests(BaseModelTestCase):
    """Unit and integrity tests for the RolePermission mapping model."""

    def test_role_permission_assignment(self):
        """1. Role-permission assignment."""
        role = Role(name='moderator')
        perm = Permission(name='listing.moderate')
        admin = User(email='adm@ggx.test', username='AdmRP1', password_hash='pw', first_name='A', last_name='C')
        db.session.add_all([role, perm, admin])
        db.session.commit()

        rp = RolePermission(role=role, permission=perm, assigner=admin)
        db.session.add(rp)
        db.session.commit()

        self.assertIsInstance(rp.id, uuid.UUID)
        self.assertEqual(rp.role_id, role.id)
        self.assertEqual(rp.permission_id, perm.id)
        self.assertEqual(rp.assigned_by, admin.id)
        self.assertIsNotNone(rp.assigned_at)

    def test_relationship_navigation(self):
        """2. Relationship navigation between Role, RolePermission and Permission."""
        role = Role(name='seller')
        p1 = Permission(name='listing.create')
        p2 = Permission(name='listing.update')
        db.session.add_all([role, p1, p2])
        db.session.commit()

        rp1 = RolePermission(role=role, permission=p1)
        rp2 = RolePermission(role=role, permission=p2)
        db.session.add_all([rp1, rp2])
        db.session.commit()

        self.assertEqual(len(role.role_permissions), 2)
        perm_names = {rp.permission.name for rp in role.role_permissions}
        self.assertEqual(perm_names, {'listing.create', 'listing.update'})

        # Reverse navigation from Permission to Role
        self.assertEqual(len(p1.role_permissions), 1)
        self.assertEqual(p1.role_permissions[0].role.name, 'seller')

    def test_duplicate_role_permission_rejected(self):
        """3. Duplicate role-permission assignment is rejected."""
        role = Role(name='buyer')
        perm = Permission(name='order.view')
        db.session.add_all([role, perm])
        db.session.commit()

        rp1 = RolePermission(role=role, permission=perm)
        db.session.add(rp1)
        db.session.commit()

        rp2 = RolePermission(role=role, permission=perm)
        db.session.add(rp2)
        with self.assertRaises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_delete_role_cascades_role_permissions(self):
        """4. Deleting a role cascades to RolePermission records."""
        role = Role(name='buyer')
        perm = Permission(name='order.cancel')
        db.session.add_all([role, perm])
        db.session.commit()

        rp = RolePermission(role=role, permission=perm)
        db.session.add(rp)
        db.session.commit()
        rp_id = rp.id

        db.session.delete(role)
        db.session.commit()

        self.assertIsNone(db.session.get(RolePermission, rp_id))

    def test_delete_permission_cascades_role_permissions(self):
        """5. Deleting a permission cascades to RolePermission records."""
        role = Role(name='seller')
        perm = Permission(name='listing.delete')
        db.session.add_all([role, perm])
        db.session.commit()

        rp = RolePermission(role=role, permission=perm)
        db.session.add(rp)
        db.session.commit()
        rp_id = rp.id

        db.session.delete(perm)
        db.session.commit()

        self.assertIsNone(db.session.get(RolePermission, rp_id))

    def test_delete_assigner_sets_assigned_by_null(self):
        """6. Deleting the assigner sets assigned_by to NULL without deleting the mapping record."""
        role = Role(name='operations_staff')
        perm = Permission(name='user.suspend')
        admin = User(email='adm@ggx.test', username='AdmRP2', password_hash='pw', first_name='A', last_name='C')
        db.session.add_all([role, perm, admin])
        db.session.commit()

        rp = RolePermission(role=role, permission=perm, assigner=admin)
        db.session.add(rp)
        db.session.commit()
        rp_id = rp.id

        db.session.delete(admin)
        db.session.commit()

        reloaded_rp = db.session.get(RolePermission, rp_id)
        self.assertIsNotNone(reloaded_rp)
        self.assertIsNone(reloaded_rp.assigned_by)
        self.assertIsNone(reloaded_rp.assigner)


class CombinedRelationshipTests(BaseModelTestCase):
    """Integrity and navigation tests across the entire Identity & Access graph."""

    def test_complete_relational_graph(self):
        """Test complete relational graph navigation across all five models."""
        admin = User(email='super@ggx.test', username='SuperAdmin', password_hash='pw', first_name='S', last_name='A')
        user = User(email='gamer@ggx.test', username='ProGamer', password_hash='pw', first_name='P', last_name='G')
        buyer_role = Role(name='buyer', is_system=True)
        seller_role = Role(name='seller', is_system=True)
        p_order = Permission(name='order.place')
        p_list = Permission(name='listing.publish')

        db.session.add_all([admin, user, buyer_role, seller_role, p_order, p_list])
        db.session.commit()

        # Connect user -> buyer, user -> seller
        ur1 = UserRole(user=user, role=buyer_role, assigner=admin)
        ur2 = UserRole(user=user, role=seller_role, assigner=admin)
        # Connect buyer -> p_order, seller -> p_list
        rp1 = RolePermission(role=buyer_role, permission=p_order, assigner=admin)
        rp2 = RolePermission(role=seller_role, permission=p_list, assigner=admin)
        db.session.add_all([ur1, ur2, rp1, rp2])
        db.session.commit()

        # Traverse User -> Roles -> Permissions
        reloaded_user = db.session.get(User, user.id)
        self.assertEqual(len(reloaded_user.user_roles), 2)

        user_role_names = {ur.role.name for ur in reloaded_user.user_roles}
        self.assertEqual(user_role_names, {'buyer', 'seller'})

        # Check permissions of each role
        buyer_perms = {
            rp.permission.name
            for ur in reloaded_user.user_roles if ur.role.name == 'buyer'
            for rp in ur.role.role_permissions
        }
        seller_perms = {
            rp.permission.name
            for ur in reloaded_user.user_roles if ur.role.name == 'seller'
            for rp in ur.role.role_permissions
        }
        self.assertEqual(buyer_perms, {'order.place'})
        self.assertEqual(seller_perms, {'listing.publish'})

    def test_deletion_loaded_and_unloaded_collections(self):
        """Test deletion behavior with both loaded and unloaded parent collections."""
        # Case A: Loaded collection delete
        u_loaded = User(email='loaded@ggx.test', username='LoadedU', password_hash='pw', first_name='L', last_name='U')
        r_loaded = Role(name='support_agent')
        db.session.add_all([u_loaded, r_loaded])
        db.session.commit()

        ur_loaded = UserRole(user=u_loaded, role=r_loaded)
        db.session.add(ur_loaded)
        db.session.commit()
        ur_loaded_id = ur_loaded.id

        # Access collection to ensure it is loaded in identity map
        _ = u_loaded.user_roles[0]
        db.session.delete(u_loaded)
        db.session.commit()
        self.assertIsNone(db.session.get(UserRole, ur_loaded_id))

        # Case B: Unloaded collection delete (passive_deletes=True in action)
        u_unloaded = User(email='unloaded@ggx.test', username='UnloadedU', password_hash='pw', first_name='U', last_name='U')
        r_unloaded = Role(name='content_curator')
        db.session.add_all([u_unloaded, r_unloaded])
        db.session.commit()

        ur_unloaded = UserRole(user=u_unloaded, role=r_unloaded)
        db.session.add(ur_unloaded)
        db.session.commit()
        u_unloaded_id = u_unloaded.id
        ur_unloaded_id = ur_unloaded.id

        # Expire all instances so collections are not in memory
        db.session.expire_all()
        user_to_delete = db.session.get(User, u_unloaded_id)
        # Delete user without accessing user_to_delete.user_roles
        db.session.delete(user_to_delete)
        db.session.commit()
        self.assertIsNone(db.session.get(UserRole, ur_unloaded_id))


if __name__ == '__main__':
    unittest.main(verbosity=2)
