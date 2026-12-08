"""
Automated integration test suite for the GGX RBAC database seeder (`app.seed`).

Safety requirements:
- Requires `TEST_DATABASE_URL` pointing strictly to `ggx_test`.
- Refuses to run if `TEST_DATABASE_URL` is missing, points to `ggx_dev`, or matches `DATABASE_URL`.
- Never calls `db.create_all()` or `db.drop_all()` against an already-migrated database.
- Isolates every test case inside an outer PostgreSQL transaction with savepoints
  (`join_transaction_mode="create_savepoint"`), rolling back cleanly in `tearDown`.
"""
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

# Ensure ggx_backend is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask
from sqlalchemy import func, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import create_app
from app.extensions import db
from app.seed import (
    INITIAL_PERMISSIONS,
    INITIAL_SYSTEM_ROLES,
    ROLE_PERMISSION_MATRIX,
    SeedConflictError,
    SeedResult,
    seed_rbac,
)
from app.models.permission import Permission
from app.models.role import Role, SystemRole
from app.models.role_permission import RolePermission
from app.models.user import User
from app.models.user_role import UserRole


EXPECTED_BUYER_PERMISSIONS = {
    'profiles.view_own',
    'profiles.update_own',
    'transactions.create',
    'transactions.view_own',
    'transactions.confirm_own',
    'payments.initiate',
    'payments.view_own',
    'disputes.create_own',
    'disputes.view_own',
    'disputes.respond_own',
    'reviews.create_own',
}

EXPECTED_SELLER_PERMISSIONS = {
    'profiles.view_own',
    'profiles.update_own',
    'verification.submit_own',
    'verification.view_own',
    'listings.create',
    'listings.view_own',
    'listings.update_own',
    'listings.delete_own',
    'transactions.view_own',
    'transactions.fulfil_own',
    'payments.view_own',
    'disputes.create_own',
    'disputes.view_own',
    'disputes.respond_own',
    'reviews.create_own',
}

EXPECTED_OPERATIONS_STAFF_PERMISSIONS = {
    'profiles.view_own',
    'profiles.update_own',
    'users.view_all',
    'users.manage_status',
    'verification.review',
    'verification.manage_status',
    'listings.view_all',
    'listings.moderate',
    'listings.take_down',
    'transactions.view_all',
    'payments.view_all',
    'payments.reconcile',
    'payments.trigger_refund',
    'disputes.view_all',
    'disputes.communicate',
    'disputes.resolve',
    'audit_logs.view',
    'catalogue.view_all',
}


class BaseSeederTestCase(unittest.TestCase):
    """
    Base test case configuring PostgreSQL `ggx_test` and isolating every test
    within an outer transaction + savepoint session without DDL modifications.
    """
    app = None

    @classmethod
    def setUpClass(cls):
        test_db_url = os.getenv('TEST_DATABASE_URL')
        dev_db_url = os.getenv('DATABASE_URL', '')

        if not test_db_url:
            raise RuntimeError(
                "SAFETY ERROR: TEST_DATABASE_URL must be set to run seeder tests against ggx_test."
            )

        parsed = urlparse(test_db_url)
        target_db = parsed.path.lstrip('/')
        if (
            'ggx_dev' in test_db_url
            or (dev_db_url and test_db_url == dev_db_url)
            or not parsed.scheme.startswith('postgresql')
            or target_db != 'ggx_test'
        ):
            raise RuntimeError(
                "SAFETY ERROR: TEST_DATABASE_URL must point strictly to the dedicated "
                "PostgreSQL test database 'ggx_test' (not ggx_dev)."
            )

        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = test_db_url
        app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
        app.config['TESTING'] = True
        db.init_app(app)

        with app.app_context():
            with db.engine.connect() as conn:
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
                required_tables = {'users', 'roles', 'permissions', 'user_roles', 'role_permissions'}
                missing = required_tables - existing_tables
                if missing:
                    raise RuntimeError(
                        f"Migrated tables missing in ggx_test: {sorted(missing)}. "
                        "Apply initial migration to ggx_test before running seeder tests."
                    )

        cls.app = app

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.connection = db.engine.connect()
        self.outer_transaction = self.connection.begin()
        self.session = Session(
            bind=self.connection,
            join_transaction_mode='create_savepoint',
        )

    def tearDown(self):
        self.session.close()
        self.outer_transaction.rollback()
        self.connection.close()
        self.ctx.pop()


class SeederCatalogVerificationTests(unittest.TestCase):
    """Static checks validating the approved roles, permissions, and matrix definitions."""

    def test_approved_roles_count_and_flags(self):
        self.assertEqual(len(INITIAL_SYSTEM_ROLES), 4)
        role_names = {r['name'] for r in INITIAL_SYSTEM_ROLES}
        self.assertEqual(role_names, {'buyer', 'seller', 'operations_staff', 'super_admin'})
        self.assertTrue(all(r['is_system'] is True for r in INITIAL_SYSTEM_ROLES))

    def test_approved_permissions_count_and_modules(self):
        self.assertEqual(len(INITIAL_PERMISSIONS), 35)
        names = [p['name'] for p in INITIAL_PERMISSIONS]
        self.assertEqual(len(set(names)), 35)
        self.assertIn('catalogue.view_all', names)
        self.assertIn('catalogue.manage', names)

        modules = {name.split('.', 1)[0] for name in names}
        self.assertEqual(len(modules), 10)
        self.assertEqual(
            modules,
            {
                'profiles',
                'users',
                'verification',
                'listings',
                'transactions',
                'payments',
                'disputes',
                'reviews',
                'audit_logs',
                'catalogue',
            },
        )

    def test_approved_matrix_counts_and_validity(self):
        all_perm_names = {p['name'] for p in INITIAL_PERMISSIONS}
        buyer_perms = set(ROLE_PERMISSION_MATRIX[SystemRole.BUYER])
        seller_perms = set(ROLE_PERMISSION_MATRIX[SystemRole.SELLER])
        staff_perms = set(ROLE_PERMISSION_MATRIX[SystemRole.OPERATIONS_STAFF])
        super_admin_perms = set(ROLE_PERMISSION_MATRIX[SystemRole.SUPER_ADMIN])

        self.assertEqual(buyer_perms, EXPECTED_BUYER_PERMISSIONS)
        self.assertEqual(seller_perms, EXPECTED_SELLER_PERMISSIONS)
        self.assertEqual(staff_perms, EXPECTED_OPERATIONS_STAFF_PERMISSIONS)
        self.assertEqual(super_admin_perms, all_perm_names)

        self.assertNotIn('catalogue.view_all', buyer_perms)
        self.assertNotIn('catalogue.manage', buyer_perms)
        self.assertNotIn('catalogue.view_all', seller_perms)
        self.assertNotIn('catalogue.manage', seller_perms)
        self.assertIn('catalogue.view_all', staff_perms)
        self.assertNotIn('catalogue.manage', staff_perms)
        self.assertIn('catalogue.view_all', super_admin_perms)
        self.assertIn('catalogue.manage', super_admin_perms)

        total_mappings = sum(len(perms) for perms in ROLE_PERMISSION_MATRIX.values())
        self.assertEqual(total_mappings, 79)


class RoleSeedingTests(BaseSeederTestCase):
    """Verify foundational system role creation and reuse."""

    def test_creates_all_four_system_roles(self):
        result = seed_rbac(session=self.session)
        self.assertEqual(result.roles_created, 4)
        self.assertEqual(result.roles_reused, 0)
        self.assertEqual(result.conflicts, [])

        roles = self.session.execute(db.select(Role)).scalars().all()
        self.assertEqual(len(roles), 4)
        for role in roles:
            self.assertTrue(role.is_system)
            self.assertFalse(hasattr(role, 'is_active'))
            self.assertIsNotNone(role.id)

        expected_descriptions = {r['name']: r['description'] for r in INITIAL_SYSTEM_ROLES}
        actual_descriptions = {r.name: r.description for r in roles}
        self.assertEqual(actual_descriptions, expected_descriptions)

    def test_reuses_existing_matching_roles_without_duplicates(self):
        buyer = Role(
            name='buyer',
            description=INITIAL_SYSTEM_ROLES[0]['description'],
            is_system=True,
        )
        self.session.add(buyer)
        self.session.flush()
        original_id = buyer.id

        result = seed_rbac(session=self.session)
        self.assertEqual(result.roles_reused, 1)
        self.assertEqual(result.roles_created, 3)
        self.assertEqual(result.conflicts, [])

        roles = self.session.execute(
            db.select(Role).where(func.lower(Role.name) == 'buyer')
        ).scalars().all()
        self.assertEqual(len(roles), 1)
        self.assertEqual(roles[0].id, original_id)


class PermissionSeedingTests(BaseSeederTestCase):
    """Verify 35 approved permissions, module derivation, descriptions, and reuse."""

    def test_creates_all_35_permissions_with_modules_and_descriptions(self):
        result = seed_rbac(session=self.session)
        self.assertEqual(result.permissions_created, 35)
        self.assertEqual(result.permissions_reused, 0)
        self.assertEqual(result.conflicts, [])

        perms = self.session.execute(db.select(Permission)).scalars().all()
        self.assertEqual(len(perms), 35)

        expected = {p['name']: p['description'] for p in INITIAL_PERMISSIONS}
        actual = {p.name: p.description for p in perms}
        self.assertEqual(actual, expected)

        perms_by_name = {perm.name: perm for perm in perms}
        self.assertIn('catalogue.view_all', perms_by_name)
        self.assertIn('catalogue.manage', perms_by_name)
        self.assertEqual(perms_by_name['catalogue.view_all'].module, 'catalogue')
        self.assertEqual(perms_by_name['catalogue.manage'].module, 'catalogue')

        for perm in perms:
            self.assertEqual(perm.module, perm.name.split('.', 1)[0])

    def test_reuses_existing_matching_permissions_without_duplicates(self):
        perm = Permission(
            name='listings.create',
            description='Create a marketplace listing.',
        )
        self.session.add(perm)
        self.session.flush()
        original_id = perm.id

        result = seed_rbac(session=self.session)
        self.assertEqual(result.permissions_reused, 1)
        self.assertEqual(result.permissions_created, 34)
        self.assertEqual(result.conflicts, [])

        matching = self.session.execute(
            db.select(Permission).where(func.lower(Permission.name) == 'listings.create')
        ).scalars().all()
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].id, original_id)


class MappingSeedingTests(BaseSeederTestCase):
    """Verify exact role-permission mappings for all four foundational roles."""

    def _get_role_permission_names(self, role_name: str) -> set[str]:
        role = self.session.execute(
            db.select(Role).where(Role.name == role_name)
        ).scalar_one()
        return {rp.permission.name for rp in role.role_permissions}

    def test_role_permission_assignments_match_approved_matrix(self):
        result = seed_rbac(session=self.session)
        self.assertEqual(result.mappings_created, 79)
        self.assertEqual(result.mappings_existing, 0)

        buyer_perms = self._get_role_permission_names('buyer')
        seller_perms = self._get_role_permission_names('seller')
        staff_perms = self._get_role_permission_names('operations_staff')
        super_admin_perms = self._get_role_permission_names('super_admin')

        self.assertEqual(buyer_perms, EXPECTED_BUYER_PERMISSIONS)
        self.assertEqual(seller_perms, EXPECTED_SELLER_PERMISSIONS)
        self.assertEqual(staff_perms, EXPECTED_OPERATIONS_STAFF_PERMISSIONS)
        all_expected = {p['name'] for p in INITIAL_PERMISSIONS}
        self.assertEqual(super_admin_perms, all_expected)

        self.assertNotIn('catalogue.view_all', buyer_perms)
        self.assertNotIn('catalogue.manage', buyer_perms)
        self.assertNotIn('catalogue.view_all', seller_perms)
        self.assertNotIn('catalogue.manage', seller_perms)
        self.assertIn('catalogue.view_all', staff_perms)
        self.assertNotIn('catalogue.manage', staff_perms)
        self.assertIn('catalogue.view_all', super_admin_perms)
        self.assertIn('catalogue.manage', super_admin_perms)

        total_mappings = self.session.execute(db.select(RolePermission)).scalars().all()
        self.assertEqual(len(total_mappings), 79)
        for rp in total_mappings:
            self.assertIsNotNone(rp.role)
            self.assertIsNotNone(rp.permission)
            self.assertIsNone(rp.assigned_by)


class IdempotencyTests(BaseSeederTestCase):
    """Verify repeated runs are strictly idempotent and respect outer transaction rollback."""

    def test_repeated_seeding_is_idempotent(self):
        first = seed_rbac(session=self.session)
        self.assertEqual(first.roles_created, 4)
        self.assertEqual(first.permissions_created, 35)
        self.assertEqual(first.mappings_created, 79)

        first_pairs = set(
            self.session.execute(
                db.select(RolePermission.role_id, RolePermission.permission_id)
            ).all()
        )

        second = seed_rbac(session=self.session)
        self.assertEqual(second.roles_created, 0)
        self.assertEqual(second.roles_reused, 4)
        self.assertEqual(second.permissions_created, 0)
        self.assertEqual(second.permissions_reused, 35)
        self.assertEqual(second.mappings_created, 0)
        self.assertEqual(second.mappings_existing, 79)
        self.assertEqual(second.conflicts, [])

        second_pairs = set(
            self.session.execute(
                db.select(RolePermission.role_id, RolePermission.permission_id)
            ).all()
        )
        self.assertEqual(first_pairs, second_pairs)
        self.assertEqual(self.session.execute(db.select(func.count(Role.id))).scalar_one(), 4)
        self.assertEqual(self.session.execute(db.select(func.count(Permission.id))).scalar_one(), 35)
        self.assertEqual(self.session.execute(db.select(func.count(RolePermission.id))).scalar_one(), 79)

    def test_outer_transaction_isolates_internal_seeder_commit(self):
        result = seed_rbac(session=self.session)
        self.assertEqual(result.roles_created, 4)

        # Visible inside the test session / outer transaction
        inside_count = self.session.execute(db.select(func.count(Role.id))).scalar_one()
        self.assertEqual(inside_count, 4)

        # Not committed to ggx_test outside the outer transaction
        with db.engine.connect() as external_conn:
            outside_count = external_conn.execute(text("SELECT count(*) FROM roles;")).scalar_one()
            self.assertEqual(outside_count, 0)


class PreservationTests(BaseSeederTestCase):
    """Verify unrelated roles, permissions, mappings, and users remain untouched."""

    def test_preserves_unrelated_records_and_creates_no_user_roles(self):
        custom_role = Role(name='custom_partner', description='Unrelated custom role', is_system=False)
        custom_perm = Permission(name='partner.access', description='Unrelated custom permission')
        user = User(
            email='existing@ggx.test',
            username='ExistingGamer',
            password_hash='hashed_pw',
            first_name='Existing',
            last_name='Gamer',
        )
        self.session.add_all([custom_role, custom_perm, user])
        self.session.flush()

        custom_rp = RolePermission(role_id=custom_role.id, permission_id=custom_perm.id)
        self.session.add(custom_rp)
        self.session.flush()

        result = seed_rbac(session=self.session)
        self.assertEqual(result.conflicts, [])

        # Unrelated role, permission, mapping, and user remain intact
        self.assertIsNotNone(self.session.get(Role, custom_role.id))
        self.assertIsNotNone(self.session.get(Permission, custom_perm.id))
        self.assertIsNotNone(self.session.get(RolePermission, custom_rp.id))
        reloaded_user = self.session.get(User, user.id)
        self.assertIsNotNone(reloaded_user)
        self.assertEqual(reloaded_user.email, 'existing@ggx.test')

        # Seeder must never assign roles to users
        user_roles_count = self.session.execute(db.select(func.count(UserRole.id))).scalar_one()
        self.assertEqual(user_roles_count, 0)

        # Total counts equal seeded + unrelated
        self.assertEqual(self.session.execute(db.select(func.count(Role.id))).scalar_one(), 5)
        self.assertEqual(self.session.execute(db.select(func.count(Permission.id))).scalar_one(), 36)
        self.assertEqual(self.session.execute(db.select(func.count(RolePermission.id))).scalar_one(), 80)


class ConflictAndFailureTests(BaseSeederTestCase):
    """Verify preflight conflict detection, abort/rollback, preservation, and failure handling."""

    def _assert_unexpected_mapping_aborts_and_preserves(self, role_name: str, extra_perm_name: str, extra_perm_desc: str):
        role_spec = next(r for r in INITIAL_SYSTEM_ROLES if r['name'] == role_name)
        role = Role(
            name=role_name,
            description=str(role_spec['description']),
            is_system=True,
        )
        extra_perm = Permission(
            name=extra_perm_name,
            description=extra_perm_desc,
        )
        self.session.add_all([role, extra_perm])
        self.session.flush()

        extra_rp = RolePermission(role_id=role.id, permission_id=extra_perm.id)
        self.session.add(extra_rp)
        # Commit fixture savepoint inside outer transaction so seed_rbac rollback preserves it
        self.session.commit()

        with self.assertRaises(SeedConflictError) as ctx:
            seed_rbac(session=self.session)

        expected_fragment = (
            f"Foundational role '{role_name}' has unexpected permission mapping '{extra_perm_name}'"
        )
        self.assertTrue(any(expected_fragment in c for c in ctx.exception.conflicts))

        # Unexpected mapping is preserved and no missing roles, permissions, or mappings were created
        self.assertIsNotNone(self.session.get(RolePermission, extra_rp.id))
        self.assertEqual(self.session.execute(db.select(func.count(Role.id))).scalar_one(), 1)
        self.assertEqual(self.session.execute(db.select(func.count(Permission.id))).scalar_one(), 1)
        self.assertEqual(self.session.execute(db.select(func.count(RolePermission.id))).scalar_one(), 1)

    def test_conflicting_system_role_aborts_and_preserves_existing_record(self):
        conflicting_role = Role(
            name='buyer',
            description='Custom admin-edited description',
            is_system=False,
        )
        self.session.add(conflicting_role)
        self.session.commit()

        with self.assertRaises(SeedConflictError) as ctx:
            seed_rbac(session=self.session)

        # Both is_system=False and description difference are reported
        self.assertTrue(any("Role 'buyer' exists with is_system=False" in c for c in ctx.exception.conflicts))
        self.assertTrue(any("Role 'buyer' exists with a differing description" in c for c in ctx.exception.conflicts))

        # Existing record attributes were preserved and no new records or mappings were created
        reloaded = self.session.get(Role, conflicting_role.id)
        self.assertFalse(reloaded.is_system)
        self.assertEqual(reloaded.description, 'Custom admin-edited description')
        self.assertEqual(self.session.execute(db.select(func.count(Role.id))).scalar_one(), 1)
        self.assertEqual(self.session.execute(db.select(func.count(Permission.id))).scalar_one(), 0)
        self.assertEqual(self.session.execute(db.select(func.count(RolePermission.id))).scalar_one(), 0)

    def test_conflicting_permission_description_aborts_and_preserves_existing_record(self):
        conflicting_perm = Permission(
            name='listings.create',
            description='Custom modified description',
        )
        self.session.add(conflicting_perm)
        self.session.commit()

        with self.assertRaises(SeedConflictError) as ctx:
            seed_rbac(session=self.session)

        self.assertTrue(
            any("Permission 'listings.create' exists with a differing description" in c for c in ctx.exception.conflicts)
        )

        # Existing record was preserved and no roles, permissions, or mappings were created
        reloaded = self.session.get(Permission, conflicting_perm.id)
        self.assertEqual(reloaded.description, 'Custom modified description')
        self.assertEqual(self.session.execute(db.select(func.count(Role.id))).scalar_one(), 0)
        self.assertEqual(self.session.execute(db.select(func.count(Permission.id))).scalar_one(), 1)
        self.assertEqual(self.session.execute(db.select(func.count(RolePermission.id))).scalar_one(), 0)

    def test_unexpected_mapping_on_buyer_aborts_and_preserves(self):
        self._assert_unexpected_mapping_aborts_and_preserves(
            'buyer',
            'users.view_all',
            'View user records for authorized administrative operations.',
        )

    def test_unexpected_mapping_on_seller_aborts_and_preserves(self):
        self._assert_unexpected_mapping_aborts_and_preserves(
            'seller',
            'listings.moderate',
            'Review and moderate submitted listings.',
        )

    def test_unexpected_mapping_on_operations_staff_aborts_and_preserves(self):
        self._assert_unexpected_mapping_aborts_and_preserves(
            'operations_staff',
            'listings.create',
            'Create a marketplace listing.',
        )

    def test_unexpected_catalogue_manage_on_operations_staff_aborts_and_preserves(self):
        self._assert_unexpected_mapping_aborts_and_preserves(
            'operations_staff',
            'catalogue.manage',
            'Create, update, configure, publish, and manage catalogue records.',
        )

    def test_unexpected_custom_permission_on_foundational_role_aborts(self):
        self._assert_unexpected_mapping_aborts_and_preserves(
            'buyer',
            'custom.admin_override',
            'Unexpected custom permission assigned to foundational role.',
        )

    def test_database_failure_rolls_back_transaction(self):
        with patch.object(self.session, 'commit', side_effect=SQLAlchemyError('Simulated commit failure')):
            with self.assertRaises(SQLAlchemyError):
                seed_rbac(session=self.session)

        # Savepoint rolled back cleanly: zero seeded roles/permissions/mappings remain
        self.assertEqual(self.session.execute(db.select(func.count(Role.id))).scalar_one(), 0)
        self.assertEqual(self.session.execute(db.select(func.count(Permission.id))).scalar_one(), 0)
        self.assertEqual(self.session.execute(db.select(func.count(RolePermission.id))).scalar_one(), 0)


class CLIRegistrationTests(BaseSeederTestCase):
    """Verify the `seed-rbac` Flask CLI command registration, output, and conflict exit status."""

    def test_seed_rbac_cli_command_registered_and_invocable(self):
        cli_app = create_app('testing')
        self.assertIn('seed-rbac', cli_app.cli.commands)

        runner = cli_app.test_cli_runner()
        with patch('app.seed.db.session', self.session):
            cli_result = runner.invoke(args=['seed-rbac'])

        self.assertEqual(cli_result.exit_code, 0)
        self.assertIn('roles(created=4, reused=0)', cli_result.output)
        self.assertIn('permissions(created=35, reused=0)', cli_result.output)
        self.assertIn('mappings(created=79, existing=0)', cli_result.output)

    def test_seed_rbac_cli_exits_nonzero_on_conflict(self):
        conflicting_role = Role(
            name='buyer',
            description='Unexpected description',
            is_system=False,
        )
        self.session.add(conflicting_role)
        self.session.commit()

        cli_app = create_app('testing')
        runner = cli_app.test_cli_runner()
        with patch('app.seed.db.session', self.session):
            cli_result = runner.invoke(args=['seed-rbac'])

        self.assertEqual(cli_result.exit_code, 1)
        self.assertIn('RBAC seeding aborted due to existing record conflicts:', cli_result.output)
        self.assertIn("CONFLICT: Role 'buyer' exists with is_system=False", cli_result.output)
        self.assertNotIn('RBAC seed complete', cli_result.output)


if __name__ == '__main__':
    unittest.main(verbosity=2)
