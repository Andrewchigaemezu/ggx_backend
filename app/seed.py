"""
Database seeder for GGX foundational Identity & Access roles and permissions.

Provides an idempotent `seed_rbac(session=None)` routine and the `seed-rbac`
Flask CLI command to populate the 4 system roles, 35 approved permissions,
and 79 role-permission mappings without overwriting existing records or
modifying unrelated database data.
"""
from dataclasses import dataclass, field
import click
from flask.cli import with_appcontext
from sqlalchemy import func
from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role, SystemRole
from app.models.role_permission import RolePermission

EXPECTED_ROLE_COUNT = 4
EXPECTED_PERMISSION_COUNT = 35
EXPECTED_MODULE_COUNT = 10
EXPECTED_MAPPING_COUNT = 79


class SeedConflictError(RuntimeError):
    """Raised when existing database records conflict with expected RBAC seed definitions."""

    def __init__(self, conflicts: list[str]):
        self.conflicts = list(conflicts)
        summary = '; '.join(self.conflicts)
        super().__init__(f"RBAC seeding aborted due to conflicts: {summary}")


@dataclass
class SeedResult:
    """Summary of an RBAC seeding execution."""
    roles_created: int = 0
    roles_reused: int = 0
    permissions_created: int = 0
    permissions_reused: int = 0
    mappings_created: int = 0
    mappings_existing: int = 0
    conflicts: list[str] = field(default_factory=list)


# Approved foundational system roles (all require is_system=True)
INITIAL_SYSTEM_ROLES: tuple[dict[str, object], ...] = (
    {
        'name': SystemRole.BUYER,
        'is_system': True,
        'description': (
            'A marketplace user who purchases gaming accounts and '
            'participates in buyer transactions.'
        ),
    },
    {
        'name': SystemRole.SELLER,
        'is_system': True,
        'description': (
            'A marketplace user who verifies their identity, creates '
            'gaming account listings and fulfils sales.'
        ),
    },
    {
        'name': SystemRole.OPERATIONS_STAFF,
        'is_system': True,
        'description': (
            'Authorized personnel responsible for marketplace verification, '
            'moderation, disputes, user account management and payment operations.'
        ),
    },
    {
        'name': SystemRole.SUPER_ADMIN,
        'is_system': True,
        'description': (
            'The highest-privilege administrative role with full platform permissions.'
        ),
    },
)


# Approved 35 permissions across 10 modules
INITIAL_PERMISSIONS: tuple[dict[str, str], ...] = (
    # Profiles (2)
    {'name': 'profiles.view_own', 'description': "View one's own profile."},
    {'name': 'profiles.update_own', 'description': "Update one's own profile."},
    # Users (2)
    {'name': 'users.view_all', 'description': 'View user records for authorized administrative operations.'},
    {'name': 'users.manage_status', 'description': 'Suspend, deactivate or reactivate user accounts.'},
    # Verification (4)
    {'name': 'verification.submit_own', 'description': 'Submit seller verification information and evidence.'},
    {'name': 'verification.view_own', 'description': "View one's own seller verification status."},
    {'name': 'verification.review', 'description': 'Review submitted seller verification applications.'},
    {'name': 'verification.manage_status', 'description': 'Approve, reject or update verification status.'},
    # Listings (7)
    {'name': 'listings.create', 'description': 'Create a marketplace listing.'},
    {'name': 'listings.view_own', 'description': "View one's own listings."},
    {'name': 'listings.update_own', 'description': "Update one's own listings."},
    {'name': 'listings.delete_own', 'description': "Delete one's own listings."},
    {'name': 'listings.view_all', 'description': 'View listings across the marketplace, including non-public listings.'},
    {'name': 'listings.moderate', 'description': 'Review and moderate submitted listings.'},
    {'name': 'listings.take_down', 'description': 'Take down an already published listing.'},
    # Transactions (5)
    {'name': 'transactions.create', 'description': 'Initiate a purchase transaction.'},
    {'name': 'transactions.view_own', 'description': 'View transactions involving the authenticated user.'},
    {'name': 'transactions.view_all', 'description': 'View marketplace transactions for authorized operational purposes.'},
    {'name': 'transactions.fulfil_own', 'description': "Update seller fulfilment for one's own transactions."},
    {'name': 'transactions.confirm_own', 'description': 'Confirm completion as the participating buyer.'},
    # Payments (5)
    {'name': 'payments.initiate', 'description': 'Initiate checkout payment.'},
    {'name': 'payments.view_own', 'description': "View one's own payment records."},
    {'name': 'payments.view_all', 'description': 'View marketplace payment records.'},
    {'name': 'payments.reconcile', 'description': 'Perform authorized payment reconciliation.'},
    {'name': 'payments.trigger_refund', 'description': 'Initiate an authorized refund process.'},
    # Disputes (6)
    {'name': 'disputes.create_own', 'description': "File a dispute involving one's own transaction."},
    {'name': 'disputes.view_own', 'description': 'View disputes involving the authenticated user.'},
    {'name': 'disputes.respond_own', 'description': "Submit additional evidence or responses to one's own dispute."},
    {'name': 'disputes.view_all', 'description': 'View marketplace disputes for operational purposes.'},
    {'name': 'disputes.communicate', 'description': 'Handle mediator communication on disputes.'},
    {'name': 'disputes.resolve', 'description': 'Arbitrate and resolve disputes.'},
    # Reviews (1)
    {'name': 'reviews.create_own', 'description': 'Submit a review for an eligible completed transaction.'},
    # Audit Logs (1)
    {'name': 'audit_logs.view', 'description': 'View administrative and transaction audit records.'},
    # Catalogue (2)
    {'name': 'catalogue.view_all', 'description': 'View and inspect administrative game catalogue records and configuration.'},
    {'name': 'catalogue.manage', 'description': 'Create, update, configure, publish, and manage catalogue records.'},
)


# Approved role-to-permission assignments (79 mappings total)
ROLE_PERMISSION_MATRIX: dict[str, tuple[str, ...]] = {
    SystemRole.BUYER: (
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
    ),
    SystemRole.SELLER: (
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
    ),
    SystemRole.OPERATIONS_STAFF: (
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
    ),
    SystemRole.SUPER_ADMIN: tuple(p['name'] for p in INITIAL_PERMISSIONS),
}


def _validate_seed_catalogue() -> None:
    """
    Validate internal role definitions, permission catalogue, and mapping matrix
    before performing any database operations.
    """
    role_names = [str(spec['name']).strip().lower() for spec in INITIAL_SYSTEM_ROLES]
    if len(role_names) != EXPECTED_ROLE_COUNT or len(set(role_names)) != EXPECTED_ROLE_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_ROLE_COUNT} unique foundational roles; found {len(set(role_names))}."
        )
    declared_roles = set(role_names)

    perm_names: list[str] = []
    modules: set[str] = set()
    for spec in INITIAL_PERMISSIONS:
        norm_name, derived_module = Permission._parse_and_validate_name(spec['name'])
        perm_names.append(norm_name)
        modules.add(derived_module)

    if len(perm_names) != EXPECTED_PERMISSION_COUNT or len(set(perm_names)) != EXPECTED_PERMISSION_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_PERMISSION_COUNT} unique permissions; found {len(set(perm_names))}."
        )
    if len(modules) != EXPECTED_MODULE_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_MODULE_COUNT} permission modules; found {len(modules)}."
        )
    declared_permissions = set(perm_names)

    matrix_roles = {str(role_name).strip().lower() for role_name in ROLE_PERMISSION_MATRIX.keys()}
    missing_matrix_roles = sorted(declared_roles - matrix_roles)
    unexpected_matrix_roles = sorted(matrix_roles - declared_roles)
    if missing_matrix_roles or unexpected_matrix_roles:
        details = []
        if missing_matrix_roles:
            details.append(f"missing roles: {missing_matrix_roles}")
        if unexpected_matrix_roles:
            details.append(f"unexpected roles: {unexpected_matrix_roles}")
        raise ValueError(
            f"ROLE_PERMISSION_MATRIX role keys do not match INITIAL_SYSTEM_ROLES ({'; '.join(details)})."
        )

    mapping_pairs: set[tuple[str, str]] = set()
    for role_name, assigned_perms in ROLE_PERMISSION_MATRIX.items():
        norm_role = str(role_name).strip().lower()
        if norm_role not in declared_roles:
            raise ValueError(f"Matrix references undeclared role '{role_name}'.")
        if len(assigned_perms) != len(set(assigned_perms)):
            raise ValueError(f"Duplicate permission entries found in matrix for role '{role_name}'.")
        for perm_name in assigned_perms:
            norm_perm = str(perm_name).strip().lower()
            if norm_perm not in declared_permissions:
                raise ValueError(
                    f"Matrix for role '{role_name}' references undeclared permission '{perm_name}'."
                )
            mapping_pairs.add((norm_role, norm_perm))

    super_admin_perms = {
        str(perm_name).strip().lower()
        for perm_name in ROLE_PERMISSION_MATRIX[SystemRole.SUPER_ADMIN]
    }
    missing_super_admin_perms = sorted(declared_permissions - super_admin_perms)
    unexpected_super_admin_perms = sorted(super_admin_perms - declared_permissions)
    if missing_super_admin_perms or unexpected_super_admin_perms:
        details = []
        if missing_super_admin_perms:
            details.append(f"missing permissions: {missing_super_admin_perms}")
        if unexpected_super_admin_perms:
            details.append(f"unexpected permissions: {unexpected_super_admin_perms}")
        raise ValueError(
            f"Super Admin permissions do not match approved catalogue ({'; '.join(details)})."
        )

    if len(mapping_pairs) != EXPECTED_MAPPING_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_MAPPING_COUNT} unique role-permission assignments; found {len(mapping_pairs)}."
        )


def seed_rbac(session=None) -> SeedResult:
    """
    Idempotently seed the 4 foundational system roles, 35 approved permissions,
    and 79 role-permission mappings.

    Performs preflight conflict detection across existing roles, permissions, and
    existing foundational role-permission mappings before writing any records.
    Raises SeedConflictError and rolls back the transaction if any conflict exists.
    All writes commit atomically or roll back cleanly on failure.
    """
    _validate_seed_catalogue()

    active_session = session if session is not None else db.session
    result = SeedResult()

    try:
        conflicts: list[str] = []
        existing_roles: dict[str, Role] = {}
        existing_permissions: dict[str, Permission] = {}

        # 1. Preflight check existing roles before any writes or mapping creation
        for role_spec in INITIAL_SYSTEM_ROLES:
            norm_name = str(role_spec['name']).strip().lower()
            expected_is_system = bool(role_spec['is_system'])
            expected_description = str(role_spec['description'])

            existing_role = active_session.execute(
                db.select(Role).where(func.lower(Role.name) == norm_name)
            ).scalar_one_or_none()

            if existing_role is not None:
                if existing_role.is_system != expected_is_system:
                    conflicts.append(
                        f"Role '{norm_name}' exists with is_system={existing_role.is_system} "
                        f"(expected {expected_is_system}); existing record preserved."
                    )
                if existing_role.description != expected_description:
                    conflicts.append(
                        f"Role '{norm_name}' exists with a differing description; "
                        "existing description preserved."
                    )
                existing_roles[norm_name] = existing_role

        # 2. Preflight check existing permissions before any writes or mapping creation
        for perm_spec in INITIAL_PERMISSIONS:
            norm_name = perm_spec['name'].strip().lower()
            expected_description = perm_spec['description']

            existing_perm = active_session.execute(
                db.select(Permission).where(func.lower(Permission.name) == norm_name)
            ).scalar_one_or_none()

            if existing_perm is not None:
                expected_module = norm_name.split('.', 1)[0]
                if existing_perm.module != expected_module:
                    conflicts.append(
                        f"Permission '{norm_name}' exists with module='{existing_perm.module}' "
                        f"(expected '{expected_module}'); existing record preserved."
                    )
                if existing_perm.description != expected_description:
                    conflicts.append(
                        f"Permission '{norm_name}' exists with a differing description; "
                        "existing description preserved."
                    )
                existing_permissions[norm_name] = existing_perm

        # 3. Preflight check existing RolePermission mappings on foundational system roles
        if existing_roles:
            existing_role_ids_to_name = {
                role.id: role_name for role_name, role in existing_roles.items()
            }
            existing_mapping_rows = active_session.execute(
                db.select(RolePermission.role_id, Permission.name)
                .join(Permission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id.in_(existing_role_ids_to_name.keys()))
            ).all()

            for role_id, perm_name in sorted(
                existing_mapping_rows,
                key=lambda row: (existing_role_ids_to_name[row[0]], row[1]),
            ):
                role_name = existing_role_ids_to_name[role_id]
                approved_perms = {
                    p.strip().lower() for p in ROLE_PERMISSION_MATRIX[role_name]
                }
                if perm_name.strip().lower() not in approved_perms:
                    conflicts.append(
                        f"Foundational role '{role_name}' has unexpected permission mapping "
                        f"'{perm_name}'; existing mapping preserved."
                    )

        # Abort entire seeding operation if any conflict was detected
        if conflicts:
            raise SeedConflictError(conflicts)

        roles_by_name: dict[str, Role] = {}
        permissions_by_name: dict[str, Permission] = {}

        # 4. Create missing roles or reuse verified existing roles
        for role_spec in INITIAL_SYSTEM_ROLES:
            norm_name = str(role_spec['name']).strip().lower()
            if norm_name in existing_roles:
                roles_by_name[norm_name] = existing_roles[norm_name]
                result.roles_reused += 1
            else:
                new_role = Role(
                    name=norm_name,
                    description=str(role_spec['description']),
                    is_system=bool(role_spec['is_system']),
                )
                active_session.add(new_role)
                roles_by_name[norm_name] = new_role
                result.roles_created += 1

        # 5. Create missing permissions or reuse verified existing permissions
        for perm_spec in INITIAL_PERMISSIONS:
            norm_name = perm_spec['name'].strip().lower()
            if norm_name in existing_permissions:
                permissions_by_name[norm_name] = existing_permissions[norm_name]
                result.permissions_reused += 1
            else:
                new_perm = Permission(
                    name=norm_name,
                    description=perm_spec['description'],
                )
                active_session.add(new_perm)
                permissions_by_name[norm_name] = new_perm
                result.permissions_created += 1

        # Flush newly created roles/permissions so primary keys are generated
        active_session.flush()

        # 6. Seed missing RolePermission mappings
        role_ids = [role.id for role in roles_by_name.values()]
        existing_pairs = set(
            active_session.execute(
                db.select(RolePermission.role_id, RolePermission.permission_id).where(
                    RolePermission.role_id.in_(role_ids)
                )
            ).all()
        )

        for role_name, perm_names in ROLE_PERMISSION_MATRIX.items():
            role_obj = roles_by_name[role_name]
            for perm_name in perm_names:
                perm_obj = permissions_by_name[perm_name]
                pair = (role_obj.id, perm_obj.id)
                if pair in existing_pairs:
                    result.mappings_existing += 1
                else:
                    active_session.add(
                        RolePermission(
                            role_id=role_obj.id,
                            permission_id=perm_obj.id,
                        )
                    )
                    existing_pairs.add(pair)
                    result.mappings_created += 1

        active_session.commit()
        return result
    except SeedConflictError:
        # Explicit rollback on preflight conflict detection so session remains clean
        active_session.rollback()
        raise
    except Exception:
        active_session.rollback()
        raise


@click.command('seed-rbac')
@with_appcontext
def seed_rbac_command():
    """Seed foundational GGX system roles, permissions, and mappings."""
    try:
        result = seed_rbac()
    except SeedConflictError as exc:
        click.echo("RBAC seeding aborted due to existing record conflicts:", err=True)
        for conflict in exc.conflicts:
            click.echo(f"  - CONFLICT: {conflict}", err=True)
        raise click.exceptions.Exit(1)

    click.echo(
        f"RBAC seed complete: "
        f"roles(created={result.roles_created}, reused={result.roles_reused}), "
        f"permissions(created={result.permissions_created}, reused={result.permissions_reused}), "
        f"mappings(created={result.mappings_created}, existing={result.mappings_existing})"
    )


def register_cli_commands(app) -> None:
    """Register database seeding CLI commands with the Flask application."""
    app.cli.add_command(seed_rbac_command)
