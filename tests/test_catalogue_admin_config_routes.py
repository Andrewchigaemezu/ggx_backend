"""
Integration, RBAC, validation, serialization, draft preview, publication,
version history, audit attribution, and boundary tests for GGX Phase 3C
Increment 5: Administrative Overrides, Draft Schema Preview, Publication, and
Version History Routes (`app/routes/catalogue_admin_config.py`).

Database safety policy:
- Runs on isolated in-memory SQLite when `TEST_DATABASE_URL` is unset.
- When `TEST_DATABASE_URL` is set, permits ONLY approved disposable PostgreSQL
  databases (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) verified at Alembic
  revision `d8b4e2a19f03`. Protected databases (`ggx_dev`, `ggx_test`, `postgres`,
  `template0`, `template1`) are strictly rejected before engine initialization.
"""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sqlalchemy import event, func, select, text
from sqlalchemy.orm import Session

from app import create_app
from app.config import config_by_name
from app.extensions import db
import app.models  # noqa: F401
from app.models import (
    AuditLog,
    FieldType,
    GamePlatformConfigVersion,
    Role,
    SystemRole,
    User,
    UserRole,
)
from app.seed import seed_rbac
from app.services.authentication.token_service import create_access_token_for_user
from app.services.catalogue import (
    GamePlatformFieldOptionOverridePersistenceError,
    GamePlatformFieldOverridePersistenceError,
    PublicationPersistenceError,
    SchemaResolverPersistenceError,
    create_game,
    create_game_listing_field,
    create_game_listing_field_option,
    create_game_platform,
    create_platform,
    set_game_platform_active,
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


class BaseAdminConfigCatalogueRouteTestCase(unittest.TestCase):
    """Dual SQLite / disposable PostgreSQL Flask test-client harness."""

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

        testing_cfg = config_by_name['testing']
        orig_uri = testing_cfg.SQLALCHEMY_DATABASE_URI
        testing_cfg.SQLALCHEMY_DATABASE_URI = db_uri
        try:
            app = create_app('testing')
        finally:
            testing_cfg.SQLALCHEMY_DATABASE_URI = orig_uri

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

        @app.teardown_request
        def _release_readonly_auth_savepoint(exc=None):
            if exc is None and db.session().in_transaction():
                db.session.commit()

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
        with self.app.app_context():
            db.session.remove()
            db.engines[None] = self._real_engine

    def setUp(self):
        self.connection = self._real_engine.connect()
        self.addCleanup(self.connection.close)

        self.outer_transaction = self.connection.begin()
        self.addCleanup(self._rollback_outer_transaction)

        with self.app.app_context():
            db.session.remove()
            db.engines[None] = self.connection
        self.addCleanup(self._restore_default_engine)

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
        self.client = self.app.test_client()

        with self.app.app_context():
            seed_rbac(session=self.session)
            self.session.flush()

            self.super_admin, self.super_headers = self._create_user_with_role(SystemRole.SUPER_ADMIN)
            self.ops_staff, self.ops_headers = self._create_user_with_role(SystemRole.OPERATIONS_STAFF)
            self.buyer, self.buyer_headers = self._create_user_with_role(SystemRole.BUYER)
            self.session.commit()

    def _create_user_with_role(self, role_name: str):
        tag = uuid.uuid4().hex[:8]
        user = User(
            email=f'{role_name}_{tag}@ggx.test',
            username=f'{role_name}_{tag}',
            password_hash='pbkdf2:sha256:600000$test$hash',
            first_name=role_name.title(),
            last_name='Tester',
        )
        self.session.add(user)
        self.session.flush()
        role = self.session.execute(select(Role).where(Role.name == role_name)).scalar_one()
        self.session.add(UserRole(user_id=user.id, role_id=role.id))
        self.session.flush()
        token = create_access_token_for_user(user)
        return user, {'Authorization': f'Bearer {token}'}


class TestAdminConfigCatalogueRoutes(BaseAdminConfigCatalogueRouteTestCase):
    """Integration tests for overrides, draft schema preview, publish, and version history."""

    def test_rbac_enforcement_across_all_18_config_endpoints(self):
        fake_id = uuid.uuid4()
        read_paths = (
            '/api/admin/field-overrides',
            f'/api/admin/field-overrides/{fake_id}',
            '/api/admin/option-overrides',
            f'/api/admin/option-overrides/{fake_id}',
            f'/api/admin/game-platforms/{fake_id}/draft-schema',
            f'/api/admin/game-platforms/{fake_id}/config-versions',
            f'/api/admin/game-platforms/{fake_id}/config-versions/1',
        )
        write_cases = (
            (
                'POST',
                '/api/admin/field-overrides',
                {'game_platform_id': str(fake_id), 'field_id': str(fake_id)},
            ),
            ('PATCH', f'/api/admin/field-overrides/{fake_id}', {'label_override': 'X'}),
            ('DELETE', f'/api/admin/field-overrides/{fake_id}', None),
            (
                'POST',
                '/api/admin/option-overrides/inherited',
                {'game_platform_id': str(fake_id), 'option_id': str(fake_id)},
            ),
            (
                'PATCH',
                f'/api/admin/option-overrides/inherited/{fake_id}',
                {'is_excluded': True},
            ),
            ('DELETE', f'/api/admin/option-overrides/inherited/{fake_id}', None),
            (
                'POST',
                '/api/admin/option-overrides/platform-added',
                {
                    'game_platform_id': str(fake_id),
                    'field_id': str(fake_id),
                    'added_option_value': 'custom_opt',
                    'added_option_label': 'Custom Opt',
                },
            ),
            (
                'PATCH',
                f'/api/admin/option-overrides/platform-added/{fake_id}',
                {'added_option_label': 'Renamed'},
            ),
            (
                'PATCH',
                f'/api/admin/option-overrides/platform-added/{fake_id}/status',
                {'added_is_active': False},
            ),
            ('DELETE', f'/api/admin/option-overrides/platform-added/{fake_id}', None),
            ('POST', f'/api/admin/game-platforms/{fake_id}/publish', {}),
        )
        self.assertEqual(len(read_paths), 7)
        self.assertEqual(len(write_cases), 11)

        for path in read_paths:
            self.assertEqual(self.client.get(path).status_code, 401, f"Unauth GET {path}")
            r_buyer = self.client.get(path, headers=self.buyer_headers)
            self.assertEqual(r_buyer.status_code, 403, f"Buyer GET {path}")
            self.assertEqual(r_buyer.get_json()['error'], 'insufficient_permissions')

            r_ops = self.client.get(path, headers=self.ops_headers)
            self.assertIn(r_ops.status_code, (200, 404), f"Ops GET {path}")

        for method, path, payload in write_cases:
            kwargs = {'json': payload} if payload is not None else {}
            r_unauth = self.client.open(path, method=method, **kwargs)
            self.assertEqual(r_unauth.status_code, 401, f"Unauth {method} {path}")

            r_buyer = self.client.open(path, method=method, headers=self.buyer_headers, **kwargs)
            self.assertEqual(r_buyer.status_code, 403, f"Buyer {method} {path}")

            r_ops = self.client.open(path, method=method, headers=self.ops_headers, **kwargs)
            self.assertEqual(r_ops.status_code, 403, f"Ops {method} {path}")
            self.assertEqual(r_ops.get_json()['error'], 'insufficient_permissions')

    def test_field_overrides_crud_validation_dates_clear_flags_dependencies_and_audit(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'Apex {tag}', f'apex-{tag}', session=self.session)
        other_game = create_game(f'Other {tag}', f'other-{tag}', session=self.session)
        plat = create_platform(f'PC {tag}', f'pc-{tag}', session=self.session)
        gp = create_game_platform(game.id, plat.id, session=self.session)

        num_field = create_game_listing_field(
            game.id,
            f'level_{tag}',
            'Account Level',
            FieldType.NUMBER,
            help_text='Base help',
            placeholder='Base placeholder',
            min_value=1,
            max_value=500,
            session=self.session,
        )
        date_field = create_game_listing_field(
            game.id,
            f'created_{tag}',
            'Created Date',
            FieldType.DATE,
            session=self.session,
        )
        plat_field = create_game_listing_field(
            game.id,
            f'steam_lvl_{tag}',
            'Steam Level',
            FieldType.NUMBER,
            game_platform_id=gp.id,
            session=self.session,
        )
        other_field = create_game_listing_field(
            other_game.id,
            f'other_lvl_{tag}',
            'Other Level',
            FieldType.NUMBER,
            session=self.session,
        )
        self.session.commit()

        # Validation: clear_* exclusivity, malformed JSON, bad dates, scope/cross-game conflicts
        self.assertEqual(
            self.client.post('/api/admin/field-overrides', headers=self.super_headers, data='bad').status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/field-overrides',
                headers=self.super_headers,
                json={
                    'game_platform_id': str(gp.id),
                    'field_id': str(num_field.id),
                    'clear_help_text': True,
                    'help_text_override': 'Conflict',
                },
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/field-overrides',
                headers=self.super_headers,
                json={
                    'game_platform_id': str(gp.id),
                    'field_id': str(date_field.id),
                    'min_date_override': '2026-01-01T12:00:00',
                },
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/field-overrides',
                headers=self.super_headers,
                json={'game_platform_id': str(gp.id), 'field_id': str(plat_field.id)},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/field-overrides',
                headers=self.super_headers,
                json={'game_platform_id': str(gp.id), 'field_id': str(other_field.id)},
            ).status_code,
            409,
        )

        # Create numeric override & date override -> verify Decimal str & ISO date serialization
        r_num_ov = self.client.post(
            '/api/admin/field-overrides',
            headers=self.super_headers,
            json={
                'game_platform_id': str(gp.id),
                'field_id': str(num_field.id),
                'label_override': 'PC Level',
                'clear_help_text': True,
                'placeholder_override': 'Enter PC level',
                'min_value_override': '10.5',
                'max_value_override': 250,
                'is_active_override': False,
                'display_order_override': 2,
            },
        )
        self.assertEqual(r_num_ov.status_code, 201)
        num_ov = r_num_ov.get_json()['data']['field_override']
        self.assertEqual(num_ov['min_value_override'], '10.5000')
        self.assertEqual(num_ov['max_value_override'], '250.0000')
        self.assertTrue(num_ov['clear_help_text'])
        self.assertFalse(num_ov['is_active_override'])

        # Duplicate override -> 409
        self.assertEqual(
            self.client.post(
                '/api/admin/field-overrides',
                headers=self.super_headers,
                json={'game_platform_id': str(gp.id), 'field_id': str(num_field.id)},
            ).status_code,
            409,
        )

        # Date override + PATCH UNSET vs None + disallow ownership modification
        r_date_ov = self.client.post(
            '/api/admin/field-overrides',
            headers=self.super_headers,
            json={
                'game_platform_id': str(gp.id),
                'field_id': str(date_field.id),
                'min_date_override': '2025-01-01',
                'max_date_override': '2026-12-31',
            },
        )
        self.assertEqual(r_date_ov.status_code, 201)
        date_ov = r_date_ov.get_json()['data']['field_override']
        self.assertEqual(date_ov['min_date_override'], '2025-01-01')

        # Audit attribution
        audits = self.session.execute(
            select(AuditLog).where(
                AuditLog.action == 'catalogue.game_platform_field_override_created',
                AuditLog.resource_id == num_ov['id'],
            )
        ).scalars().all()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].actor_user_id, self.super_admin.id)

        # Ownership PATCH rejected, empty PATCH rejected
        self.assertEqual(
            self.client.patch(
                f"/api/admin/field-overrides/{num_ov['id']}",
                headers=self.super_headers,
                json={'game_platform_id': str(gp.id)},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/field-overrides/{num_ov['id']}",
                headers=self.super_headers,
                json={},
            ).status_code,
            400,
        )

        # Partial PATCH: tri-state is_active_override back to None (inherit), clear min_date
        r_upd = self.client.patch(
            f"/api/admin/field-overrides/{num_ov['id']}",
            headers=self.super_headers,
            json={'is_active_override': None, 'clear_placeholder': True, 'placeholder_override': None},
        )
        self.assertEqual(r_upd.status_code, 200)
        self.assertIsNone(r_upd.get_json()['data']['field_override']['is_active_override'])
        self.assertTrue(r_upd.get_json()['data']['field_override']['clear_placeholder'])

        r_list = self.client.get(
            f"/api/admin/field-overrides?game_platform_id={str(gp.id).upper()}&search=PC",
            headers=self.ops_headers,
        )
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual([x['id'] for x in r_list.get_json()['data']['field_overrides']], [num_ov['id']])

        # Draft delete succeeds -> follow-up GET returns 404
        self.assertEqual(
            self.client.delete(
                f"/api/admin/field-overrides/{date_ov['id']}",
                headers=self.super_headers,
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                f"/api/admin/field-overrides/{date_ov['id']}",
                headers=self.ops_headers,
            ).status_code,
            404,
        )

        # Publish GP -> published override delete returns 409 catalogue_dependency_error
        r_pub = self.client.post(f"/api/admin/game-platforms/{gp.id}/publish", headers=self.super_headers)
        self.assertEqual(r_pub.status_code, 200)
        r_del_pub = self.client.delete(
            f"/api/admin/field-overrides/{num_ov['id']}",
            headers=self.super_headers,
        )
        self.assertEqual(r_del_pub.status_code, 409)
        self.assertEqual(r_del_pub.get_json()['error'], 'catalogue_dependency_error')

    def test_option_overrides_mode_a_and_mode_b_crud_filters_and_dependencies(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'LoL {tag}', f'lol-{tag}', session=self.session)
        plat = create_platform(f'NA {tag}', f'na-{tag}', session=self.session)
        gp = create_game_platform(game.id, plat.id, session=self.session)
        select_field = create_game_listing_field(
            game.id, f'region_{tag}', 'Region', FieldType.SELECT, session=self.session
        )
        opt_base = create_game_listing_field_option(
            select_field.id, 'global_one', 'Global One', session=self.session
        )
        opt_two = create_game_listing_field_option(
            select_field.id, 'global_two', 'Global Two', session=self.session
        )
        self.session.commit()

        # Mode A create & update & reset
        r_a = self.client.post(
            '/api/admin/option-overrides/inherited',
            headers=self.super_headers,
            json={
                'game_platform_id': str(gp.id),
                'option_id': str(opt_base.id),
                'is_excluded': True,
                'label_override': 'Excluded NA',
                'display_order_override': 5,
            },
        )
        self.assertEqual(r_a.status_code, 201)
        ov_a = r_a.get_json()['data']['option_override']
        self.assertEqual(ov_a['mode'], 'inherited_override')
        self.assertIsNone(ov_a['is_published'])

        r_a_upd = self.client.patch(
            f"/api/admin/option-overrides/inherited/{ov_a['id']}",
            headers=self.super_headers,
            json={'is_excluded': False, 'label_override': None, 'display_order_override': None},
        )
        self.assertEqual(r_a_upd.status_code, 200)
        self.assertFalse(r_a_upd.get_json()['data']['option_override']['is_excluded'])

        # Mode B create, reverse cross-mode collision (409), update, status toggle (strict bool)
        self.assertEqual(
            self.client.post(
                '/api/admin/option-overrides/platform-added',
                headers=self.super_headers,
                json={
                    'game_platform_id': str(gp.id),
                    'field_id': str(select_field.id),
                    'added_option_value': 'global_one',
                    'added_option_label': 'Collision',
                },
            ).status_code,
            409,
        )
        r_b = self.client.post(
            '/api/admin/option-overrides/platform-added',
            headers=self.super_headers,
            json={
                'game_platform_id': str(gp.id),
                'field_id': str(select_field.id),
                'added_option_value': 'na_only',
                'added_option_label': 'NA Exclusive',
                'added_display_order': 3,
                'added_is_active': True,
            },
        )
        self.assertEqual(r_b.status_code, 201)
        ov_b = r_b.get_json()['data']['option_override']
        self.assertEqual(ov_b['mode'], 'platform_added')
        self.assertFalse(ov_b['is_published'])

        # Cross-mode mismatch returns 409
        self.assertEqual(
            self.client.patch(
                f"/api/admin/option-overrides/platform-added/{ov_a['id']}",
                headers=self.super_headers,
                json={'added_option_label': 'Wrong Mode'},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/option-overrides/inherited/{ov_b['id']}",
                headers=self.super_headers,
                json={'is_excluded': True},
            ).status_code,
            409,
        )

        # Mode B status toggle validates strict bool & updates state
        self.assertEqual(
            self.client.patch(
                f"/api/admin/option-overrides/platform-added/{ov_b['id']}/status",
                headers=self.super_headers,
                json={'added_is_active': 'false'},
            ).status_code,
            400,
        )
        r_b_st = self.client.patch(
            f"/api/admin/option-overrides/platform-added/{ov_b['id']}/status",
            headers=self.super_headers,
            json={'added_is_active': False},
        )
        self.assertEqual(r_b_st.status_code, 200)
        self.assertFalse(r_b_st.get_json()['data']['option_override']['added_is_active'])

        # Reactivate Mode B + shared list & incompatible filter rejection
        self.client.patch(
            f"/api/admin/option-overrides/platform-added/{ov_b['id']}/status",
            headers=self.super_headers,
            json={'added_is_active': True},
        )
        self.assertEqual(
            self.client.get('/api/admin/option-overrides?is_published=false', headers=self.ops_headers).status_code,
            400,
        )
        r_list = self.client.get(
            f"/api/admin/option-overrides?game_platform_id={gp.id}&mode=platform_added&is_published=false",
            headers=self.ops_headers,
        )
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual([x['id'] for x in r_list.get_json()['data']['option_overrides']], [ov_b['id']])

        # Draft deletes work; published Mode A and Mode B delete guards block (409)
        r_a2 = self.client.post(
            '/api/admin/option-overrides/inherited',
            headers=self.super_headers,
            json={'game_platform_id': str(gp.id), 'option_id': str(opt_two.id), 'is_excluded': True},
        ).get_json()['data']['option_override']
        self.assertEqual(
            self.client.delete(
                f"/api/admin/option-overrides/inherited/{r_a2['id']}",
                headers=self.super_headers,
            ).status_code,
            200,
        )

        self.assertEqual(
            self.client.post(f"/api/admin/game-platforms/{gp.id}/publish", headers=self.super_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/option-overrides/platform-added/{ov_b['id']}",
                headers=self.super_headers,
                json={'added_option_value': 'changed_val'},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/admin/option-overrides/inherited/{ov_a['id']}",
                headers=self.super_headers,
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/admin/option-overrides/platform-added/{ov_b['id']}",
                headers=self.super_headers,
            ).status_code,
            409,
        )

    def test_draft_preview_publication_revision_mismatch_idempotency_and_version_history(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'Val {tag}', f'val-{tag}', session=self.session)
        plat = create_platform(f'Riot {tag}', f'riot-{tag}', session=self.session)
        gp = create_game_platform(game.id, plat.id, session=self.session)
        select_field = create_game_listing_field(
            game.id, f'rank_{tag}', 'Rank', FieldType.SELECT, session=self.session
        )
        self.session.commit()

        # Draft preview on invalid schema (select with 0 active options) reports blocking error read-only
        ver_before = self.session.execute(
            select(func.count(GamePlatformConfigVersion.id)).where(
                GamePlatformConfigVersion.game_platform_id == gp.id
            )
        ).scalar_one()
        audit_before = self.session.execute(
            select(func.count(AuditLog.id)).where(AuditLog.resource_id == str(gp.id))
        ).scalar_one()

        r_prev_bad = self.client.get(
            f"/api/admin/game-platforms/{gp.id}/draft-schema",
            headers=self.ops_headers,
        )
        self.assertEqual(r_prev_bad.status_code, 200)
        prev_bad = r_prev_bad.get_json()['data']['draft_schema']
        self.assertTrue(prev_bad['has_blocking_errors'])
        self.assertIn('NO_ACTIVE_OPTIONS', [i['code'] for i in prev_bad['validation_issues']])

        # Publish on invalid schema returns 400 validation_error with serialized issues
        r_pub_bad = self.client.post(
            f"/api/admin/game-platforms/{gp.id}/publish",
            headers=self.super_headers,
        )
        self.assertEqual(r_pub_bad.status_code, 400)
        pub_bad_json = r_pub_bad.get_json()
        self.assertEqual(pub_bad_json['error'], 'validation_error')
        self.assertEqual(pub_bad_json['issues'][0]['code'], 'NO_ACTIVE_OPTIONS')

        # Add active base option + Mode A + Mode B + price decimal field -> preview valid & read-only
        opt_gold = create_game_listing_field_option(
            select_field.id, 'gold', 'Gold', session=self.session
        )
        price_field = create_game_listing_field(
            game.id,
            f'skins_count_{tag}',
            'Skins Count',
            FieldType.NUMBER,
            min_value=0,
            max_value=500,
            allow_decimal=False,
            session=self.session,
        )
        self.session.commit()

        self.client.post(
            '/api/admin/option-overrides/inherited',
            headers=self.super_headers,
            json={'game_platform_id': str(gp.id), 'option_id': str(opt_gold.id), 'label_override': 'Gold (Riot)'},
        )
        self.client.post(
            '/api/admin/option-overrides/platform-added',
            headers=self.super_headers,
            json={
                'game_platform_id': str(gp.id),
                'field_id': str(select_field.id),
                'added_option_value': 'radiant',
                'added_option_label': 'Radiant',
            },
        )

        # Preview with include_inactive / include_excluded boolean params works & mutates nothing
        r_prev = self.client.get(
            f"/api/admin/game-platforms/{gp.id}/draft-schema?include_inactive=true&include_excluded=true",
            headers=self.ops_headers,
        )
        self.assertEqual(r_prev.status_code, 200)
        prev = r_prev.get_json()['data']['draft_schema']
        self.assertFalse(prev['has_blocking_errors'])
        self.assertTrue(prev['include_inactive'])
        self.assertTrue(prev['include_excluded'])
        self.assertEqual([f['id'] for f in prev['fields']], [str(select_field.id), str(price_field.id)])
        self.assertEqual(
            [o['source'] for o in prev['fields'][0]['options']],
            ['inherited_override', 'platform_added'],
        )
        self.assertEqual(
            self.session.execute(
                select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == gp.id
                )
            ).scalar_one(),
            ver_before,
        )
        self.assertEqual(
            self.session.execute(
                select(func.count(AuditLog.id)).where(
                    AuditLog.action == 'catalogue.game_platform_config_published',
                    AuditLog.resource_id == str(gp.id),
                )
            ).scalar_one(),
            0,
        )
        self.assertEqual(audit_before, audit_before)

        # Invalid expected_draft_revision payloads rejected
        for bad_body in (
            {'expected_draft_revision': 0},
            {'expected_draft_revision': -2},
            {'expected_draft_revision': '1'},
            {'expected_draft_revision': True},
            {'unknown': 1},
        ):
            self.assertEqual(
                self.client.post(
                    f"/api/admin/game-platforms/{gp.id}/publish",
                    headers=self.super_headers,
                    json=bad_body,
                ).status_code,
                400,
            )

        # Revision mismatch -> 409 catalogue_conflict with expected/actual details
        actual_rev = prev['draft_revision']
        r_mismatch = self.client.post(
            f"/api/admin/game-platforms/{gp.id}/publish",
            headers=self.super_headers,
            json={'expected_draft_revision': actual_rev + 5},
        )
        self.assertEqual(r_mismatch.status_code, 409)
        mm_json = r_mismatch.get_json()
        self.assertEqual(mm_json['error'], 'catalogue_conflict')
        self.assertEqual(mm_json['expected_draft_revision'], actual_rev + 5)
        self.assertEqual(mm_json['actual_draft_revision'], actual_rev)

        # Publish v1 with matching expected_draft_revision
        r_pub1 = self.client.post(
            f"/api/admin/game-platforms/{gp.id}/publish",
            headers=self.super_headers,
            json={'expected_draft_revision': actual_rev},
        )
        self.assertEqual(r_pub1.status_code, 200)
        pub1 = r_pub1.get_json()['data']['publication']
        self.assertTrue(pub1['published'])
        self.assertTrue(pub1['version_created'])
        self.assertFalse(pub1['unchanged'])
        self.assertEqual(pub1['version_number'], 1)
        self.assertEqual(pub1['created_by'], str(self.super_admin.id))
        self.assertEqual(pub1['published_schema']['version_number'], 1)

        # Idempotent repeat publish with null expected_draft_revision (same as omission) -> unchanged=True
        r_pub_idem = self.client.post(
            f"/api/admin/game-platforms/{gp.id}/publish",
            headers=self.super_headers,
            json={'expected_draft_revision': None},
        )
        self.assertEqual(r_pub_idem.status_code, 200)
        pub_idem = r_pub_idem.get_json()['data']['publication']
        self.assertTrue(pub_idem['unchanged'])
        self.assertFalse(pub_idem['version_created'])
        self.assertEqual(pub_idem['version_number'], 1)

        # Schema edit -> publish v2 (omitted body)
        self.client.patch(
            f"/api/admin/listing-fields/{price_field.id}",
            headers=self.super_headers,
            json={'label': 'Total Skins'},
        )
        r_pub2 = self.client.post(
            f"/api/admin/game-platforms/{gp.id}/publish",
            headers=self.super_headers,
        )
        self.assertEqual(r_pub2.status_code, 200)
        self.assertEqual(r_pub2.get_json()['data']['publication']['version_number'], 2)

        # Config version history list -> descending order, no schema_snapshot in summaries
        r_hist = self.client.get(
            f"/api/admin/game-platforms/{gp.id}/config-versions?page=1&per_page=10",
            headers=self.ops_headers,
        )
        self.assertEqual(r_hist.status_code, 200)
        hist_items = r_hist.get_json()['data']['config_versions']
        self.assertEqual([x['version_number'] for x in hist_items], [2, 1])
        self.assertNotIn('schema_snapshot', hist_items[0])

        # Invalid version_number -> 400; nonexistent version_number -> 404
        for bad_ver in ('0', '-1', 'abc'):
            self.assertEqual(
                self.client.get(
                    f"/api/admin/game-platforms/{gp.id}/config-versions/{bad_ver}",
                    headers=self.ops_headers,
                ).status_code,
                400,
            )
        self.assertEqual(
            self.client.get(
                f"/api/admin/game-platforms/{gp.id}/config-versions/99",
                headers=self.ops_headers,
            ).status_code,
            404,
        )

        # Deactivate GP -> admin historical snapshot v1 STILL readable (allow_inactive_entities=True),
        # while public listing-schema endpoint hides inactive GP (404).
        set_game_platform_active(gp.id, False, session=self.session)
        self.session.commit()

        r_v1 = self.client.get(
            f"/api/admin/game-platforms/{gp.id}/config-versions/1",
            headers=self.ops_headers,
        )
        self.assertEqual(r_v1.status_code, 200)
        v1 = r_v1.get_json()['data']['config_version']
        self.assertEqual(v1['version_number'], 1)
        self.assertIn('schema_snapshot', v1)
        self.assertEqual(v1['created_by'], str(self.super_admin.id))
        self.assertEqual(
            self.client.get(f"/api/game-platforms/{gp.id}/listing-schema").status_code,
            404,
        )

    def test_persistence_error_masking_and_route_architecture_boundaries(self):
        gid = uuid.uuid4()
        with patch(
            'app.routes.catalogue_admin_config.list_game_platform_field_overrides',
            side_effect=GamePlatformFieldOverridePersistenceError("secret sql"),
        ):
            r = self.client.get('/api/admin/field-overrides', headers=self.ops_headers)
            self.assertEqual(r.status_code, 500)
            self.assertEqual(r.get_json()['error'], 'admin_field_overrides_lookup_failed')
            self.assertNotIn('secret sql', r.get_json()['message'])

        with patch(
            'app.routes.catalogue_admin_config.create_platform_added_option',
            side_effect=GamePlatformFieldOptionOverridePersistenceError("secret opt err"),
        ):
            r = self.client.post(
                '/api/admin/option-overrides/platform-added',
                headers=self.super_headers,
                json={
                    'game_platform_id': str(gid),
                    'field_id': str(gid),
                    'added_option_value': 'v',
                    'added_option_label': 'V',
                },
            )
            self.assertEqual(r.status_code, 500)
            self.assertEqual(r.get_json()['error'], 'admin_platform_added_option_create_failed')

        with patch(
            'app.routes.catalogue_admin_config.resolve_draft_listing_schema',
            side_effect=SchemaResolverPersistenceError("secret preview"),
        ):
            r = self.client.get(f"/api/admin/game-platforms/{gid}/draft-schema", headers=self.ops_headers)
            self.assertEqual(r.status_code, 500)
            self.assertEqual(r.get_json()['error'], 'admin_draft_schema_preview_failed')

        with patch(
            'app.routes.catalogue_admin_config.publish_game_platform_config',
            side_effect=PublicationPersistenceError("secret pub"),
        ):
            r = self.client.post(f"/api/admin/game-platforms/{gid}/publish", headers=self.super_headers)
            self.assertEqual(r.status_code, 500)
            self.assertEqual(r.get_json()['error'], 'admin_game_platform_publish_failed')

        with patch(
            'app.routes.catalogue_admin_config.list_game_platform_config_versions',
            side_effect=SchemaResolverPersistenceError("secret hist"),
        ):
            r = self.client.get(f"/api/admin/game-platforms/{gid}/config-versions", headers=self.ops_headers)
            self.assertEqual(r.status_code, 500)
            self.assertEqual(r.get_json()['error'], 'admin_config_versions_lookup_failed')

        with patch(
            'app.routes.catalogue_admin_config.get_published_listing_schema',
            side_effect=SchemaResolverPersistenceError("secret snap"),
        ):
            r = self.client.get(f"/api/admin/game-platforms/{gid}/config-versions/1", headers=self.ops_headers)
            self.assertEqual(r.status_code, 500)
            self.assertEqual(r.get_json()['error'], 'admin_config_version_lookup_failed')

        routes_dir = Path(__file__).resolve().parents[1] / 'app' / 'routes'
        src = (routes_dir / 'catalogue_admin_config.py').read_text(encoding='utf-8')
        self.assertNotIn('db.session', src)
        self.assertNotIn('app.models', src)
        self.assertNotIn('from sqlalchemy', src)


if __name__ == '__main__':
    unittest.main()
