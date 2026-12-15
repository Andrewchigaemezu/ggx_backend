"""
Integration, RBAC, validation, serialization, scoping, dependency, audit, and
boundary tests for GGX Phase 3C Increment 4: Administrative Listing Field and
Field-Option CRUD Routes (`app/routes/catalogue_admin_fields.py`).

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

from sqlalchemy import event, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app import create_app
from app.config import config_by_name
from app.extensions import db
import app.models  # noqa: F401
from app.models import AuditLog, Role, SystemRole, User, UserRole
from app.seed import seed_rbac
from app.services.authentication.token_service import create_access_token_for_user
from app.services.catalogue import (
    GameListingFieldOptionPersistenceError,
    GameListingFieldPersistenceError,
    create_game,
    create_game_platform,
    create_inherited_option_override,
    create_platform,
    get_game_listing_field_option,
    list_game_listing_field_options,
    publish_game_platform_config,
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


class BaseAdminFieldCatalogueRouteTestCase(unittest.TestCase):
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


class TestAdminFieldAndOptionRoutes(BaseAdminFieldCatalogueRouteTestCase):
    """Integration tests for admin listing fields and field options endpoints."""

    def test_rbac_enforcement_across_all_12_field_and_option_endpoints(self):
        fake_field_id = uuid.uuid4()
        fake_option_id = uuid.uuid4()

        read_paths = (
            '/api/admin/listing-fields',
            f'/api/admin/listing-fields/{fake_field_id}',
            f'/api/admin/listing-fields/{fake_field_id}/options',
            f'/api/admin/listing-fields/{fake_field_id}/options/{fake_option_id}',
        )
        write_cases = (
            (
                'POST',
                '/api/admin/listing-fields',
                {
                    'game_id': str(uuid.uuid4()),
                    'field_key': 'ign',
                    'label': 'IGN',
                    'field_type': 'text',
                },
            ),
            ('PATCH', f'/api/admin/listing-fields/{fake_field_id}', {'label': 'Updated'}),
            ('PATCH', f'/api/admin/listing-fields/{fake_field_id}/status', {'is_active': False}),
            ('DELETE', f'/api/admin/listing-fields/{fake_field_id}', None),
            (
                'POST',
                f'/api/admin/listing-fields/{fake_field_id}/options',
                {'option_value': 'gold', 'option_label': 'Gold'},
            ),
            (
                'PATCH',
                f'/api/admin/listing-fields/{fake_field_id}/options/{fake_option_id}',
                {'option_label': 'Platinum'},
            ),
            (
                'PATCH',
                f'/api/admin/listing-fields/{fake_field_id}/options/{fake_option_id}/status',
                {'is_active': False},
            ),
            (
                'DELETE',
                f'/api/admin/listing-fields/{fake_field_id}/options/{fake_option_id}',
                None,
            ),
        )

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

    def test_admin_fields_crud_validation_dates_filters_published_and_audit(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'Apex {tag}', f'apex-{tag}', session=self.session)
        other_game = create_game(f'Other {tag}', f'other-{tag}', session=self.session)
        plat = create_platform(f'PC {tag}', f'pc-{tag}', session=self.session)
        gp = create_game_platform(game.id, plat.id, session=self.session)
        other_gp = create_game_platform(other_game.id, plat.id, session=self.session)
        self.session.commit()

        # Disallowed create properties (`scope`, `is_active`), malformed JSON, invalid dates
        self.assertEqual(
            self.client.post('/api/admin/listing-fields', headers=self.super_headers, data='{bad').status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/listing-fields',
                headers=self.super_headers,
                json={
                    'game_id': str(game.id),
                    'field_key': 'bad_scope',
                    'label': 'Bad',
                    'field_type': 'text',
                    'scope': 'game',
                },
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/listing-fields',
                headers=self.super_headers,
                json={
                    'game_id': str(game.id),
                    'field_key': 'bad_active',
                    'label': 'Bad',
                    'field_type': 'text',
                    'is_active': False,
                },
            ).status_code,
            400,
        )
        for bad_date in ('2026-01-15T00:00:00', '20260115', '2026-02-30', 20260115, True):
            r_bad_date = self.client.post(
                '/api/admin/listing-fields',
                headers=self.super_headers,
                json={
                    'game_id': str(game.id),
                    'field_key': f'created_on_{tag}',
                    'label': 'Created On',
                    'field_type': 'date',
                    'min_date': bad_date,
                },
            )
            self.assertEqual(r_bad_date.status_code, 400, f"bad_date={bad_date!r}")
            self.assertEqual(r_bad_date.get_json()['error'], 'validation_error')

        # Cross-game game_platform_id rejected -> 400
        r_cross = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={
                'game_id': str(game.id),
                'game_platform_id': str(other_gp.id),
                'field_key': 'mismatch',
                'label': 'Mismatch',
                'field_type': 'text',
            },
        )
        self.assertEqual(r_cross.status_code, 400)

        # Create common date field + platform-specific numeric field + common text field
        r_date = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={
                'game_id': str(game.id),
                'field_key': f'season_date_{tag}',
                'label': 'Season Date',
                'field_type': 'date',
                'help_text': 'Pick date',
                'min_date': '2025-01-01',
                'max_date': '2026-12-31',
                'display_order': 2,
            },
        )
        self.assertEqual(r_date.status_code, 201)
        date_dto = r_date.get_json()['data']['listing_field']
        self.assertEqual(date_dto['scope'], 'game')
        self.assertIsNone(date_dto['game_platform_id'])
        self.assertEqual(date_dto['min_date'], '2025-01-01')
        self.assertEqual(date_dto['max_date'], '2026-12-31')
        self.assertTrue(date_dto['is_active'])
        self.assertFalse(date_dto['is_published'])

        # Audit attribution check
        created_audits = self.session.execute(
            select(AuditLog).where(
                AuditLog.action == 'catalogue.game_listing_field_created',
                AuditLog.resource_id == date_dto['id'],
            )
        ).scalars().all()
        self.assertEqual(len(created_audits), 1)
        self.assertEqual(created_audits[0].actor_user_id, self.super_admin.id)

        r_num = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={
                'game_id': str(game.id),
                'game_platform_id': str(gp.id),
                'field_key': f'mmr_rating_{tag}',
                'label': 'MMR 100%_val',
                'field_type': 'number',
                'min_value': '10.5',
                'max_value': 9999,
                'allow_decimal': True,
                'is_required': True,
                'display_order': 1,
            },
        )
        self.assertEqual(r_num.status_code, 201)
        num_dto = r_num.get_json()['data']['listing_field']
        self.assertEqual(num_dto['scope'], 'game_platform')
        self.assertEqual(num_dto['game_platform_id'], str(gp.id))
        self.assertEqual(num_dto['min_value'], '10.5000')
        self.assertEqual(num_dto['max_value'], '9999.0000')

        # Duplicate field_key in same scope -> 409 catalogue_conflict
        r_dup = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={
                'game_id': str(game.id),
                'field_key': f'SEASON_DATE_{tag}',
                'label': 'Dup Date',
                'field_type': 'date',
            },
        )
        self.assertEqual(r_dup.status_code, 409)
        self.assertEqual(r_dup.get_json()['error'], 'catalogue_conflict')

        # Partial PATCH preserving UNSET and clearing nullable fields via null
        r_patch = self.client.patch(
            f"/api/admin/listing-fields/{date_dto['id']}",
            headers=self.super_headers,
            json={'help_text': None, 'min_date': None, 'label': 'Updated Season Date'},
        )
        self.assertEqual(r_patch.status_code, 200)
        patched = r_patch.get_json()['data']['listing_field']
        self.assertIsNone(patched['help_text'])
        self.assertIsNone(patched['min_date'])
        self.assertEqual(patched['max_date'], '2026-12-31')
        self.assertEqual(patched['label'], 'Updated Season Date')

        # Ownership & empty PATCH rejected
        self.assertEqual(
            self.client.patch(
                f"/api/admin/listing-fields/{date_dto['id']}",
                headers=self.super_headers,
                json={'game_id': str(other_game.id)},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/listing-fields/{date_dto['id']}",
                headers=self.super_headers,
                json={},
            ).status_code,
            400,
        )

        # Status toggle with invalid bool -> 400, valid bool -> 200
        self.assertEqual(
            self.client.patch(
                f"/api/admin/listing-fields/{num_dto['id']}/status",
                headers=self.super_headers,
                json={'is_active': 'false'},
            ).status_code,
            400,
        )
        r_deact = self.client.patch(
            f"/api/admin/listing-fields/{num_dto['id']}/status",
            headers=self.super_headers,
            json={'is_active': False},
        )
        self.assertEqual(r_deact.status_code, 200)
        self.assertFalse(r_deact.get_json()['data']['listing_field']['is_active'])

        # Filters + uppercase UUID query normalization + escaped search + pagination validation
        r_list = self.client.get(
            f"/api/admin/listing-fields?game_id={str(game.id).upper()}&scope=game_platform&is_active=false&search=100%25_",
            headers=self.ops_headers,
        )
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(
            [item['id'] for item in r_list.get_json()['data']['listing_fields']],
            [num_dto['id']],
        )
        self.assertEqual(
            self.client.get('/api/admin/listing-fields?page=0', headers=self.ops_headers).status_code,
            400,
        )
        self.assertEqual(
            self.client.get('/api/admin/listing-fields?game_id=not-uuid', headers=self.ops_headers).status_code,
            400,
        )
        self.assertEqual(
            self.client.get('/api/admin/listing-fields?scope=invalid', headers=self.ops_headers).status_code,
            400,
        )

        # Publish GP -> published field blocks key/type update & deletion (409)
        publish_game_platform_config(gp.id, actor_user_id=self.super_admin.id, session=self.session)
        self.session.commit()

        r_pub_edit = self.client.patch(
            f"/api/admin/listing-fields/{date_dto['id']}",
            headers=self.super_headers,
            json={'field_key': 'changed_key'},
        )
        self.assertEqual(r_pub_edit.status_code, 409)
        self.assertEqual(r_pub_edit.get_json()['error'], 'catalogue_conflict')

        r_pub_del = self.client.delete(
            f"/api/admin/listing-fields/{date_dto['id']}",
            headers=self.super_headers,
        )
        self.assertEqual(r_pub_del.status_code, 409)
        self.assertEqual(r_pub_del.get_json()['error'], 'catalogue_dependency_error')

        # Draft field on unpublished game deletes cleanly
        r_draft = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={
                'game_id': str(other_game.id),
                'field_key': f'temp_{tag}',
                'label': 'Temp',
                'field_type': 'boolean',
            },
        )
        draft_id = r_draft.get_json()['data']['listing_field']['id']
        self.assertEqual(
            self.client.delete(f"/api/admin/listing-fields/{draft_id}", headers=self.super_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(f"/api/admin/listing-fields/{draft_id}", headers=self.ops_headers).status_code,
            404,
        )

    def test_admin_options_crud_nested_ownership_dependencies_and_audit(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'LoL {tag}', f'lol-{tag}', session=self.session)
        plat = create_platform(f'EUW {tag}', f'euw-{tag}', session=self.session)
        gp = create_game_platform(game.id, plat.id, session=self.session)
        self.session.commit()

        # Create select field 1, select field 2, and text field
        f1 = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={'game_id': str(game.id), 'field_key': f'rank_{tag}', 'label': 'Rank', 'field_type': 'select'},
        ).get_json()['data']['listing_field']
        f2 = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={'game_id': str(game.id), 'field_key': f'tier_{tag}', 'label': 'Tier', 'field_type': 'select'},
        ).get_json()['data']['listing_field']
        f_text = self.client.post(
            '/api/admin/listing-fields',
            headers=self.super_headers,
            json={'game_id': str(game.id), 'field_key': f'ign_{tag}', 'label': 'IGN', 'field_type': 'text'},
        ).get_json()['data']['listing_field']

        # Missing parent field -> 404 on options list & create; non-choice field -> 409
        missing_fid = uuid.uuid4()
        self.assertEqual(
            self.client.get(f"/api/admin/listing-fields/{missing_fid}/options", headers=self.ops_headers).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/listing-fields/{missing_fid}/options",
                headers=self.super_headers,
                json={'option_value': 'x', 'option_label': 'X'},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                f"/api/admin/listing-fields/{f_text['id']}/options",
                headers=self.super_headers,
                json={'option_value': 'x', 'option_label': 'X'},
            ).status_code,
            409,
        )

        # Create options with deterministic ordering (display_order ASC, option_value ASC, id ASC)
        o_b = self.client.post(
            f"/api/admin/listing-fields/{f1['id']}/options",
            headers=self.super_headers,
            json={'option_value': 'beta_opt', 'option_label': 'Z First Alpha Label', 'display_order': 1},
        )
        self.assertEqual(o_b.status_code, 201)
        o_b_dto = o_b.get_json()['data']['option']

        o_a = self.client.post(
            f"/api/admin/listing-fields/{f1['id']}/options",
            headers=self.super_headers,
            json={'option_value': 'alpha_opt', 'option_label': 'A Second Beta Label', 'display_order': 1},
        )
        self.assertEqual(o_a.status_code, 201)
        o_a_dto = o_a.get_json()['data']['option']

        o_list = self.client.get(
            f"/api/admin/listing-fields/{f1['id']}/options",
            headers=self.ops_headers,
        ).get_json()['data']['options']
        self.assertEqual([item['id'] for item in o_list], [o_a_dto['id'], o_b_dto['id']])

        # Duplicate option_value -> 409
        self.assertEqual(
            self.client.post(
                f"/api/admin/listing-fields/{f1['id']}/options",
                headers=self.super_headers,
                json={'option_value': 'ALPHA_OPT', 'option_label': 'Dup'},
            ).status_code,
            409,
        )

        # Nested cross-field access/modification MUST return 404 without mutating or logging
        audit_before = len(
            self.session.execute(
                select(AuditLog).where(AuditLog.resource_id == o_a_dto['id'])
            ).scalars().all()
        )
        self.assertEqual(
            self.client.get(
                f"/api/admin/listing-fields/{f2['id']}/options/{o_a_dto['id']}",
                headers=self.ops_headers,
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/listing-fields/{f2['id']}/options/{o_a_dto['id']}",
                headers=self.super_headers,
                json={'option_label': 'Hijacked'},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/admin/listing-fields/{f2['id']}/options/{o_a_dto['id']}/status",
                headers=self.super_headers,
                json={'is_active': False},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/admin/listing-fields/{f2['id']}/options/{o_a_dto['id']}",
                headers=self.super_headers,
            ).status_code,
            404,
        )
        o_a_check = self.client.get(
            f"/api/admin/listing-fields/{f1['id']}/options/{o_a_dto['id']}",
            headers=self.ops_headers,
        ).get_json()['data']['option']
        self.assertEqual(o_a_check['option_label'], 'A Second Beta Label')
        self.assertTrue(o_a_check['is_active'])
        audit_after = len(
            self.session.execute(
                select(AuditLog).where(AuditLog.resource_id == o_a_dto['id'])
            ).scalars().all()
        )
        self.assertEqual(audit_before, audit_after)

        # Update + status + audit actor check
        r_upd = self.client.patch(
            f"/api/admin/listing-fields/{f1['id']}/options/{o_a_dto['id']}",
            headers=self.super_headers,
            json={'option_label': 'Alpha Renamed', 'display_order': 0},
        )
        self.assertEqual(r_upd.status_code, 200)
        self.assertEqual(r_upd.get_json()['data']['option']['option_label'], 'Alpha Renamed')

        r_status = self.client.patch(
            f"/api/admin/listing-fields/{f1['id']}/options/{o_b_dto['id']}/status",
            headers=self.super_headers,
            json={'is_active': False},
        )
        self.assertEqual(r_status.status_code, 200)
        self.assertFalse(r_status.get_json()['data']['option']['is_active'])

        # Dependency block: Mode A override on o_b blocks delete (409); field delete blocked too (409)
        create_inherited_option_override(
            gp.id,
            o_b_dto['id'],
            label_override='Override B',
            session=self.session,
        )
        self.session.commit()
        self.assertEqual(
            self.client.delete(
                f"/api/admin/listing-fields/{f1['id']}/options/{o_b_dto['id']}",
                headers=self.super_headers,
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/admin/listing-fields/{f1['id']}",
                headers=self.super_headers,
            ).status_code,
            409,
        )

        # Delete unused draft option on f1, and verify published option immutability/delete block
        o_c = self.client.post(
            f"/api/admin/listing-fields/{f1['id']}/options",
            headers=self.super_headers,
            json={'option_value': 'gamma_opt', 'option_label': 'Gamma'},
        ).get_json()['data']['option']
        self.assertEqual(
            self.client.delete(
                f"/api/admin/listing-fields/{f1['id']}/options/{o_c['id']}",
                headers=self.super_headers,
            ).status_code,
            200,
        )

        self.assertEqual(
            self.client.post(
                f"/api/admin/listing-fields/{f2['id']}/options",
                headers=self.super_headers,
                json={'option_value': 'tier_1', 'option_label': 'Tier 1'},
            ).status_code,
            201,
        )

        publish_game_platform_config(gp.id, actor_user_id=self.super_admin.id, session=self.session)
        self.session.commit()
        self.assertEqual(
            self.client.patch(
                f"/api/admin/listing-fields/{f1['id']}/options/{o_a_dto['id']}",
                headers=self.super_headers,
                json={'option_value': 'renamed_val'},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/admin/listing-fields/{f1['id']}/options/{o_a_dto['id']}",
                headers=self.super_headers,
            ).status_code,
            409,
        )

    def test_persistence_masking_service_read_errors_and_architecture_boundaries(self):
        with patch(
            'app.routes.catalogue_admin_fields.list_game_listing_fields',
            side_effect=GameListingFieldPersistenceError("internal sql leak"),
        ):
            r1 = self.client.get('/api/admin/listing-fields', headers=self.ops_headers)
            self.assertEqual(r1.status_code, 500)
            self.assertEqual(r1.get_json()['error'], 'admin_listing_fields_lookup_failed')
            self.assertNotIn('internal sql', r1.get_json()['message'])

        with patch(
            'app.routes.catalogue_admin_fields.get_game_listing_field_option',
            side_effect=GameListingFieldOptionPersistenceError("db read crash"),
        ):
            r2 = self.client.get(
                f"/api/admin/listing-fields/{uuid.uuid4()}/options/{uuid.uuid4()}",
                headers=self.ops_headers,
            )
            self.assertEqual(r2.status_code, 500)
            self.assertEqual(r2.get_json()['error'], 'admin_listing_field_option_lookup_failed')
            self.assertNotIn('db read crash', r2.get_json()['message'])

        # Verify service-level SQLAlchemyError read wrapping & backward-compatible omission of field_id
        with patch(
            'app.services.catalogue.field_option_service.run_read',
            side_effect=OperationalError("stmt", {}, Exception("conn lost")),
        ):
            with self.assertRaises(GameListingFieldOptionPersistenceError):
                get_game_listing_field_option(uuid.uuid4(), session=self.session)
            with self.assertRaises(GameListingFieldOptionPersistenceError):
                list_game_listing_field_options(session=self.session)

        # Admin fields blueprint exposes only listing-fields and options routes.
        field_rules = [
            rule.rule
            for rule in self.app.url_map.iter_rules()
            if rule.endpoint.startswith('catalogue_admin_fields.')
        ]
        for rule in field_rules:
            self.assertTrue(rule.startswith('/api/admin/listing-fields'), rule)
        self.assertEqual(
            self.client.get('/api/admin/nonexistent-catalogue-resource', headers=self.super_headers).status_code,
            404,
        )

        # Verify parse_optional_uuid_query_param returns canonical lowercase UUID string
        from app.routes._catalogue_http import parse_optional_uuid_query_param
        sample_uid = uuid.uuid4()
        with self.app.test_request_context(f"/?game_id={sample_uid.hex.upper()}"):
            self.assertEqual(parse_optional_uuid_query_param('game_id'), str(sample_uid))

        # Routes never touch db.session or ORM models directly
        routes_dir = Path(__file__).resolve().parents[1] / 'app' / 'routes'
        src = (routes_dir / 'catalogue_admin_fields.py').read_text(encoding='utf-8')
        self.assertNotIn('db.session', src)
        self.assertNotIn('app.models', src)
        self.assertNotIn('from sqlalchemy', src)


if __name__ == '__main__':
    unittest.main()
