"""
Integration, RBAC, serialization, validation, and boundary tests for GGX Phase 3C
Increment 3: Administrative Core Catalogue CRUD Routes (`app/routes/catalogue_admin_core.py`).

Covers:
- Unauthenticated `401` and unauthorized `403` rejections across all 18 admin endpoints
- `catalogue.view_all` (`operations_staff`) read access vs `403` on mutations
- `catalogue.manage` (`super_admin`) create/update/status/delete permissions
- Full CRUD, pagination, filtering, inactive visibility, `UNSET` vs `None`,
  uniqueness conflicts (`409`), dependency blocks (`409`), `404`, `400`, and `500` masking
- Canonical single-event `AuditLog` attribution with `actor_user_id`
- Public Increment 2 isolation & Increment 4/5 scope non-implementation
- Architectural verification confirming routes never touch `db.session` or ORM models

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
from sqlalchemy.orm import Session

from app import create_app
from app.config import config_by_name
from app.extensions import db
import app.models  # noqa: F401
from app.models import AuditLog, FieldType, Role, SystemRole, User, UserRole
from app.seed import seed_rbac
from app.services.authentication.token_service import create_access_token_for_user
from app.services.catalogue import (
    GamePersistenceError,
    GamePlatformPersistenceError,
    PlatformPersistenceError,
    create_game,
    create_game_listing_field,
    create_game_platform,
    create_platform,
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


class BaseAdminCoreCatalogueRouteTestCase(unittest.TestCase):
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
            # JWT callbacks read via db.session inside the per-test outer transaction's
            # SAVEPOINT mode. Releasing that read-only SAVEPOINT before Flask-SQLAlchemy's
            # teardown_appcontext calls db.session.remove() prevents remove() from rolling
            # back nested SAVEPOINTs already committed by standalone service calls.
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


class TestAdminCoreCatalogueRoutes(BaseAdminCoreCatalogueRouteTestCase):
    """Integration tests for admin Games, Platforms, and GamePlatforms endpoints."""

    def test_rbac_enforcement_across_all_admin_core_endpoints(self):
        fake_id = uuid.uuid4()
        read_paths = (
            '/api/admin/games',
            f'/api/admin/games/{fake_id}',
            '/api/admin/platforms',
            f'/api/admin/platforms/{fake_id}',
            '/api/admin/game-platforms',
            f'/api/admin/game-platforms/{fake_id}',
        )
        write_cases = (
            ('POST', '/api/admin/games', {'name': 'RBAC G', 'slug': 'rbac-g'}),
            ('PATCH', f'/api/admin/games/{fake_id}', {'name': 'Updated'}),
            ('PATCH', f'/api/admin/games/{fake_id}/status', {'is_active': False}),
            ('DELETE', f'/api/admin/games/{fake_id}', None),
            ('POST', '/api/admin/platforms', {'name': 'RBAC P', 'slug': 'rbac-p'}),
            ('PATCH', f'/api/admin/platforms/{fake_id}', {'name': 'Updated'}),
            ('PATCH', f'/api/admin/platforms/{fake_id}/status', {'is_active': False}),
            ('DELETE', f'/api/admin/platforms/{fake_id}', None),
            ('POST', '/api/admin/game-platforms', {'game_id': str(fake_id), 'platform_id': str(fake_id)}),
            ('PATCH', f'/api/admin/game-platforms/{fake_id}', {'display_order': 1}),
            ('PATCH', f'/api/admin/game-platforms/{fake_id}/status', {'is_active': False}),
            ('DELETE', f'/api/admin/game-platforms/{fake_id}', None),
        )

        # Unauthenticated -> 401; Buyer (no catalogue.* perms) -> 403
        for path in read_paths:
            self.assertEqual(self.client.get(path).status_code, 401, f"GET {path}")
            r_buyer = self.client.get(path, headers=self.buyer_headers)
            self.assertEqual(r_buyer.status_code, 403, f"Buyer GET {path}")
            self.assertEqual(r_buyer.get_json()['error'], 'insufficient_permissions')

            # Operations Staff (catalogue.view_all) passes RBAC on GET (404 on fake_id, 200 on list)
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

    def test_admin_games_crud_status_validation_dependencies_and_audit(self):
        tag = uuid.uuid4().hex[:8]
        # Create
        create_resp = self.client.post(
            '/api/admin/games',
            headers=self.super_headers,
            json={
                'name': f'  Valorant {tag}  ',
                'slug': f'VAL-{tag}',
                'description': 'Tactical shooter',
                'icon_url': 'https://cdn.ggx.test/val.png',
                'display_order': 2,
            },
        )
        self.assertEqual(create_resp.status_code, 201)
        g_body = create_resp.get_json()
        self.assertEqual(g_body['status'], 'success')
        game_id = g_body['data']['game']['id']
        self.assertEqual(g_body['data']['game']['slug'], f'val-{tag}')

        # Verify exactly one audit row attributed to super_admin
        created_audits = self.session.execute(
            select(AuditLog).where(
                AuditLog.action == 'catalogue.game_created',
                AuditLog.resource_id == game_id,
            )
        ).scalars().all()
        self.assertEqual(len(created_audits), 1)
        self.assertEqual(created_audits[0].actor_user_id, self.super_admin.id)

        # Conflict on duplicate name/slug -> 409
        dup_resp = self.client.post(
            '/api/admin/games',
            headers=self.super_headers,
            json={'name': f'valorant {tag}', 'slug': f'other-{tag}'},
        )
        self.assertEqual(dup_resp.status_code, 409)
        self.assertEqual(dup_resp.get_json()['error'], 'catalogue_conflict')

        # Validation errors -> 400
        self.assertEqual(
            self.client.post('/api/admin/games', headers=self.super_headers, data='not-json').status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/games',
                headers=self.super_headers,
                json={'name': 'X', 'slug': 'x', 'unknown_field': 1},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                '/api/admin/games',
                headers=self.super_headers,
                json={'name': 'Only Name'},
            ).status_code,
            400,
        )

        # Partial update & explicit None clearing of description
        upd_resp = self.client.patch(
            f'/api/admin/games/{game_id}',
            headers=self.super_headers,
            json={'description': None, 'display_order': 5},
        )
        self.assertEqual(upd_resp.status_code, 200)
        self.assertIsNone(upd_resp.get_json()['data']['game']['description'])
        self.assertEqual(upd_resp.get_json()['data']['game']['display_order'], 5)

        # Empty PATCH -> 400
        self.assertEqual(
            self.client.patch(f'/api/admin/games/{game_id}', headers=self.super_headers, json={}).status_code,
            400,
        )

        # Status transition -> inactive, then verify admin GET still returns it (while public GET returns 404)
        deact_resp = self.client.patch(
            f'/api/admin/games/{game_id}/status',
            headers=self.super_headers,
            json={'is_active': False},
        )
        self.assertEqual(deact_resp.status_code, 200)
        self.assertFalse(deact_resp.get_json()['data']['game']['is_active'])

        ops_get = self.client.get(f'/api/admin/games/{game_id}', headers=self.ops_headers)
        self.assertEqual(ops_get.status_code, 200)
        self.assertFalse(ops_get.get_json()['data']['game']['is_active'])
        self.assertEqual(self.client.get(f'/api/games/{game_id}').status_code, 404)

        ops_list = self.client.get(
            f'/api/admin/games?is_active=false&search={tag}',
            headers=self.ops_headers,
        )
        self.assertEqual(ops_list.status_code, 200)
        self.assertEqual([item['id'] for item in ops_list.get_json()['data']['games']], [game_id])
        self.assertEqual(
            self.client.get('/api/admin/games?is_active=invalid', headers=self.ops_headers).status_code,
            400,
        )
        self.assertEqual(
            self.client.get('/api/admin/games/not-a-uuid', headers=self.ops_headers).status_code,
            400,
        )

        # Dependency block: attach a field -> DELETE returns 409
        create_game_listing_field(game_id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        self.session.commit()
        del_blocked = self.client.delete(f'/api/admin/games/{game_id}', headers=self.super_headers)
        self.assertEqual(del_blocked.status_code, 409)
        self.assertEqual(del_blocked.get_json()['error'], 'catalogue_dependency_error')

        # Unused game deletes cleanly -> 200, then 404 on follow-up GET
        g2_resp = self.client.post(
            '/api/admin/games',
            headers=self.super_headers,
            json={'name': f'Temp {tag}', 'slug': f'temp-{tag}'},
        )
        g2_id = g2_resp.get_json()['data']['game']['id']
        del_ok = self.client.delete(f'/api/admin/games/{g2_id}', headers=self.super_headers)
        self.assertEqual(del_ok.status_code, 200)
        self.assertEqual(self.client.get(f'/api/admin/games/{g2_id}', headers=self.ops_headers).status_code, 404)

    def test_admin_platforms_crud_status_dependencies_and_audit(self):
        tag = uuid.uuid4().hex[:8]
        create_resp = self.client.post(
            '/api/admin/platforms',
            headers=self.super_headers,
            json={'name': f'Steam {tag}', 'slug': f'steam-{tag}', 'description': 'Valve'},
        )
        self.assertEqual(create_resp.status_code, 201)
        plat_id = create_resp.get_json()['data']['platform']['id']

        dup_resp = self.client.post(
            '/api/admin/platforms',
            headers=self.super_headers,
            json={'name': f'STEAM {tag}', 'slug': f'other-{tag}'},
        )
        self.assertEqual(dup_resp.status_code, 409)

        upd_resp = self.client.patch(
            f'/api/admin/platforms/{plat_id}',
            headers=self.super_headers,
            json={'description': None, 'display_order': 3},
        )
        self.assertEqual(upd_resp.status_code, 200)
        self.assertIsNone(upd_resp.get_json()['data']['platform']['description'])

        st_resp = self.client.patch(
            f'/api/admin/platforms/{plat_id}/status',
            headers=self.super_headers,
            json={'is_active': False},
        )
        self.assertEqual(st_resp.status_code, 200)
        self.assertFalse(st_resp.get_json()['data']['platform']['is_active'])

        # Admin list & get see inactive platform; public GET does not
        list_resp = self.client.get(
            f'/api/admin/platforms?is_active=false&search={tag}',
            headers=self.ops_headers,
        )
        self.assertEqual([p['id'] for p in list_resp.get_json()['data']['platforms']], [plat_id])
        self.assertEqual(self.client.get(f'/api/platforms/{plat_id}').status_code, 404)

        del_resp = self.client.delete(f'/api/admin/platforms/{plat_id}', headers=self.super_headers)
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(self.client.get(f'/api/admin/platforms/{plat_id}', headers=self.ops_headers).status_code, 404)

    def test_admin_game_platforms_crud_filters_parent_constraints_and_isolation(self):
        tag = uuid.uuid4().hex[:8]
        game = create_game(f'GPGame {tag}', f'gpgame-{tag}', session=self.session)
        p1 = create_platform(f'GPP1 {tag}', f'gpp1-{tag}', session=self.session)
        p2 = create_platform(f'GPP2 {tag}', f'gpp2-{tag}', session=self.session)
        inact_plat = create_platform(f'GPInactP {tag}', f'gpinactp-{tag}', session=self.session)
        self.session.commit()

        # Deactivate inact_plat via API
        self.client.patch(
            f'/api/admin/platforms/{inact_plat.id}/status',
            headers=self.super_headers,
            json={'is_active': False},
        )

        # Creating association with inactive parent returns 409 conflict
        inact_create = self.client.post(
            '/api/admin/game-platforms',
            headers=self.super_headers,
            json={'game_id': str(game.id), 'platform_id': str(inact_plat.id)},
        )
        self.assertEqual(inact_create.status_code, 409)

        # Creating association with missing parent returns 404
        self.assertEqual(
            self.client.post(
                '/api/admin/game-platforms',
                headers=self.super_headers,
                json={'game_id': str(game.id), 'platform_id': str(uuid.uuid4())},
            ).status_code,
            404,
        )

        # Create gp1 & gp2 -> verify admin DTO fields (`draft_revision`, `published_revision`, `has_unpublished_changes`)
        c1 = self.client.post(
            '/api/admin/game-platforms',
            headers=self.super_headers,
            json={'game_id': str(game.id), 'platform_id': str(p1.id), 'display_order': 4},
        )
        self.assertEqual(c1.status_code, 201)
        gp1_data = c1.get_json()['data']['game_platform']
        gp1_id = gp1_data['id']
        self.assertEqual(gp1_data['draft_revision'], 1)
        self.assertIsNone(gp1_data['published_revision'])
        self.assertTrue(gp1_data['has_unpublished_changes'])

        # Duplicate pair -> 409
        self.assertEqual(
            self.client.post(
                '/api/admin/game-platforms',
                headers=self.super_headers,
                json={'game_id': str(game.id), 'platform_id': str(p1.id)},
            ).status_code,
            409,
        )

        # Publish gp2 internally to test `has_published` admin filter and delete block
        gp2 = create_game_platform(game.id, p2.id, display_order=1, session=self.session)
        create_game_listing_field(game.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        self.session.flush()
        publish_game_platform_config(gp2.id, actor_user_id=self.super_admin.id, session=self.session)
        self.session.commit()

        # Admin list filters: has_published=true/false, game_id, platform_id
        pub_only = self.client.get(
            f'/api/admin/game-platforms?game_id={game.id}&has_published=true',
            headers=self.ops_headers,
        )
        self.assertEqual([x['id'] for x in pub_only.get_json()['data']['game_platforms']], [str(gp2.id)])
        unpub_only = self.client.get(
            f'/api/admin/game-platforms?game_id={game.id}&has_published=false',
            headers=self.ops_headers,
        )
        self.assertEqual([x['id'] for x in unpub_only.get_json()['data']['game_platforms']], [gp1_id])

        # Public Increment 2 endpoint continues to omit draft_revision and unpublished gp1
        pub_public = self.client.get(f'/api/game-platforms?game_id={game.id}')
        pub_items = pub_public.get_json()['data']['game_platforms']
        self.assertEqual([x['id'] for x in pub_items], [str(gp2.id)])
        self.assertNotIn('draft_revision', pub_items[0])

        # Update display_order & status on gp1
        upd_gp1 = self.client.patch(
            f'/api/admin/game-platforms/{gp1_id}',
            headers=self.super_headers,
            json={'display_order': 9},
        )
        self.assertEqual(upd_gp1.status_code, 200)
        self.assertEqual(upd_gp1.get_json()['data']['game_platform']['display_order'], 9)

        st_gp1 = self.client.patch(
            f'/api/admin/game-platforms/{gp1_id}/status',
            headers=self.super_headers,
            json={'is_active': False},
        )
        self.assertEqual(st_gp1.status_code, 200)
        self.assertFalse(st_gp1.get_json()['data']['game_platform']['is_active'])

        # Published gp2 cannot be deleted -> 409 dependency error
        self.assertEqual(
            self.client.delete(f'/api/admin/game-platforms/{gp2.id}', headers=self.super_headers).status_code,
            409,
        )

        # Draft gp1 deletes cleanly -> 200
        self.assertEqual(
            self.client.delete(f'/api/admin/game-platforms/{gp1_id}', headers=self.super_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(f'/api/admin/game-platforms/{gp1_id}', headers=self.ops_headers).status_code,
            404,
        )

    def test_persistence_error_masking_scope_boundaries_and_no_direct_db_usage(self):
        with patch(
            'app.routes.catalogue_admin_core.list_games',
            side_effect=GamePersistenceError("postgres internal error"),
        ):
            r = self.client.get('/api/admin/games', headers=self.ops_headers)
            self.assertEqual(r.status_code, 500)
            self.assertNotIn('postgres', r.get_json()['message'])

        with patch(
            'app.routes.catalogue_admin_core.create_platform',
            side_effect=PlatformPersistenceError("raw sql failure"),
        ):
            r2 = self.client.post(
                '/api/admin/platforms',
                headers=self.super_headers,
                json={'name': 'P', 'slug': 'p'},
            )
            self.assertEqual(r2.status_code, 500)
            self.assertNotIn('raw sql', r2.get_json()['message'])

        with patch(
            'app.routes.catalogue_admin_core.create_game_platform',
            side_effect=GamePlatformPersistenceError("raw gp failure"),
        ):
            r3 = self.client.post(
                '/api/admin/game-platforms',
                headers=self.super_headers,
                json={'game_id': str(uuid.uuid4()), 'platform_id': str(uuid.uuid4())},
            )
            self.assertEqual(r3.status_code, 500)

        # Admin core blueprint exposes only Games, Platforms, and GamePlatforms routes.
        core_rules = [
            rule.rule
            for rule in self.app.url_map.iter_rules()
            if rule.endpoint.startswith('catalogue_admin_core.')
        ]
        for rule in core_rules:
            self.assertFalse(rule.startswith('/api/admin/listing-fields'), rule)
            self.assertFalse(rule.startswith('/api/admin/field-overrides'), rule)
            self.assertFalse(rule.startswith('/api/admin/option-overrides'), rule)
            self.assertNotIn('draft-schema', rule)
            self.assertNotIn('publish', rule)
            self.assertNotIn('config-versions', rule)
        self.assertEqual(
            self.client.get('/api/admin/nonexistent-catalogue-resource', headers=self.super_headers).status_code,
            404,
        )

        # Architectural boundary: catalogue routes must never import db, Session, or app.models.
        routes_dir = Path(__file__).resolve().parents[1] / 'app' / 'routes'
        for fname in ('_catalogue_http.py', 'catalogue_public.py', 'catalogue_admin_core.py'):
            src = (routes_dir / fname).read_text(encoding='utf-8')
            self.assertNotIn('db.session', src, fname)
            self.assertNotIn('app.models', src, fname)
            self.assertNotIn('sqlalchemy', src.lower(), fname)


if __name__ == '__main__':
    unittest.main()
