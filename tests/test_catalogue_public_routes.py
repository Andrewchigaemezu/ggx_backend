"""
Integration and HTTP contract tests for GGX Phase 3C Increment 2:
Public Catalogue Discovery Routes (`app/routes/catalogue_public.py`) and Shared
HTTP Helpers (`app/routes/_catalogue_http.py`).

Covers:
- Unauthenticated public access (`GET /api/games`, `GET /api/games/<id>`,
  `GET /api/platforms`, `GET /api/platforms/<id>`, `GET /api/game-platforms`,
  `GET /api/game-platforms/<id>`, `GET /api/game-platforms/<id>/listing-schema`)
- Pagination, search, and strict query/path validation (`400`)
- Active/parent/publication filtering excluding inactive Games, Platforms,
  GamePlatforms, associations with inactive parents, and unpublished drafts
- Published listing schema immutability across post-publish draft edits
- Uniform `404` mapping across missing, unpublished, inactive-association, and
  inactive-parent states without leaking internal catalogue state
- Strict response field whitelists excluding `created_by`,
  `draft_revision_at_publish`, `draft_revision`, `published_revision`, and
  unpublished draft fields
- Standard success, paginated, and error envelopes including `500` masking

Database safety policy:
- Runs on isolated in-memory SQLite when `TEST_DATABASE_URL` is unset.
- When `TEST_DATABASE_URL` is set, permits ONLY approved disposable PostgreSQL
  databases (`ggx_cat_*`, `ggx_disposable_*`, `ggx_models_*`) verified at Alembic
  revision `d8b4e2a19f03`. Protected databases (`ggx_dev`, `ggx_test`, `postgres`,
  `template0`, `template1`) are strictly rejected before engine initialization.
"""
import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sqlalchemy import event, text
from sqlalchemy.orm import Session

from app import create_app
from app.config import config_by_name
from app.extensions import db
import app.models  # noqa: F401
from app.models import FieldType, User
from app.services.catalogue import (
    GamePersistenceError,
    SchemaResolverPersistenceError,
    create_game,
    create_game_listing_field,
    create_game_listing_field_option,
    create_game_platform,
    create_platform,
    publish_game_platform_config,
    set_game_active,
    set_game_platform_active,
    set_platform_active,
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


class BasePublicCatalogueRouteTestCase(unittest.TestCase):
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
        self.client = self.app.test_client()


class TestPublicCatalogueRoutes(BasePublicCatalogueRouteTestCase):
    """HTTP contract, security, pagination, and error tests for public discovery."""

    def test_public_games_listing_detail_search_pagination_and_validation(self):
        tag = uuid.uuid4().hex[:8]
        g1 = create_game(f'Alpha {tag}', f'alpha-{tag}', description='First', display_order=1, session=self.session)
        g2 = create_game(f'Beta {tag}', f'beta-{tag}', description='Second', display_order=2, session=self.session)
        g_inact = create_game(f'Inactive {tag}', f'inact-{tag}', display_order=3, session=self.session)
        set_game_active(g_inact.id, False, session=self.session)
        self.session.commit()

        # Unauthenticated paginated listing (ignores attempted ?is_active=false override)
        resp = self.client.get(f'/api/games?search={tag}&page=1&per_page=1&is_active=false')
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body['status'], 'success')
        self.assertEqual(body['data']['pagination'], {
            'total': 2,
            'page': 1,
            'per_page': 1,
            'total_pages': 2,
        })
        self.assertEqual(len(body['data']['games']), 1)
        self.assertEqual(body['data']['games'][0]['id'], str(g1.id))
        self.assertEqual(
            set(body['data']['games'][0].keys()),
            {'id', 'name', 'slug', 'description', 'icon_url', 'is_active', 'display_order', 'created_at', 'updated_at'},
        )

        # Page 2 returns Beta, never Inactive
        resp_p2 = self.client.get(f'/api/games?search={tag}&page=2&per_page=1')
        self.assertEqual(resp_p2.status_code, 200)
        self.assertEqual([g['id'] for g in resp_p2.get_json()['data']['games']], [str(g2.id)])

        # Single active game succeeds
        detail_ok = self.client.get(f'/api/games/{g1.id}')
        self.assertEqual(detail_ok.status_code, 200)
        self.assertEqual(detail_ok.get_json()['data']['game']['slug'], g1.slug)

        # Inactive game returns 404 (not 200)
        detail_inact = self.client.get(f'/api/games/{g_inact.id}')
        self.assertEqual(detail_inact.status_code, 404)
        self.assertEqual(detail_inact.get_json()['status'], 'error')
        self.assertEqual(detail_inact.get_json()['error'], 'game_not_found')

        # Missing UUID returns 404; invalid UUID returns 400
        self.assertEqual(self.client.get(f'/api/games/{uuid.uuid4()}').status_code, 404)
        bad_uuid = self.client.get('/api/games/not-a-uuid')
        self.assertEqual(bad_uuid.status_code, 400)
        self.assertEqual(bad_uuid.get_json()['error'], 'validation_error')

        # Invalid query parameters return 400
        for bad_qs in ('page=0', 'page=abc', 'page=1_0', 'per_page=0', 'per_page=101', 'page='):
            r = self.client.get(f'/api/games?{bad_qs}')
            self.assertEqual(r.status_code, 400, f"Expected 400 for {bad_qs}")
            self.assertEqual(r.get_json()['status'], 'error')
            self.assertEqual(r.get_json()['error'], 'validation_error')

    def test_public_platforms_listing_detail_search_and_validation(self):
        tag = uuid.uuid4().hex[:8]
        p1 = create_platform(f'PC {tag}', f'pc-{tag}', display_order=1, session=self.session)
        p2 = create_platform(f'Console {tag}', f'console-{tag}', display_order=2, session=self.session)
        p_inact = create_platform(f'Mobile {tag}', f'mobile-{tag}', display_order=3, session=self.session)
        set_platform_active(p_inact.id, False, session=self.session)
        self.session.commit()

        resp = self.client.get(f'/api/platforms?search={tag}&page=1&per_page=10&is_active=false')
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body['status'], 'success')
        self.assertEqual([p['id'] for p in body['data']['platforms']], [str(p1.id), str(p2.id)])
        self.assertEqual(body['data']['pagination']['total'], 2)
        self.assertEqual(
            set(body['data']['platforms'][0].keys()),
            {'id', 'name', 'slug', 'description', 'is_active', 'display_order', 'created_at', 'updated_at'},
        )

        self.assertEqual(self.client.get(f'/api/platforms/{p1.id}').status_code, 200)
        self.assertEqual(self.client.get(f'/api/platforms/{p_inact.id}').status_code, 404)
        self.assertEqual(self.client.get(f'/api/platforms/{uuid.uuid4()}').status_code, 404)
        self.assertEqual(self.client.get('/api/platforms/invalid-id').status_code, 400)
        self.assertEqual(self.client.get('/api/platforms?per_page=abc').status_code, 400)

    def test_public_game_platforms_and_published_listing_schema_security(self):
        tag = uuid.uuid4().hex[:8]
        admin_user = User(
            email=f'staff_{tag}@ggx.test',
            username=f'staff_{tag}',
            password_hash='pbkdf2:sha256:600000$test$hash',
            first_name='Staff',
            last_name='Admin',
        )
        self.session.add(admin_user)
        self.session.flush()

        g_active = create_game(f'PubGame {tag}', f'pubgame-{tag}', session=self.session)
        g_inact = create_game(f'InactGame {tag}', f'inactgame-{tag}', session=self.session)
        p_active = create_platform(f'PubPlat {tag}', f'pubplat-{tag}', session=self.session)
        p_inact = create_platform(f'InactPlat {tag}', f'inactplat-{tag}', session=self.session)
        p_unpub = create_platform(f'UnpubPlat {tag}', f'unpubplat-{tag}', session=self.session)
        p_gp_inact = create_platform(f'GPInactPlat {tag}', f'gpinactplat-{tag}', session=self.session)

        gp_ok = create_game_platform(g_active.id, p_active.id, display_order=1, session=self.session)
        gp_unpub = create_game_platform(g_active.id, p_unpub.id, display_order=2, session=self.session)
        gp_inact_assoc = create_game_platform(g_active.id, p_gp_inact.id, display_order=3, session=self.session)
        gp_inact_game = create_game_platform(g_inact.id, p_active.id, display_order=4, session=self.session)
        gp_inact_plat = create_game_platform(g_active.id, p_inact.id, display_order=5, session=self.session)

        sel = create_game_listing_field(
            g_active.id, 'region', 'Region', FieldType.SELECT, session=self.session
        )
        create_game_listing_field_option(sel.id, 'na', 'North America', session=self.session)
        create_game_listing_field(g_inact.id, 'ign', 'IGN', FieldType.TEXT, session=self.session)
        self.session.flush()

        for gp in (gp_ok, gp_inact_assoc, gp_inact_game, gp_inact_plat):
            publish_game_platform_config(gp.id, actor_user_id=admin_user.id, session=self.session)

        # Add an unpublished draft field after publishing gp_ok -> must NOT appear in public schema
        create_game_listing_field(
            g_active.id, 'unpublished_draft', 'Unpublished Draft', FieldType.TEXT, session=self.session
        )

        # Deactivate entities after publication
        set_game_platform_active(gp_inact_assoc.id, False, actor_user_id=admin_user.id, session=self.session)
        set_game_active(g_inact.id, False, actor_user_id=admin_user.id, session=self.session)
        set_platform_active(p_inact.id, False, actor_user_id=admin_user.id, session=self.session)
        self.session.commit()

        # Public GamePlatform listing returns ONLY gp_ok (active assoc + active parents + published)
        list_resp = self.client.get(
            f'/api/game-platforms?search={tag}&has_published=false&is_active=false'
        )
        self.assertEqual(list_resp.status_code, 200)
        list_body = list_resp.get_json()
        self.assertEqual(list_body['status'], 'success')
        self.assertEqual(list_body['data']['pagination']['total'], 1)
        self.assertEqual(len(list_body['data']['game_platforms']), 1)
        gp_json = list_body['data']['game_platforms'][0]
        self.assertEqual(gp_json['id'], str(gp_ok.id))
        # Must NOT leak internal draft_revision or published_revision counters
        self.assertNotIn('draft_revision', gp_json)
        self.assertNotIn('published_revision', gp_json)

        # Filter by game_id & platform_id works; invalid UUID filter fails cleanly with 400
        by_ids = self.client.get(f'/api/game-platforms?game_id={g_active.id}&platform_id={p_active.id}')
        self.assertEqual(by_ids.status_code, 200)
        self.assertEqual([g['id'] for g in by_ids.get_json()['data']['game_platforms']], [str(gp_ok.id)])
        self.assertEqual(self.client.get('/api/game-platforms?game_id=not-uuid').status_code, 400)
        self.assertEqual(self.client.get('/api/game-platforms?platform_id=').status_code, 400)

        # Single public GamePlatform endpoint: 200 for gp_ok, 404 for all blocked states
        detail_ok = self.client.get(f'/api/game-platforms/{gp_ok.id}')
        self.assertEqual(detail_ok.status_code, 200)
        self.assertNotIn('draft_revision', detail_ok.get_json()['data']['game_platform'])
        for blocked_id in (uuid.uuid4(), gp_unpub.id, gp_inact_assoc.id, gp_inact_game.id, gp_inact_plat.id):
            r = self.client.get(f'/api/game-platforms/{blocked_id}')
            self.assertEqual(r.status_code, 404)
            self.assertEqual(r.get_json()['error'], 'game_platform_not_found')

        # Public listing schema endpoint: 200 with immutable v1, omitting internal fields
        schema_resp = self.client.get(f'/api/game-platforms/{gp_ok.id}/listing-schema')
        self.assertEqual(schema_resp.status_code, 200)
        schema_body = schema_resp.get_json()['data']['listing_schema']
        self.assertEqual(schema_body['version_number'], 1)
        self.assertEqual(schema_body['game_platform_id'], str(gp_ok.id))
        self.assertIn('schema_hash', schema_body)
        self.assertIn('config_version_id', schema_body)
        self.assertIn('created_at', schema_body)
        # Never expose staff UUIDs, draft revisions, or unpublished fields
        self.assertNotIn('created_by', schema_body)
        self.assertNotIn('draft_revision_at_publish', schema_body)
        self.assertNotIn('draft_revision', schema_body)
        self.assertNotIn('published_revision', schema_body)
        self.assertNotIn(str(admin_user.id), schema_resp.get_data(as_text=True))
        field_keys = [f['field_key'] for f in schema_body['schema_snapshot']['fields']]
        self.assertEqual(field_keys, ['region'])

        # Missing, unpublished, inactive-association, and inactive-parent GP all return identical 404
        expected_404_payload = {
            'status': 'error',
            'error': 'listing_schema_not_found',
            'message': 'Published listing schema was not found.',
        }
        for blocked_id in (uuid.uuid4(), gp_unpub.id, gp_inact_assoc.id, gp_inact_game.id, gp_inact_plat.id):
            r = self.client.get(f'/api/game-platforms/{blocked_id}/listing-schema')
            self.assertEqual(r.status_code, 404)
            self.assertEqual(r.get_json(), expected_404_payload)

        # Malformed GP ID on schema endpoint returns 400
        self.assertEqual(self.client.get('/api/game-platforms/bad-uuid/listing-schema').status_code, 400)

    def test_unexpected_persistence_errors_and_admin_scope_isolation(self):
        with patch(
            'app.routes.catalogue_public.list_games',
            side_effect=GamePersistenceError("raw sql connection string leaked"),
        ):
            resp = self.client.get('/api/games')
            self.assertEqual(resp.status_code, 500)
            body = resp.get_json()
            self.assertEqual(body['status'], 'error')
            self.assertEqual(body['error'], 'games_lookup_failed')
            self.assertNotIn('raw sql', body['message'])

        with patch(
            'app.routes.catalogue_public.get_published_listing_schema',
            side_effect=SchemaResolverPersistenceError("db error"),
        ):
            resp = self.client.get(f'/api/game-platforms/{uuid.uuid4()}/listing-schema')
            self.assertEqual(resp.status_code, 500)
            self.assertEqual(resp.get_json()['error'], 'listing_schema_lookup_failed')

        # The public blueprint strictly excludes /api/admin routes (admin routes live on admin blueprints).
        public_admin_rules = [
            rule.rule
            for rule in self.app.url_map.iter_rules()
            if rule.endpoint.startswith('catalogue_public.') and rule.rule.startswith('/api/admin')
        ]
        self.assertEqual(public_admin_rules, [])
        self.assertEqual(self.client.get('/api/admin/field-overrides').status_code, 401)
        self.assertEqual(self.client.get('/api/admin/nonexistent-catalogue-route').status_code, 404)


if __name__ == '__main__':
    unittest.main()
