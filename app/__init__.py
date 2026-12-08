"""
Application Factory.

Initializes the Flask application, loads configuration,
binds extensions, and registers routes.
"""
import os
import uuid
from flask import Flask, g, jsonify
from app.config import config_by_name
from app.extensions import db, jwt, limiter, migrate
from app.services.authentication.jwt_callbacks import register_jwt_callbacks
from app.services.email.email_service import EmailService
from app.services.email.resend_provider import ResendProvider
from app.seed import register_cli_commands
from app.routes import register_routes
import app.models  # Register models with SQLAlchemy metadata for migrations

# Register JWT callbacks once on the shared JWTManager instance
register_jwt_callbacks(jwt)


def create_app(config_name=None) -> Flask:
    """
    Create and configure the Flask application instance.
    
    :param config_name: Configuration environment name ('development', 'testing', 'production')
    :return: Configured Flask application
    """
    if config_name is None:
        config_name = os.getenv('FLASK_ENV', 'development')

    app = Flask(__name__)

    # Load configuration
    if config_name not in config_by_name:
        raise ValueError(
            f"Unknown configuration '{config_name}'. "
            f"Available configurations: {', '.join(config_by_name.keys())}"
        )

    app_config = config_by_name[config_name]
    app.config.from_object(app_config)

    # Validate required production settings before initializing extensions
    if config_name == 'production':
        missing_secrets = [
            key for key in ('SECRET_KEY', 'JWT_SECRET_KEY')
            if not app.config.get(key) or not str(app.config.get(key)).strip()
        ]
        if missing_secrets:
            raise RuntimeError(
                f"Production configuration requires non-empty values for: {', '.join(missing_secrets)}."
            )

        database_url = os.getenv('DATABASE_URL')
        if not isinstance(database_url, str) or not database_url.strip():
            raise RuntimeError(
                "Production configuration requires a non-empty DATABASE_URL environment variable."
            )

        storage_uri = app.config.get('RATELIMIT_STORAGE_URI')

        if not isinstance(storage_uri, str) or not storage_uri.strip():
            raise RuntimeError(
                "Production configuration requires shared rate-limit storage via RATELIMIT_STORAGE_URI."
            )
        if storage_uri.strip().lower().startswith('memory://'):
            raise RuntimeError(
                "Production configuration cannot use in-memory rate-limit storage ('memory://'); "
                "configure a shared RATELIMIT_STORAGE_URI backend."
            )

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)
    limiter.init_app(app)

    @app.before_request
    def assign_request_id():
        """Generate a server-side UUID correlation ID for each incoming request."""
        g.request_id = str(uuid.uuid4())

    @app.errorhandler(429)
    def handle_rate_limit_exceeded(_error):
        return jsonify({
            'status': 'error',
            'error': 'rate_limit_exceeded',
            'message': 'Too many requests. Please try again later.',
        }), 429

    # Initialize optional email service after configuration and core extensions
    resend_api_key = app.config.get('RESEND_API_KEY')
    email_from_address = app.config.get('EMAIL_FROM_ADDRESS')
    email_from_name = app.config.get('EMAIL_FROM_NAME')

    api_key = resend_api_key.strip() if isinstance(resend_api_key, str) else ''
    from_address = (
        email_from_address.strip() if isinstance(email_from_address, str) else ''
    )
    from_name = (
        email_from_name.strip() or None
        if isinstance(email_from_name, str)
        else None
    )

    if api_key and from_address:
        resend_provider = ResendProvider(
            api_key=api_key,
            from_email=from_address,
            from_name=from_name,
        )
        app.extensions['ggx_email_service'] = EmailService(resend_provider)
    else:
        app.extensions['ggx_email_service'] = None
        app.logger.warning(
            "Email delivery is not configured (missing RESEND_API_KEY or EMAIL_FROM_ADDRESS); "
            "app.extensions['ggx_email_service'] is unavailable."
        )

    # Register blueprints, routes, and CLI commands
    register_routes(app)
    register_cli_commands(app)

    return app
