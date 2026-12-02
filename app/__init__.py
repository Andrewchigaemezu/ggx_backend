"""
Application Factory.

Initializes the Flask application, loads configuration,
binds extensions, and registers routes.
"""
import os
from flask import Flask
from app.config import config_by_name
from app.extensions import db, jwt, migrate
from app.services.authentication.jwt_callbacks import register_jwt_callbacks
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

    # Validate required production secrets before initializing extensions
    if app_config is config_by_name['production']:
        missing_secrets = [
            key for key in ('SECRET_KEY', 'JWT_SECRET_KEY')
            if not app.config.get(key) or not str(app.config.get(key)).strip()
        ]
        if missing_secrets:
            raise RuntimeError(
                f"Production configuration requires non-empty values for: {', '.join(missing_secrets)}."
            )

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)

    # Register blueprints, routes, and CLI commands
    register_routes(app)
    register_cli_commands(app)

    return app
