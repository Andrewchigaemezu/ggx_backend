"""
Application Factory.

Initializes the Flask application, loads configuration,
binds extensions, and registers routes.
"""
import os
from flask import Flask
from app.config import config_by_name
from app.extensions import db, migrate
from app.seed import register_cli_commands
from routes import register_routes
import models  # Register models with SQLAlchemy metadata for migrations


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
    app_config = config_by_name.get(config_name, config_by_name['default'])
    app.config.from_object(app_config)

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)

    # Register blueprints, routes, and CLI commands
    register_routes(app)
    register_cli_commands(app)

    return app
