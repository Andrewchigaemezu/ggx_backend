"""
Application Configuration.

Defines configuration settings for different environments (development, testing, production).
Loads configuration values from environment variables.
"""
from datetime import timedelta
import os
from dotenv import load_dotenv

load_dotenv()


def _get_database_uri() -> str:
    """
    Retrieve and format the database URI from the environment.
    Defaults to an in-memory SQLite database to ensure the application
    can start without requiring an active PostgreSQL connection.
    """
    db_url = os.getenv('DATABASE_URL')
    if not db_url:
        return 'sqlite:///:memory:'
    
    # SQLAlchemy with psycopg3 expects 'postgresql+psycopg://'
    if db_url.startswith('postgres://'):
        return db_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if db_url.startswith('postgresql://') and not db_url.startswith('postgresql+psycopg://'):
        return db_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    
    return db_url


class Config:
    """Base configuration."""
    SECRET_KEY = os.getenv('SECRET_KEY', 'ggx-dev-secret-key-change-in-production')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_DATABASE_URI = _get_database_uri()

    # JWT configuration (dedicated secret, never falls back to SECRET_KEY)
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY') or None
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=30)
    JWT_TOKEN_LOCATION = ['headers']
    JWT_HEADER_NAME = 'Authorization'
    JWT_HEADER_TYPE = 'Bearer'
    JWT_BLOCKLIST_TOKEN_CHECKS = ['access', 'refresh']


class DevelopmentConfig(Config):
    """Development environment configuration."""
    DEBUG = True
    TESTING = False


class TestingConfig(Config):
    """Testing environment configuration."""
    DEBUG = True
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY') or 'ggx-testing-only-jwt-secret-key'


class ProductionConfig(Config):
    """Production environment configuration."""
    DEBUG = False
    TESTING = False
    SECRET_KEY = os.getenv('SECRET_KEY')


config_by_name = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig,
}
