"""
Application Configuration.

Defines configuration settings for different environments (development, testing, production).
Loads configuration values from environment variables.
"""
from datetime import timedelta
import os
from dotenv import load_dotenv

load_dotenv()


def _get_database_uri(*, allow_sqlite_fallback: bool = True) -> str | None:
    """
    Retrieve and format the database URI from the environment.
    Defaults to an in-memory SQLite database when `allow_sqlite_fallback=True`
    so development can start without requiring an active PostgreSQL connection.
    """
    db_url = os.getenv('DATABASE_URL')
    if not db_url or not db_url.strip():
        return 'sqlite:///:memory:' if allow_sqlite_fallback else None
    
    # SQLAlchemy with psycopg3 expects 'postgresql+psycopg://'
    if db_url.startswith('postgres://'):
        return db_url.replace('postgres://', 'postgresql+psycopg://', 1)
    if db_url.startswith('postgresql://') and not db_url.startswith('postgresql+psycopg://'):
        return db_url.replace('postgresql://', 'postgresql+psycopg://', 1)
    
    return db_url


def _get_optional_env(name: str) -> str | None:
    """Return a trimmed environment variable value, or None if unset or blank."""
    value = os.getenv(name)
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _get_positive_timedelta(name: str, default_seconds: int) -> timedelta:
    """
    Parse a positive integer seconds lifetime from an environment variable as a
    datetime.timedelta. Uses `default_seconds` when unset/blank, and rejects invalid,
    non-integer, zero, or negative values without silent fallback.
    """
    raw_value = os.getenv(name)
    if raw_value is None or not raw_value.strip():
        return timedelta(seconds=default_seconds)

    stripped = raw_value.strip()
    if '_' in stripped:
        raise ValueError(
            f"Configuration '{name}' must be an integer number of seconds (got '{raw_value}')."
        )
    try:
        seconds = int(stripped, 10)
    except ValueError as exc:
        raise ValueError(
            f"Configuration '{name}' must be an integer number of seconds (got '{raw_value}')."
        ) from exc

    if seconds <= 0:
        raise ValueError(
            f"Configuration '{name}' must be a positive integer number of seconds (got {seconds})."
        )

    try:
        return timedelta(seconds=seconds)
    except OverflowError as exc:
        raise ValueError(
            f"Configuration '{name}' value {seconds} exceeds timedelta range."
        ) from exc


def _get_bool_env(name: str, default: bool) -> bool:
    """Parse a boolean environment variable, using `default` only when unset/blank."""
    raw_value = os.getenv(name)
    if raw_value is None or not raw_value.strip():
        return default
    normalized = raw_value.strip().lower()
    if normalized in ('true', '1', 'yes', 'on'):
        return True
    if normalized in ('false', '0', 'no', 'off'):
        return False
    raise ValueError(
        f"Configuration '{name}' must be a boolean value (got '{raw_value}')."
    )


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

    # Transactional email configuration (no hardcoded credentials or sender domains)
    EMAIL_FROM_ADDRESS = _get_optional_env('EMAIL_FROM_ADDRESS')
    EMAIL_FROM_NAME = _get_optional_env('EMAIL_FROM_NAME')

    # Resend provider credentials (kept separate from provider-independent EmailService)
    RESEND_API_KEY = _get_optional_env('RESEND_API_KEY')

    # Email verification configuration
    EMAIL_VERIFICATION_TOKEN_TTL = _get_positive_timedelta(
        'EMAIL_VERIFICATION_TOKEN_TTL',
        86400,
    )
    EMAIL_VERIFICATION_URL = _get_optional_env('EMAIL_VERIFICATION_URL')

    # Password reset configuration
    PASSWORD_RESET_TOKEN_TTL = _get_positive_timedelta(
        'PASSWORD_RESET_TOKEN_TTL',
        3600,
    )
    PASSWORD_RESET_URL = _get_optional_env('PASSWORD_RESET_URL')

    # Rate limiting configuration
    RATELIMIT_ENABLED = _get_bool_env('RATELIMIT_ENABLED', True)
    RATELIMIT_STORAGE_URI = _get_optional_env('RATELIMIT_STORAGE_URI') or 'memory://'
    RATELIMIT_HEADERS_ENABLED = True
    AUTH_RATE_LIMIT_REGISTER = '10 per hour'
    AUTH_RATE_LIMIT_LOGIN = '10 per minute'
    AUTH_RATE_LIMIT_REFRESH = '30 per minute'
    AUTH_RATE_LIMIT_LOGOUT = '30 per minute'
    AUTH_RATE_LIMIT_VERIFY_EMAIL = '10 per minute'
    AUTH_RATE_LIMIT_RESEND_VERIFICATION = '5 per 15 minutes'
    AUTH_RATE_LIMIT_PASSWORD_FORGOT = '5 per 15 minutes'
    AUTH_RATE_LIMIT_PASSWORD_RESET = '10 per 15 minutes'
    AUTH_RATE_LIMIT_PASSWORD_CHANGE = '10 per 15 minutes'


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
    SQLALCHEMY_DATABASE_URI = _get_database_uri(allow_sqlite_fallback=False)
    RATELIMIT_STORAGE_URI = _get_optional_env('RATELIMIT_STORAGE_URI')


config_by_name = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig,
}
