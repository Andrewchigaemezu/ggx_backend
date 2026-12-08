"""
Flask-JWT-Extended callbacks for GGX authentication infrastructure.

Registers token blocklist checks, authoritative database user verification
and account-status enforcement, user lookup loading, key guards, and
standardized JSON error responses.
"""
import uuid
from flask import current_app, g, jsonify
from app.extensions import db
from app.models.token_blocklist import TokenBlocklist
from app.models.user import AccountStatus, User


def _parse_user_uuid(identity) -> uuid.UUID | None:
    """Safely convert JWT identity claim string into a UUID object."""
    if not identity or not isinstance(identity, str):
        return None
    try:
        return uuid.UUID(identity)
    except ValueError:
        return None


def _parse_token_version(value) -> int | None:
    """Validate that a token_version value is a non-negative integer (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _jwt_error_response(error_code: str, message: str, status_code: int):
    """Return standardized JSON error payload for JWT failures."""
    return jsonify({
        'status': 'error',
        'error': error_code,
        'message': message,
    }), status_code


def register_jwt_callbacks(jwt_manager) -> None:
    """Register all JWT verification, blocklist, user lookup, and error callbacks."""

    @jwt_manager.encode_key_loader
    def get_jwt_encode_key(identity) -> str:
        key = current_app.config.get('JWT_SECRET_KEY')
        if not key:
            raise RuntimeError(
                "JWT_SECRET_KEY must be configured and cannot fall back to Flask SECRET_KEY."
            )
        return key

    @jwt_manager.decode_key_loader
    def get_jwt_decode_key(jwt_header: dict, jwt_payload: dict) -> str:
        key = current_app.config.get('JWT_SECRET_KEY')
        if not key:
            raise RuntimeError(
                "JWT_SECRET_KEY must be configured and cannot fall back to Flask SECRET_KEY."
            )
        return key

    @jwt_manager.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header: dict, jwt_payload: dict) -> bool:
        """Reject any access or refresh token whose JTI is recorded in PostgreSQL blocklist."""
        jti = jwt_payload.get('jti')
        if not isinstance(jti, str) or not jti.strip():
            return True

        revoked_id = db.session.execute(
            db.select(TokenBlocklist.id).where(TokenBlocklist.jti == jti)
        ).scalar_one_or_none()
        return revoked_id is not None

    @jwt_manager.token_verification_loader
    def verify_token_user_and_status(jwt_header: dict, jwt_payload: dict) -> bool:
        """
        Verify on every protected request that the user exists in PostgreSQL
        and holds an active account status.
        """
        g.pop('_jwt_verification_failure', None)
        identity_claim = current_app.config.get('JWT_IDENTITY_CLAIM', 'sub')
        user_id = _parse_user_uuid(jwt_payload.get(identity_claim))
        if user_id is None:
            g._jwt_verification_failure = (
                'user_not_found',
                401,
                'Invalid user identity in token.',
            )
            return False

        user = db.session.execute(
            db.select(User).where(User.id == user_id)
        ).scalar_one_or_none()
        if user is None:
            g._jwt_verification_failure = (
                'user_not_found',
                401,
                'User account associated with this token does not exist.',
            )
            return False

        if user.account_status != AccountStatus.ACTIVE:
            status_errors = {
                AccountStatus.SUSPENDED: (
                    'account_suspended',
                    403,
                    'User account is suspended and cannot access protected resources.',
                ),
                AccountStatus.DEACTIVATED: (
                    'account_deactivated',
                    403,
                    'User account is deactivated and cannot access protected resources.',
                ),
            }
            g._jwt_verification_failure = status_errors.get(
                user.account_status,
                (
                    'account_inactive',
                    403,
                    f"User account is {user.account_status} and cannot access protected resources.",
                ),
            )
            return False

        token_version = _parse_token_version(jwt_payload.get('token_version'))
        if token_version is None:
            g._jwt_verification_failure = (
                'invalid_token',
                401,
                'Token is missing a valid session version.',
            )
            return False

        db_token_version = _parse_token_version(user.token_version)
        if db_token_version is None or token_version != db_token_version:
            g._jwt_verification_failure = (
                'session_invalidated',
                401,
                'User session has been invalidated. Please sign in again.',
            )
            return False

        return True

    @jwt_manager.user_lookup_loader
    def load_user_from_jwt(jwt_header: dict, jwt_payload: dict):
        """Load the authoritative User ORM instance for the verified JWT identity."""
        identity_claim = current_app.config.get('JWT_IDENTITY_CLAIM', 'sub')
        user_id = _parse_user_uuid(jwt_payload.get(identity_claim))
        if user_id is None:
            return None
        return db.session.get(User, user_id)

    @jwt_manager.unauthorized_loader
    def handle_missing_token(error_message: str):
        return _jwt_error_response('authorization_required', error_message, 401)

    @jwt_manager.invalid_token_loader
    def handle_invalid_token(error_message: str):
        return _jwt_error_response('invalid_token', error_message, 401)

    @jwt_manager.expired_token_loader
    def handle_expired_token(jwt_header: dict, jwt_payload: dict):
        return _jwt_error_response('token_expired', 'Token has expired.', 401)

    @jwt_manager.revoked_token_loader
    def handle_revoked_token(jwt_header: dict, jwt_payload: dict):
        return _jwt_error_response('token_revoked', 'Token has been revoked.', 401)

    @jwt_manager.needs_fresh_token_loader
    def handle_fresh_token_required(jwt_header: dict, jwt_payload: dict):
        return _jwt_error_response('fresh_token_required', 'Fresh token is required.', 401)

    @jwt_manager.token_verification_failed_loader
    def handle_token_verification_failed(jwt_header: dict, jwt_payload: dict):
        error_code, status_code, message = getattr(
            g,
            '_jwt_verification_failure',
            ('token_verification_failed', 403, 'Token verification failed.'),
        )
        return _jwt_error_response(error_code, message, status_code)

    @jwt_manager.user_lookup_error_loader
    def handle_user_lookup_error(jwt_header: dict, jwt_payload: dict):
        return _jwt_error_response(
            'user_not_found',
            'Authenticated user could not be loaded.',
            401,
        )
