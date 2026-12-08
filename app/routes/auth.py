"""
Authentication HTTP API blueprint for GGX Backend (`/api/auth`).

Exposes registration, verified login, refresh rotation, logout, logout-all,
email verification, password reset, authenticated password change, and `/me`
profile retrieval using Flask-JWT-Extended and Flask-Limiter.
"""
from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import get_jwt, get_jwt_identity, jwt_required
from app.extensions import limiter
from app.models.user import AccountStatus
from app.services.authentication.authentication_service import (
    AuthenticationPersistenceError,
    AuthenticationServiceError,
    AuthenticationUserNotFoundError,
    ConsumedPasswordResetTokenError,
    ConsumedVerificationTokenError,
    DuplicateEmailError,
    DuplicateUsernameError,
    EmailAlreadyVerifiedError,
    EmailNotVerifiedError,
    EmailVerificationValidationError,
    ExpiredPasswordResetTokenError,
    ExpiredRefreshTokenError,
    ExpiredVerificationTokenError,
    InactiveAccountError,
    InvalidCredentialsError,
    InvalidPasswordResetTokenError,
    InvalidVerificationTokenError,
    LoginTokenIssuanceError,
    LoginValidationError,
    LogoutTokenRevocationError,
    LogoutValidationError,
    MissingSystemRoleError,
    PasswordChangeValidationError,
    PasswordResetValidationError,
    RefreshSessionInvalidatedError,
    RefreshTokenRotationError,
    RefreshValidationError,
    RegistrationValidationError,
    SessionAlreadyRevokedError,
    change_password,
    confirm_password_reset,
    get_authenticated_user_profile,
    login_user,
    logout_all_sessions,
    logout_user,
    refresh_user_tokens,
    register_user,
    request_email_verification,
    request_password_reset,
    verify_email,
)

auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')


def _error_response(error_code: str, message: str, status_code: int):
    return jsonify({
        'status': 'error',
        'error': error_code,
        'message': message,
    }), status_code


def _inactive_account_response(exc: InactiveAccountError):
    if exc.account_status == AccountStatus.SUSPENDED:
        return _error_response('account_suspended', str(exc), 403)
    if exc.account_status == AccountStatus.DEACTIVATED:
        return _error_response('account_deactivated', str(exc), 403)
    return _error_response('account_inactive', str(exc), 403)


def _get_json_body() -> dict | None:
    if not request.is_json:
        return None
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None
    return payload


def _require_fields(payload: dict, fields: tuple[str, ...]) -> tuple[str, ...] | None:
    missing = [name for name in fields if name not in payload or payload[name] is None]
    if missing:
        return tuple(missing)
    return None


@auth_bp.route('/register', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_REGISTER'])
def register():
    """Register a new unverified buyer account without issuing JWTs."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(
        payload,
        ('email', 'username', 'password', 'first_name', 'last_name'),
    )
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    try:
        result = register_user(
            email=payload['email'],
            username=payload['username'],
            password=payload['password'],
            first_name=payload['first_name'],
            last_name=payload['last_name'],
        )
    except RegistrationValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except DuplicateEmailError as exc:
        return _error_response('email_already_exists', str(exc), 409)
    except DuplicateUsernameError as exc:
        return _error_response('username_already_exists', str(exc), 409)
    except (MissingSystemRoleError, AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'registration_failed',
            'Could not complete account registration.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'Account created. Please verify your email address before signing in.',
        'data': {
            'user': {
                'id': str(result.user_id),
                'email': result.email,
                'username': result.username,
                'first_name': result.first_name,
                'last_name': result.last_name,
                'roles': [result.role],
                'email_verified': result.email_verified,
            },
            'verification_required': True,
        },
    }), 201


@auth_bp.route('/login', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_LOGIN'])
def login():
    """Authenticate an active, verified user and issue access and refresh JWTs."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(payload, ('email', 'password'))
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    try:
        result = login_user(
            identifier=payload['email'],
            password=payload['password'],
        )
    except LoginValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except InvalidCredentialsError as exc:
        return _error_response('invalid_credentials', str(exc), 401)
    except EmailNotVerifiedError as exc:
        return _error_response('email_not_verified', str(exc), 403)
    except InactiveAccountError as exc:
        return _inactive_account_response(exc)
    except (LoginTokenIssuanceError, AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'login_failed',
            'Could not complete sign-in.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'user': {
                'id': str(result.user_id),
                'email': result.email,
                'username': result.username,
                'first_name': result.first_name,
                'last_name': result.last_name,
                'roles': list(result.roles),
                'email_verified': result.email_verified,
            },
            'tokens': {
                'access_token': result.access_token,
                'refresh_token': result.refresh_token,
            },
        },
    }), 200


@auth_bp.route('/refresh', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_REFRESH'])
@jwt_required(refresh=True)
def refresh():
    """Rotate a presented refresh JWT and issue replacement access and refresh JWTs."""
    claims = get_jwt()
    user_id = get_jwt_identity()

    try:
        result = refresh_user_tokens(
            user_id=user_id,
            jti=claims.get('jti'),
            token_type=claims.get('type'),
            expires_at=claims.get('exp'),
            token_version=claims.get('token_version'),
        )
    except RefreshValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except ExpiredRefreshTokenError as exc:
        return _error_response('token_expired', str(exc), 401)
    except SessionAlreadyRevokedError as exc:
        return _error_response('token_revoked', str(exc), 401)
    except RefreshSessionInvalidatedError as exc:
        return _error_response('session_invalidated', str(exc), 401)
    except InactiveAccountError as exc:
        return _inactive_account_response(exc)
    except (RefreshTokenRotationError, AuthenticationServiceError):
        return _error_response(
            'token_refresh_failed',
            'Could not refresh session tokens.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'user_id': str(result.user_id),
            'tokens': {
                'access_token': result.access_token,
                'refresh_token': result.refresh_token,
            },
        },
    }), 200


@auth_bp.route('/logout', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_LOGOUT'])
@jwt_required(verify_type=False)
def logout():
    """Revoke the currently presented access or refresh JWT."""
    claims = get_jwt()
    user_id = get_jwt_identity()

    try:
        result = logout_user(
            user_id=user_id,
            jti=claims.get('jti'),
            token_type=claims.get('type'),
            expires_at=claims.get('exp'),
        )
    except LogoutValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except SessionAlreadyRevokedError as exc:
        return _error_response('token_revoked', str(exc), 401)
    except (LogoutTokenRevocationError, AuthenticationServiceError):
        return _error_response(
            'logout_failed',
            'Could not revoke session token.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'Logged out successfully.',
        'data': {
            'user_id': str(result.user_id),
            'token_type': result.token_type,
            'revoked_at': result.revoked_at.isoformat(),
        },
    }), 200


@auth_bp.route('/logout-all', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_LOGOUT'])
@jwt_required()
def logout_all():
    """Invalidate all active sessions for the authenticated user."""
    user_id = get_jwt_identity()

    try:
        result = logout_all_sessions(user_id=user_id)
    except LogoutValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except AuthenticationUserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except (LogoutTokenRevocationError, AuthenticationServiceError):
        return _error_response(
            'logout_all_failed',
            'Could not invalidate active sessions.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'All active sessions have been invalidated.',
        'data': {
            'user_id': str(result.user_id),
            'sessions_invalidated': result.sessions_invalidated,
            'invalidated_at': result.invalidated_at.isoformat(),
        },
    }), 200


@auth_bp.route('/email/verify', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_VERIFY_EMAIL'])
def confirm_email_verification():
    """Verify a user's email address using a one-time token supplied in JSON body."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(payload, ('token',))
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    try:
        result = verify_email(raw_token=payload['token'])
    except EmailVerificationValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except InvalidVerificationTokenError as exc:
        return _error_response('invalid_verification_token', str(exc), 400)
    except ExpiredVerificationTokenError as exc:
        return _error_response('expired_verification_token', str(exc), 400)
    except ConsumedVerificationTokenError as exc:
        return _error_response('consumed_verification_token', str(exc), 400)
    except EmailAlreadyVerifiedError as exc:
        return _error_response('email_already_verified', str(exc), 409)
    except InactiveAccountError as exc:
        return _inactive_account_response(exc)
    except (AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'email_verification_failed',
            'Could not verify email address.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'Email verified successfully. You may now sign in.',
        'data': {
            'user_id': str(result.user_id),
            'email': result.email,
            'email_verified': result.email_verified,
            'email_verified_at': result.email_verified_at.isoformat(),
        },
    }), 200


@auth_bp.route('/email/resend-verification', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_RESEND_VERIFICATION'])
def resend_verification():
    """Resend an email verification link with a generic non-enumerating response."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(payload, ('email',))
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    try:
        request_email_verification(email=payload['email'])
    except EmailVerificationValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except (AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'verification_resend_failed',
            'Could not process verification email request.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': (
            'If an unverified active account exists for that email address, '
            'a verification email has been sent.'
        ),
    }), 200


@auth_bp.route('/password/forgot', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_PASSWORD_FORGOT'])
def forgot_password():
    """Request a password reset email with a generic non-enumerating response."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(payload, ('email',))
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    try:
        request_password_reset(email=payload['email'])
    except PasswordResetValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except (AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'password_reset_request_failed',
            'Could not process password reset request.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': (
            'If an eligible account exists for that email address, '
            'password reset instructions have been sent.'
        ),
    }), 200


@auth_bp.route('/password/reset', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_PASSWORD_RESET'])
def reset_password():
    """Complete a password reset using a one-time token supplied in JSON body."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(payload, ('token', 'new_password'))
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    try:
        result = confirm_password_reset(
            raw_token=payload['token'],
            new_password=payload['new_password'],
        )
    except PasswordResetValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except InvalidPasswordResetTokenError as exc:
        return _error_response('invalid_password_reset_token', str(exc), 400)
    except ExpiredPasswordResetTokenError as exc:
        return _error_response('expired_password_reset_token', str(exc), 400)
    except ConsumedPasswordResetTokenError as exc:
        return _error_response('consumed_password_reset_token', str(exc), 400)
    except InactiveAccountError as exc:
        return _inactive_account_response(exc)
    except (AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'password_reset_failed',
            'Could not reset password.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'Password reset successfully. Please sign in with your new password.',
        'data': {
            'user_id': str(result.user_id),
            'password_reset': result.password_reset,
            'sessions_invalidated': result.sessions_invalidated,
        },
    }), 200


@auth_bp.route('/password/change', methods=['POST'])
@limiter.limit(lambda: current_app.config['AUTH_RATE_LIMIT_PASSWORD_CHANGE'])
@jwt_required()
def change_authenticated_password():
    """Change the authenticated user's password and invalidate all existing sessions."""
    payload = _get_json_body()
    if payload is None:
        return _error_response(
            'invalid_request',
            'Request body must be a valid JSON object.',
            400,
        )

    missing = _require_fields(payload, ('current_password', 'new_password'))
    if missing:
        return _error_response(
            'validation_error',
            f"Missing required fields: {', '.join(missing)}.",
            400,
        )

    user_id = get_jwt_identity()

    try:
        result = change_password(
            user_id=user_id,
            current_password=payload['current_password'],
            new_password=payload['new_password'],
        )
    except PasswordChangeValidationError as exc:
        return _error_response('validation_error', str(exc), 400)
    except InvalidCredentialsError as exc:
        return _error_response('invalid_credentials', str(exc), 401)
    except InactiveAccountError as exc:
        return _inactive_account_response(exc)
    except AuthenticationUserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except (AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'password_change_failed',
            'Could not change password.',
            500,
        )

    return jsonify({
        'status': 'success',
        'message': 'Password changed successfully. Please sign in again.',
        'data': {
            'user_id': str(result.user_id),
            'password_changed': result.password_changed,
            'sessions_invalidated': result.sessions_invalidated,
            'reauthentication_required': result.reauthentication_required,
        },
    }), 200


@auth_bp.route('/me', methods=['GET'])
@jwt_required()
def get_me():
    """Return a safe profile snapshot for the currently authenticated user."""
    user_id = get_jwt_identity()

    try:
        profile = get_authenticated_user_profile(user_id=user_id)
    except AuthenticationUserNotFoundError as exc:
        return _error_response('user_not_found', str(exc), 404)
    except (AuthenticationPersistenceError, AuthenticationServiceError):
        return _error_response(
            'profile_lookup_failed',
            'Could not retrieve user profile.',
            500,
        )

    return jsonify({
        'status': 'success',
        'data': {
            'user': {
                'id': str(profile.user_id),
                'email': profile.email,
                'username': profile.username,
                'first_name': profile.first_name,
                'last_name': profile.last_name,
                'email_verified': profile.email_verified,
                'account_status': profile.account_status,
                'roles': list(profile.roles),
            },
        },
    }), 200
