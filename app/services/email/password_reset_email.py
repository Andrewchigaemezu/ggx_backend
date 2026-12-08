"""
Password reset message builder for GGX.

Constructs a provider-independent EmailMessage containing an encoded
password-reset link and configured expiration notice without invoking email
providers, accessing the database, or logging raw reset tokens.
"""
import html
from app.services.email.action_email_utils import (
    build_action_link,
    format_expiry_duration,
    read_action_email_config,
    validate_raw_email_token,
)
from app.services.email.email_service import EmailMessage, EmailServiceError


class PasswordResetEmailConfigError(EmailServiceError):
    """Raised when required password reset email configuration is missing or invalid."""


def build_password_reset_email(recipient_email: str, raw_token: str) -> EmailMessage:
    """
    Build a provider-independent EmailMessage for resetting a user's password.

    Reads `PASSWORD_RESET_URL` and `PASSWORD_RESET_TOKEN_TTL` from Flask
    application configuration and percent-encodes `raw_token` onto the configured URL.
    """
    token = validate_raw_email_token(raw_token, label="Password reset token")
    base_url, ttl = read_action_email_config(
        url_key='PASSWORD_RESET_URL',
        ttl_key='PASSWORD_RESET_TOKEN_TTL',
        error_cls=PasswordResetEmailConfigError,
    )

    reset_link = build_action_link(
        base_url,
        token,
        url_setting_name='PASSWORD_RESET_URL',
        error_cls=PasswordResetEmailConfigError,
    )
    escaped_link = html.escape(reset_link, quote=True)
    expiry_text = format_expiry_duration(
        ttl,
        ttl_setting_name='PASSWORD_RESET_TOKEN_TTL',
        error_cls=PasswordResetEmailConfigError,
    )

    subject = "Reset your GGX password"
    html_body = (
        "<p>We received a request to reset the password for your Good Gaming Exchange (GGX) account.</p>"
        "<p>To choose a new password, click the link below:</p>"
        f'<p><a href="{escaped_link}">Reset Password</a></p>'
        f"<p>If the button above does not work, copy and paste this link into your browser:<br>{escaped_link}</p>"
        f"<p>This password reset link will expire in {expiry_text}.</p>"
        "<p>If you did not request a password reset, you can safely ignore this email and your password will remain unchanged.</p>"
    )
    text_body = (
        "We received a request to reset the password for your Good Gaming Exchange (GGX) account.\n\n"
        "Open the link below to choose a new password:\n"
        f"{reset_link}\n\n"
        f"This password reset link will expire in {expiry_text}.\n\n"
        "If you did not request a password reset, you can safely ignore this email and your password will remain unchanged."
    )

    return EmailMessage(
        to=recipient_email,
        subject=subject,
        html_body=html_body,
        text_body=text_body,
    )
