"""
Email verification message builder for GGX.

Constructs a provider-independent EmailMessage containing an encoded
verification link and configured expiration notice without invoking email
providers, accessing the database, or logging raw verification tokens.
"""
import html
from app.services.email.action_email_utils import (
    build_action_link,
    format_expiry_duration,
    read_action_email_config,
    validate_raw_email_token,
)
from app.services.email.email_service import EmailMessage, EmailServiceError


class VerificationEmailConfigError(EmailServiceError):
    """Raised when required email verification configuration is missing or invalid."""


def build_verification_email(recipient_email: str, raw_token: str) -> EmailMessage:
    """
    Build a provider-independent EmailMessage for verifying a user's email address.

    Reads `EMAIL_VERIFICATION_URL` and `EMAIL_VERIFICATION_TOKEN_TTL` from Flask
    application configuration and percent-encodes `raw_token` onto the configured URL.
    """
    token = validate_raw_email_token(raw_token, label="Verification token")
    base_url, ttl = read_action_email_config(
        url_key='EMAIL_VERIFICATION_URL',
        ttl_key='EMAIL_VERIFICATION_TOKEN_TTL',
        error_cls=VerificationEmailConfigError,
    )

    verification_link = build_action_link(
        base_url,
        token,
        url_setting_name='EMAIL_VERIFICATION_URL',
        error_cls=VerificationEmailConfigError,
    )
    escaped_link = html.escape(verification_link, quote=True)
    expiry_text = format_expiry_duration(
        ttl,
        ttl_setting_name='EMAIL_VERIFICATION_TOKEN_TTL',
        error_cls=VerificationEmailConfigError,
    )

    subject = "Verify your GGX email address"
    html_body = (
        "<p>Welcome to Good Gaming Exchange (GGX).</p>"
        "<p>Please verify your email address by clicking the link below:</p>"
        f'<p><a href="{escaped_link}">Verify Email Address</a></p>'
        f"<p>If the button above does not work, copy and paste this link into your browser:<br>{escaped_link}</p>"
        f"<p>This verification link will expire in {expiry_text}.</p>"
        "<p>If you did not create a GGX account, you can safely ignore this email.</p>"
    )
    text_body = (
        "Welcome to Good Gaming Exchange (GGX).\n\n"
        "Please verify your email address by opening the link below:\n"
        f"{verification_link}\n\n"
        f"This verification link will expire in {expiry_text}.\n\n"
        "If you did not create a GGX account, you can safely ignore this email."
    )

    return EmailMessage(
        to=recipient_email,
        subject=subject,
        html_body=html_body,
        text_body=text_body,
    )
