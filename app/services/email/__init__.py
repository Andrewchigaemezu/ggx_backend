"""
Email services package.

Provides the provider-independent EmailService, message/result value objects,
provider protocol, and delivery error hierarchy for GGX Backend.
"""
from app.services.email.email_service import (
    EmailDeliveryError,
    EmailDispatchStatus,
    EmailMessage,
    EmailProvider,
    EmailSendResult,
    EmailService,
    EmailServiceError,
    InvalidEmailMessageError,
    UnexpectedEmailProviderError,
)

__all__ = [
    'EmailDispatchStatus',
    'EmailMessage',
    'EmailSendResult',
    'EmailProvider',
    'EmailService',
    'EmailServiceError',
    'InvalidEmailMessageError',
    'EmailDeliveryError',
    'UnexpectedEmailProviderError',
]
