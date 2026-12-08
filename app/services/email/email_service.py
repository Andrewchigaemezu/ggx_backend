"""
Provider-independent Email Service foundation for the GGX backend.

Defines immutable email message and provider-acceptance result types, a
structural provider contract for dependency injection, normalized error types,
and an application-layer EmailService completely decoupled from Flask request
context, SQLAlchemy models, database transactions, and specific provider SDKs.
"""
from dataclasses import dataclass, field
import logging
import re
from typing import Protocol, runtime_checkable

logger = logging.getLogger(__name__)

# Lightweight structural email check (rejects whitespace, angle brackets, control chars,
# multiple '@' symbols, and missing domain labels). This is intentionally structural only
# and does not guarantee mailbox existence, DNS reachability, or full RFC 5322 compliance.
_EMAIL_ADDRESS_RE = re.compile(
    r"^[^\s@<>()\[\]\\,;:\"\x00-\x1f\x7f]+@[^\s@<>()\[\]\\,;:\"\x00-\x1f\x7f]+\.[^\s@<>()\[\]\\,;:\"\x00-\x1f\x7f]+$"
)
_MAX_EMAIL_LENGTH = 320
_MAX_SUBJECT_LENGTH = 998


class EmailServiceError(RuntimeError):
    """Base exception for all email service errors."""


class InvalidEmailMessageError(EmailServiceError, ValueError):
    """Raised when an EmailMessage fails validation or has malformed fields."""


class EmailDeliveryError(EmailServiceError):
    """Raised when an email provider fails or declines to accept a send request."""

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.retryable = bool(retryable)


class UnexpectedEmailProviderError(EmailDeliveryError):
    """Raised when a provider raises an unexpected non-contract exception."""


class EmailDispatchStatus:
    """
    Provider-level dispatch statuses.

    Represents provider acceptance of the send request for asynchronous
    delivery, not guaranteed end-user inbox placement.
    """
    ACCEPTED = 'accepted'


@dataclass(frozen=True, slots=True)
class EmailMessage:
    """
    Immutable, provider-agnostic email payload.

    HTML and plain-text bodies are excluded from repr() so sensitive contents
    such as verification or password-reset links cannot leak through repr logs.
    """
    to: str
    subject: str
    html_body: str | None = field(default=None, repr=False)
    text_body: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """
        Validate recipient address, subject, and message body content.

        Recipient validation is intentionally structural only and does not
        guarantee mailbox existence or full RFC 5322 compliance.
        """
        if not isinstance(self.to, str):
            raise InvalidEmailMessageError("Recipient email address must be a string.")
        normalized_to = self.to.strip()
        if (
            not normalized_to
            or len(normalized_to) > _MAX_EMAIL_LENGTH
            or not _EMAIL_ADDRESS_RE.match(normalized_to)
        ):
            raise InvalidEmailMessageError("Recipient email address is invalid.")
        object.__setattr__(self, 'to', normalized_to)

        if not isinstance(self.subject, str):
            raise InvalidEmailMessageError("Email subject must be a string.")
        if '\r' in self.subject or '\n' in self.subject:
            raise InvalidEmailMessageError(
                "Email subject must not contain newline characters."
            )
        normalized_subject = self.subject.strip()
        if not normalized_subject:
            raise InvalidEmailMessageError("Email subject cannot be empty.")
        if len(normalized_subject) > _MAX_SUBJECT_LENGTH:
            raise InvalidEmailMessageError(
                f"Email subject exceeds maximum length of {_MAX_SUBJECT_LENGTH} characters."
            )
        object.__setattr__(self, 'subject', normalized_subject)

        if self.html_body is not None:
            if not isinstance(self.html_body, str):
                raise InvalidEmailMessageError("Email html_body must be a string or None.")
            if not self.html_body.strip():
                raise InvalidEmailMessageError("Email html_body cannot be empty when provided.")

        if self.text_body is not None:
            if not isinstance(self.text_body, str):
                raise InvalidEmailMessageError("Email text_body must be a string or None.")
            if not self.text_body.strip():
                raise InvalidEmailMessageError("Email text_body cannot be empty when provided.")

        if self.html_body is None and self.text_body is None:
            raise InvalidEmailMessageError(
                "Email message must include at least one of html_body or text_body."
            )


@dataclass(frozen=True, slots=True)
class EmailSendResult:
    """
    Outcome representing successful provider acceptance of a send request.

    Returning this value inherently means the provider accepted the submission
    for asynchronous dispatch (e.g., returned an API submission ID), not
    confirmed delivery to the recipient's inbox.
    """
    provider: str
    provider_message_id: str | None = None
    status: str = EmailDispatchStatus.ACCEPTED

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("provider name must be a non-empty string.")
        object.__setattr__(self, 'provider', self.provider.strip())

        if self.provider_message_id is not None:
            if not isinstance(self.provider_message_id, str):
                raise TypeError("provider_message_id must be a string or None.")
            normalized_id = self.provider_message_id.strip()
            if not normalized_id:
                raise ValueError("provider_message_id cannot be empty when provided.")
            object.__setattr__(self, 'provider_message_id', normalized_id)

        if not isinstance(self.status, str):
            raise TypeError("status must be a string.")
        normalized_status = self.status.strip()
        if normalized_status != EmailDispatchStatus.ACCEPTED:
            raise ValueError(
                f"Unsupported email dispatch status '{self.status}'. "
                f"Only '{EmailDispatchStatus.ACCEPTED}' is supported."
            )
        object.__setattr__(self, 'status', normalized_status)


@runtime_checkable
class EmailProvider(Protocol):
    """
    Contract that concrete email provider adapters (e.g., ResendProvider)
    must satisfy to integrate with EmailService via dependency injection.
    """

    def send(self, message: EmailMessage) -> EmailSendResult:
        """
        Submit a validated EmailMessage to the downstream provider.

        Implementations should raise EmailDeliveryError if the provider rejects
        the request or encounters a transport failure, and return an
        EmailSendResult only when the provider accepts the send request.
        """
        ...


class EmailService:
    """
    Provider-independent facade for dispatching validated transactional emails.

    Receives a concrete EmailProvider via constructor dependency injection and
    intentionally avoids database access, transaction management, or provider-
    specific configuration.
    """

    def __init__(self, provider: EmailProvider) -> None:
        if provider is None or not callable(getattr(provider, 'send', None)):
            raise TypeError(
                "provider must implement EmailProvider with a callable send(message) method."
            )
        self._provider = provider

    @property
    def provider(self) -> EmailProvider:
        """Return the injected email provider implementation."""
        return self._provider

    def _provider_label(self) -> str:
        name = getattr(self._provider, 'provider_name', None)
        if isinstance(name, str) and name.strip():
            return name.strip()
        return type(self._provider).__name__

    def send_email(self, message: EmailMessage) -> EmailSendResult:
        """
        Validate an EmailMessage and submit it to the injected provider.

        Raises:
            InvalidEmailMessageError: If the message is invalid.
            EmailDeliveryError: If the provider rejects the request or returns
                a malformed send result (treated as a non-retryable contract failure).
            UnexpectedEmailProviderError: If the provider raises an unexpected
                exception outside the EmailServiceError hierarchy.
        """
        if not isinstance(message, EmailMessage):
            raise InvalidEmailMessageError("Expected an EmailMessage instance.")

        message.validate()
        provider_name = self._provider_label()

        try:
            result = self._provider.send(message)
        except EmailServiceError:
            raise
        except Exception as exc:
            # Log exception type and provider only; never log message bodies,
            # raw action tokens, credentials, or third-party exception payloads.
            logger.error(
                "Unexpected failure submitting email via provider=%s (%s).",
                provider_name,
                type(exc).__name__,
            )
            raise UnexpectedEmailProviderError(
                f"Email provider '{provider_name}' encountered an unexpected {type(exc).__name__}.",
                provider=provider_name,
                retryable=False,
            ) from exc

        if not isinstance(result, EmailSendResult):
            raise EmailDeliveryError(
                f"Email provider '{provider_name}' returned an invalid send result (contract failure).",
                provider=provider_name,
                retryable=False,
            )

        logger.info(
            "Email send request accepted by provider=%s status=%s message_id=%s.",
            result.provider,
            result.status,
            result.provider_message_id,
        )
        return result
