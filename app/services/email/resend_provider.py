"""
Resend email provider adapter for the GGX Email Service.

Implements the provider-independent EmailProvider contract using the official
Resend Python SDK (`resend.Emails.send`) while insulating callers from SDK types,
HTTP details, and sensitive payloads.
"""
from collections.abc import Mapping
import logging
import re
from typing import Any
import requests
import resend
from resend.exceptions import (
    ApplicationError,
    InvalidApiKeyError,
    MissingApiKeyError,
    MissingRequiredFieldsError,
    NoContentError,
    RateLimitError,
    ResendError,
    ValidationError,
)
from app.services.email.email_service import (
    EmailDeliveryError,
    EmailDispatchStatus,
    EmailMessage,
    EmailSendResult,
)

logger = logging.getLogger(__name__)

# Lightweight structural check for sender email addresses (rejects whitespace,
# angle brackets, control chars, multiple '@', and missing domain labels).
_SENDER_EMAIL_RE = re.compile(
    r"^[^\s@<>()\[\]\\,;:\"\x00-\x1f\x7f]+@[^\s@<>()\[\]\\,;:\"\x00-\x1f\x7f]+\.[^\s@<>()\[\]\\,;:\"\x00-\x1f\x7f]+$"
)
_MAX_EMAIL_LENGTH = 320
_INVALID_DISPLAY_NAME_CHARS = frozenset('<>"\\,;')
_QUOTA_EXCEEDED_ERROR_TYPES = frozenset(
    {'daily_quota_exceeded', 'monthly_quota_exceeded'}
)


def _parse_http_status(code: Any) -> int | None:
    """Safely extract an integer HTTP status code from a ResendError code field."""
    if isinstance(code, bool):
        return None
    if isinstance(code, int):
        return code
    if isinstance(code, str):
        stripped = code.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


def _is_network_timeout_cause(exc: BaseException) -> bool:
    """
    Safely traverse both __cause__ and __context__ links (with cycle protection)
    to detect whether an HttpClientError wrapper originated from a known network
    or timeout exception.
    """
    visited: set[int] = set()
    pending: list[BaseException] = [exc]

    while pending:
        current = pending.pop()
        obj_id = id(current)
        if obj_id in visited:
            continue
        visited.add(obj_id)

        if isinstance(
            current,
            (
                requests.Timeout,
                requests.ConnectionError,
                TimeoutError,
                ConnectionError,
            ),
        ):
            return True

        cause = getattr(current, '__cause__', None)
        if isinstance(cause, BaseException) and id(cause) not in visited:
            pending.append(cause)

        context = getattr(current, '__context__', None)
        if isinstance(context, BaseException) and id(context) not in visited:
            pending.append(context)

    return False


class ResendProvider:
    """
    Concrete EmailProvider implementation backed by Resend's official Python SDK.

    Note on SDK global state:
        The official `resend` Python package (2.x) reads `resend.api_key` from a
        module-level global rather than an isolated per-instance client object.
        `ResendProvider.__init__()` assigns `resend.api_key` once during adapter
        construction and never mutates it inside `send()`. Deployments using
        this adapter must configure a single Resend API key per Python process.
    """

    provider_name = 'resend'

    def __init__(
        self,
        api_key: str,
        from_email: str,
        from_name: str | None = None,
    ) -> None:
        if not isinstance(api_key, str):
            raise TypeError("Resend API key must be a string.")
        normalized_key = api_key.strip()
        if not normalized_key or any(ch.isspace() for ch in normalized_key):
            raise ValueError("Resend API key must be a non-empty string without whitespace.")

        if not isinstance(from_email, str):
            raise TypeError("Sender email address must be a string.")
        normalized_email = from_email.strip()
        if (
            not normalized_email
            or len(normalized_email) > _MAX_EMAIL_LENGTH
            or not _SENDER_EMAIL_RE.match(normalized_email)
        ):
            raise ValueError("Sender email address is invalid.")

        normalized_name: str | None = None
        if from_name is not None:
            if not isinstance(from_name, str):
                raise TypeError("Sender display name must be a string or None.")
            stripped_name = from_name.strip()
            if not stripped_name:
                raise ValueError("Sender display name cannot be empty when provided.")
            if any(
                ord(ch) < 32 or ord(ch) == 127 or ch in _INVALID_DISPLAY_NAME_CHARS
                for ch in stripped_name
            ):
                raise ValueError(
                    "Sender display name contains invalid or control characters."
                )
            normalized_name = stripped_name

        self._api_key = normalized_key
        self._from_email = normalized_email
        self._from_address = (
            f"{normalized_name} <{normalized_email}>"
            if normalized_name is not None
            else normalized_email
        )

        # Official Resend SDK stores credentials at module scope; configure once on
        # initialization rather than mutating global state per request.
        resend.api_key = self._api_key

    @property
    def from_address(self) -> str:
        """Return the formatted sender address passed to Resend."""
        return self._from_address

    def send(self, message: EmailMessage) -> EmailSendResult:
        """
        Submit a validated EmailMessage to Resend via `resend.Emails.send`.

        Returns EmailSendResult only when Resend returns a valid acceptance response.
        Translates Resend and transport errors into EmailDeliveryError with explicit
        retryability classification, preserving the original exception as `__cause__`
        without exposing raw API responses, credentials, bodies, or addresses.
        """
        if not isinstance(message, EmailMessage):
            raise TypeError("Expected an EmailMessage instance.")

        params: resend.Emails.SendParams = {
            'from': self._from_address,
            'to': [message.to],
            'subject': message.subject,
        }
        if message.html_body is not None:
            params['html'] = message.html_body
        if message.text_body is not None:
            params['text'] = message.text_body

        try:
            response = resend.Emails.send(params)
        except ResendError as exc:
            raise self._translate_resend_error(exc) from exc
        except NoContentError as exc:
            logger.error("Resend returned an empty response body.")
            raise EmailDeliveryError(
                "Resend API returned an empty response.",
                provider=self.provider_name,
                retryable=False,
            ) from exc
        except (
            requests.Timeout,
            requests.ConnectionError,
            TimeoutError,
            ConnectionError,
        ) as exc:
            logger.warning(
                "Transient network failure communicating with Resend (%s).",
                type(exc).__name__,
            )
            raise EmailDeliveryError(
                "Temporary network failure communicating with Resend.",
                provider=self.provider_name,
                retryable=True,
            ) from exc
        except Exception as exc:
            logger.error(
                "Unexpected Resend SDK error (%s).",
                type(exc).__name__,
            )
            raise EmailDeliveryError(
                f"Resend email submission failed with unexpected {type(exc).__name__}.",
                provider=self.provider_name,
                retryable=False,
            ) from exc

        return self._build_send_result(response)

    def _build_send_result(self, response: Any) -> EmailSendResult:
        """Validate Resend response structure and construct EmailSendResult."""
        if not isinstance(response, Mapping):
            logger.error(
                "Resend returned unexpected response type (%s).",
                type(response).__name__,
            )
            raise EmailDeliveryError(
                "Resend returned a malformed send response.",
                provider=self.provider_name,
                retryable=False,
            )

        raw_id = response.get('id')
        if not isinstance(raw_id, str) or not raw_id.strip():
            logger.error("Resend response is missing a valid message identifier.")
            raise EmailDeliveryError(
                "Resend returned a response without a valid message identifier.",
                provider=self.provider_name,
                retryable=False,
            )

        provider_message_id = raw_id.strip()

        return EmailSendResult(
            provider=self.provider_name,
            provider_message_id=provider_message_id,
            status=EmailDispatchStatus.ACCEPTED,
        )

    def _translate_resend_error(self, exc: ResendError) -> EmailDeliveryError:
        """
        Classify official Resend SDK exceptions into retryable vs non-retryable
        EmailDeliveryError without exposing sensitive exception payloads.
        """
        status_code = _parse_http_status(getattr(exc, 'code', None))
        error_type = getattr(exc, 'error_type', None)
        normalized_error_type = (
            error_type.strip().lower() if isinstance(error_type, str) else ''
        )

        # In resend 2.x, RequestsClient wraps requests.RequestException into RuntimeError
        # which Request.make_request re-raises as ResendError(code=500, error_type='HttpClientError').
        if normalized_error_type == 'httpclienterror':
            if _is_network_timeout_cause(exc):
                logger.warning(
                    "Transient Resend HTTP client failure (code=%s error_type=%s).",
                    status_code,
                    error_type,
                )
                return EmailDeliveryError(
                    "Temporary network or timeout failure communicating with Resend.",
                    provider=self.provider_name,
                    retryable=True,
                )
            logger.error(
                "Non-retryable Resend HTTP client failure (code=%s error_type=%s).",
                status_code,
                error_type,
            )
            return EmailDeliveryError(
                "Resend HTTP client encountered a failure while submitting the email.",
                provider=self.provider_name,
                retryable=False,
            )

        if isinstance(exc, RateLimitError) or status_code == 429:
            if normalized_error_type in _QUOTA_EXCEEDED_ERROR_TYPES:
                logger.error(
                    "Resend sending quota exceeded (code=%s error_type=%s).",
                    status_code,
                    error_type,
                )
                return EmailDeliveryError(
                    "Resend sending quota exceeded.",
                    provider=self.provider_name,
                    retryable=False,
                )
            logger.warning(
                "Resend rate limit encountered (code=%s error_type=%s).",
                status_code,
                error_type,
            )
            return EmailDeliveryError(
                "Resend rate limit exceeded; retry later.",
                provider=self.provider_name,
                retryable=True,
            )

        if isinstance(exc, (MissingApiKeyError, InvalidApiKeyError)) or status_code == 401:
            logger.error(
                "Resend authentication failure (code=%s error_type=%s).",
                status_code,
                error_type,
            )
            return EmailDeliveryError(
                "Resend authentication or API key configuration failed.",
                provider=self.provider_name,
                retryable=False,
            )

        if isinstance(exc, (ValidationError, MissingRequiredFieldsError)) or status_code in (400, 403, 422):
            logger.error(
                "Resend request rejected (code=%s error_type=%s).",
                status_code,
                error_type,
            )
            return EmailDeliveryError(
                "Resend rejected the email request due to invalid parameters or unverified sender configuration.",
                provider=self.provider_name,
                retryable=False,
            )

        if isinstance(exc, ApplicationError) or (
            status_code is not None and 500 <= status_code <= 599
        ):
            logger.warning(
                "Transient Resend server error (code=%s error_type=%s).",
                status_code,
                error_type,
            )
            return EmailDeliveryError(
                "Resend service encountered a temporary server error.",
                provider=self.provider_name,
                retryable=True,
            )

        logger.error(
            "Resend request failed with unclassified error (%s, code=%s, error_type=%s).",
            type(exc).__name__,
            status_code,
            error_type,
        )
        return EmailDeliveryError(
            "Resend rejected or failed to process the email send request.",
            provider=self.provider_name,
            retryable=False,
        )
