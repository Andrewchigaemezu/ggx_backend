"""
Shared URL construction, configuration validation, and expiry formatting helpers
for transactional action emails (verification and password reset).
"""
from datetime import timedelta
import ipaddress
import re
from urllib.parse import SplitResult, parse_qsl, urlencode, urlsplit, urlunsplit
from flask import current_app
from app.services.email.email_service import EmailServiceError

_HOSTNAME_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.IGNORECASE)


def validate_raw_email_token(raw_token: str, *, label: str) -> str:
    """Validate a raw one-time token before embedding it in an email link."""
    if not isinstance(raw_token, str):
        raise TypeError(f"{label} must be a string.")
    if not raw_token or not raw_token.strip() or raw_token != raw_token.strip():
        raise ValueError(
            f"{label} must be a non-empty string without surrounding whitespace."
        )
    return raw_token


def _is_valid_hostname(hostname: str) -> bool:
    """Validate an IPv4/IPv6 literal or DNS hostname without external dependencies."""
    if not hostname or len(hostname) > 253:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    if hostname.startswith('.') or hostname.endswith('.'):
        return False

    labels = hostname.split('.')
    return all(_HOSTNAME_LABEL_RE.fullmatch(label) is not None for label in labels)


def _validate_and_parse_action_url(
    raw_url: str,
    *,
    url_setting_name: str,
    error_cls: type[EmailServiceError],
) -> tuple[str, SplitResult]:
    """
    Validate an absolute HTTP(S) action URL with a valid hostname, optional valid
    port (1..65535), and no embedded username/password credentials.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise error_cls(f"{url_setting_name} is not configured.")

    normalized_url = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in normalized_url):
        raise error_cls(f"{url_setting_name} must not contain whitespace or control characters.")

    try:
        parsed = urlsplit(normalized_url)
        port = parsed.port
    except ValueError as exc:
        raise error_cls(
            f"{url_setting_name} must be a valid HTTP or HTTPS URL."
        ) from exc

    if parsed.scheme.lower() not in ('http', 'https') or not parsed.netloc:
        raise error_cls(
            f"{url_setting_name} must be a valid HTTP or HTTPS URL."
        )

    if parsed.username is not None or parsed.password is not None or '@' in parsed.netloc:
        raise error_cls(
            f"{url_setting_name} must not contain embedded credentials."
        )

    hostname = parsed.hostname
    if not isinstance(hostname, str) or not _is_valid_hostname(hostname):
        raise error_cls(
            f"{url_setting_name} must include a valid hostname."
        )

    if port is None:
        has_empty_port = (
            ']:' in parsed.netloc
            or (not parsed.netloc.startswith('[') and ':' in parsed.netloc)
        )
        if has_empty_port:
            raise error_cls(
                f"{url_setting_name} contains an invalid port."
            )
    elif not (1 <= port <= 65535):
        raise error_cls(
            f"{url_setting_name} port must be between 1 and 65535."
        )

    return normalized_url, parsed


def build_action_link(
    base_url: str,
    raw_token: str,
    *,
    url_setting_name: str,
    error_cls: type[EmailServiceError],
) -> str:
    """Safely encode `raw_token` as a query parameter onto a configured HTTP(S) URL."""
    _, parsed = _validate_and_parse_action_url(
        base_url,
        url_setting_name=url_setting_name,
        error_cls=error_cls,
    )

    query_params = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if key.lower() != 'token'
    ]
    query_params.append(('token', raw_token))

    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        urlencode(query_params),
        parsed.fragment,
    ))


def format_expiry_duration(
    ttl: timedelta,
    *,
    ttl_setting_name: str,
    error_cls: type[EmailServiceError],
) -> str:
    """Format a positive whole-second timedelta into a human-readable duration string."""
    if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
        raise error_cls(
            f"{ttl_setting_name} must be strictly positive."
        )
    if ttl.microseconds != 0:
        raise error_cls(
            f"{ttl_setting_name} must be an exact whole number of seconds."
        )

    total_seconds = ttl.days * 86400 + ttl.seconds

    def _plural(value: int, unit: str) -> str:
        return f"{value} {unit}" if value == 1 else f"{value} {unit}s"

    if total_seconds >= 172800 and total_seconds % 86400 == 0:
        return _plural(total_seconds // 86400, 'day')
    if total_seconds >= 3600 and total_seconds % 3600 == 0:
        return _plural(total_seconds // 3600, 'hour')
    if total_seconds >= 60 and total_seconds % 60 == 0:
        return _plural(total_seconds // 60, 'minute')

    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    parts: list[str] = []
    if hours:
        parts.append(_plural(hours, 'hour'))
    if minutes:
        parts.append(_plural(minutes, 'minute'))
    if seconds or not parts:
        parts.append(_plural(seconds, 'second'))
    return ' '.join(parts)


def read_action_email_config(
    *,
    url_key: str,
    ttl_key: str,
    error_cls: type[EmailServiceError],
) -> tuple[str, timedelta]:
    """Read and validate the frontend URL and token TTL from Flask configuration."""
    configured_url = current_app.config.get(url_key)
    base_url, _ = _validate_and_parse_action_url(
        configured_url,
        url_setting_name=url_key,
        error_cls=error_cls,
    )

    ttl = current_app.config.get(ttl_key)
    if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
        raise error_cls(f"{ttl_key} must be a positive timedelta.")
    if ttl.microseconds != 0:
        raise error_cls(f"{ttl_key} must be an exact whole number of seconds.")

    return base_url, ttl
