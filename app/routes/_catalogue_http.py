"""
Shared HTTP validation, serialization, response envelope, and error-translation
helpers for GGX Catalogue API blueprints (`app/routes/catalogue_*.py`).

Follows the project's established response contract:
- Success: `{'status': 'success', 'data': ...}` (with optional `'message'`)
- Pagination: `{'total', 'page', 'per_page', 'total_pages'}`
- Error: `{'status': 'error', 'error': ..., 'message': ...}`
"""
import copy
from datetime import date
import re
import uuid
from flask import jsonify, request
from app.services.catalogue import (
    EffectiveListingSchema,
    GameConflictError,
    GameDependencyError,
    GameListingFieldConflictError,
    GameListingFieldDependencyError,
    GameListingFieldNotFoundError,
    GameListingFieldOptionConflictError,
    GameListingFieldOptionDependencyError,
    GameListingFieldOptionNotFoundError,
    GameListingFieldOptionPersistenceError,
    GameListingFieldOptionServiceError,
    GameListingFieldOptionSnapshot,
    GameListingFieldOptionValidationError,
    GameListingFieldPersistenceError,
    GameListingFieldServiceError,
    GameListingFieldSnapshot,
    GameListingFieldValidationError,
    GameNotFoundError,
    GamePersistenceError,
    GamePlatformConfigVersionSummary,
    GamePlatformConflictError,
    GamePlatformDependencyError,
    GamePlatformFieldOptionOverrideConflictError,
    GamePlatformFieldOptionOverrideDependencyError,
    GamePlatformFieldOptionOverrideNotFoundError,
    GamePlatformFieldOptionOverridePersistenceError,
    GamePlatformFieldOptionOverrideServiceError,
    GamePlatformFieldOptionOverrideSnapshot,
    GamePlatformFieldOptionOverrideValidationError,
    GamePlatformFieldOverrideConflictError,
    GamePlatformFieldOverrideDependencyError,
    GamePlatformFieldOverrideNotFoundError,
    GamePlatformFieldOverridePersistenceError,
    GamePlatformFieldOverrideServiceError,
    GamePlatformFieldOverrideSnapshot,
    GamePlatformFieldOverrideValidationError,
    GamePlatformNotFoundError,
    GamePlatformPersistenceError,
    GamePlatformServiceError,
    GamePlatformSnapshot,
    GamePlatformValidationError,
    GameServiceError,
    GameSnapshot,
    GameValidationError,
    PlatformConflictError,
    PlatformDependencyError,
    PlatformNotFoundError,
    PlatformPersistenceError,
    PlatformServiceError,
    PlatformSnapshot,
    PlatformValidationError,
    PublicationConflictError,
    PublicationPersistenceError,
    PublicationRevisionMismatchError,
    PublicationServiceError,
    PublicationValidationError,
    PublishGamePlatformConfigResult,
    PublishedListingSchema,
    PublishedSchemaNotFoundError,
    SchemaResolverPersistenceError,
    SchemaResolverServiceError,
    SchemaResolverValidationError,
    SchemaValidationIssue,
)
from app.services.catalogue.common import coerce_domain_uuid

_INT_QUERY_RE = re.compile(r'^[+-]?\d+$')
_POSITIVE_INT_PATH_RE = re.compile(r'^\d+$')
_ISO_DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')


class CatalogueRequestValidationError(ValueError):
    """Raised when HTTP query or path inputs fail route-boundary validation."""


class CatalogueInvalidRequestError(ValueError):
    """Raised when an HTTP request body is missing or is not a valid JSON object."""


def error_response(
    error_code: str,
    message: str,
    status_code: int,
    *,
    details: dict[str, object] | None = None,
):
    """Return the standard GGX JSON error envelope."""
    payload: dict[str, object] = {
        'status': 'error',
        'error': error_code,
        'message': message,
    }
    if details:
        payload.update(details)
    return jsonify(payload), status_code


def success_response(
    data: dict[str, object],
    *,
    message: str | None = None,
    status_code: int = 200,
):
    """Return the standard GGX JSON success envelope."""
    payload: dict[str, object] = {
        'status': 'success',
        'data': data,
    }
    if message is not None:
        payload['message'] = message
    return jsonify(payload), status_code


def paginated_response(
    items_key: str,
    serialized_items: list[dict[str, object]],
    result: object,
    *,
    status_code: int = 200,
):
    """Return a standardized paginated list response from a `*ListResult` DTO."""
    return success_response(
        {
            items_key: serialized_items,
            'pagination': {
                'total': int(result.total),  # type: ignore[attr-defined]
                'page': int(result.page),  # type: ignore[attr-defined]
                'per_page': int(result.per_page),  # type: ignore[attr-defined]
                'total_pages': int(result.total_pages),  # type: ignore[attr-defined]
            },
        },
        status_code=status_code,
    )


def parse_int_query_param(name: str, default: int) -> int:
    """Strictly parse a base-10 integer query parameter (rejecting blanks/underscores)."""
    if name not in request.args:
        return default
    raw_value = request.args.get(name)
    if raw_value is None:
        return default
    stripped = raw_value.strip()
    if not stripped or not _INT_QUERY_RE.fullmatch(stripped):
        raise CatalogueRequestValidationError(f"{name} must be an integer.")
    return int(stripped, 10)


def parse_optional_bool_query_param(name: str) -> bool | None:
    """
    Strictly parse an optional boolean query parameter (`true`/`false`/`1`/`0`),
    returning None when omitted or raising `CatalogueRequestValidationError` on invalid input.
    """
    if name not in request.args:
        return None
    raw_value = request.args.get(name, '')
    normalized = raw_value.strip().lower()
    if normalized in ('true', '1'):
        return True
    if normalized in ('false', '0'):
        return False
    raise CatalogueRequestValidationError(f"{name} must be a boolean.")


def parse_optional_uuid_query_param(name: str) -> str | None:
    """
    Return the normalized canonical UUID string if the key was supplied (so blank
    or malformed values trigger validation errors), or None when omitted.
    """
    if name not in request.args:
        return None
    raw_value = request.args.get(name, '')
    coerced_uuid = coerce_domain_uuid(
        raw_value,
        label=name,
        error_cls=CatalogueRequestValidationError,
    )
    return str(coerced_uuid)


def parse_optional_iso_date_value(value: object, *, label: str) -> date | None:
    """
    Strictly parse an optional JSON date field formatted as `YYYY-MM-DD`,
    preserving `None` and rejecting booleans, integers, datetimes, and malformed strings.
    """
    if value is None:
        return None
    if not isinstance(value, str) or _ISO_DATE_RE.fullmatch(value) is None:
        raise CatalogueRequestValidationError(
            f"{label} must be an ISO date string formatted as YYYY-MM-DD or null."
        )
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise CatalogueRequestValidationError(
            f"{label} is not a valid calendar date (expected YYYY-MM-DD)."
        ) from exc


def validate_uuid_path_param(value: object, *, label: str) -> uuid.UUID:
    """Strictly parse a route UUID path parameter."""
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=CatalogueRequestValidationError,
    )


def parse_json_object() -> dict[str, object]:
    """Require a valid JSON object request body."""
    if not request.is_json:
        raise CatalogueInvalidRequestError("Request body must be a valid JSON object.")
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise CatalogueInvalidRequestError("Request body must be a valid JSON object.")
    return payload


def parse_optional_json_object() -> dict[str, object]:
    """
    Parse an optional JSON object request body: an omitted empty body defaults to
    `{}`, while non-empty malformed or non-object payloads raise
    `CatalogueInvalidRequestError`.
    """
    raw_body = request.get_data()
    if not raw_body:
        if request.mimetype and not request.is_json:
            raise CatalogueInvalidRequestError("Request body must be a valid JSON object.")
        return {}
    return parse_json_object()


def parse_positive_int_path_param(value: object, *, label: str) -> int:
    """Strictly parse a positive base-10 integer path parameter (>= 1)."""
    if not isinstance(value, str) or _POSITIVE_INT_PATH_RE.fullmatch(value) is None:
        raise CatalogueRequestValidationError(f"{label} must be a positive integer.")
    parsed = int(value, 10)
    if parsed < 1:
        raise CatalogueRequestValidationError(f"{label} must be a positive integer.")
    return parsed


def validate_json_fields(
    payload: dict[str, object],
    *,
    allowed_fields: frozenset[str],
    required_fields: frozenset[str] = frozenset(),
    require_non_empty: bool = False,
) -> None:
    """Enforce strict JSON allowlist and required/non-empty field invariants."""
    unexpected = sorted(set(payload.keys()) - allowed_fields)
    if unexpected:
        raise CatalogueRequestValidationError(
            f"Unsupported fields: {', '.join(unexpected)}."
        )
    for field_name in sorted(required_fields):
        if field_name not in payload or payload[field_name] is None:
            raise CatalogueRequestValidationError(
                f"Missing required field: {field_name}."
            )
    if require_non_empty and not payload:
        raise CatalogueRequestValidationError(
            "At least one field must be provided for update."
        )


def serialize_public_game(game: GameSnapshot) -> dict[str, object]:
    """Explicit public JSON whitelist for `GameSnapshot`."""
    return {
        'id': str(game.id),
        'name': game.name,
        'slug': game.slug,
        'description': game.description,
        'icon_url': game.icon_url,
        'is_active': bool(game.is_active),
        'display_order': int(game.display_order),
        'created_at': game.created_at.isoformat(),
        'updated_at': game.updated_at.isoformat(),
    }


def serialize_public_platform(platform: PlatformSnapshot) -> dict[str, object]:
    """Explicit public JSON whitelist for `PlatformSnapshot`."""
    return {
        'id': str(platform.id),
        'name': platform.name,
        'slug': platform.slug,
        'description': platform.description,
        'is_active': bool(platform.is_active),
        'display_order': int(platform.display_order),
        'created_at': platform.created_at.isoformat(),
        'updated_at': platform.updated_at.isoformat(),
    }


def serialize_public_game_platform(gp: GamePlatformSnapshot) -> dict[str, object]:
    """
    Explicit public JSON whitelist for `GamePlatformSnapshot`.

    Deliberately omits internal draft/revision tracking (`draft_revision`,
    `published_revision`).
    """
    return {
        'id': str(gp.id),
        'game_id': str(gp.game_id),
        'platform_id': str(gp.platform_id),
        'is_active': bool(gp.is_active),
        'display_order': int(gp.display_order),
        'current_config_version': int(gp.current_config_version),
        'created_at': gp.created_at.isoformat(),
        'updated_at': gp.updated_at.isoformat(),
    }


def serialize_admin_game(game: GameSnapshot) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GameSnapshot`."""
    return serialize_public_game(game)


def serialize_admin_platform(platform: PlatformSnapshot) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `PlatformSnapshot`."""
    return serialize_public_platform(platform)


def serialize_admin_game_platform(gp: GamePlatformSnapshot) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GamePlatformSnapshot`."""
    return {
        'id': str(gp.id),
        'game_id': str(gp.game_id),
        'platform_id': str(gp.platform_id),
        'is_active': bool(gp.is_active),
        'display_order': int(gp.display_order),
        'current_config_version': int(gp.current_config_version),
        'draft_revision': int(gp.draft_revision),
        'published_revision': (
            int(gp.published_revision) if gp.published_revision is not None else None
        ),
        'has_unpublished_changes': (
            gp.published_revision is None
            or int(gp.draft_revision) != int(gp.published_revision)
        ),
        'created_at': gp.created_at.isoformat(),
        'updated_at': gp.updated_at.isoformat(),
    }


def serialize_admin_game_listing_field(
    field: GameListingFieldSnapshot,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GameListingFieldSnapshot`."""
    return {
        'id': str(field.id),
        'game_id': str(field.game_id),
        'game_platform_id': (
            str(field.game_platform_id)
            if field.game_platform_id is not None
            else None
        ),
        'scope': field.scope,
        'field_key': field.field_key,
        'label': field.label,
        'field_type': field.field_type,
        'help_text': field.help_text,
        'placeholder': field.placeholder,
        'is_required': bool(field.is_required),
        'is_active': bool(field.is_active),
        'display_order': int(field.display_order),
        'min_length': field.min_length,
        'max_length': field.max_length,
        'regex_pattern': field.regex_pattern,
        'min_value': str(field.min_value) if field.min_value is not None else None,
        'max_value': str(field.max_value) if field.max_value is not None else None,
        'allow_decimal': field.allow_decimal,
        'min_date': field.min_date.isoformat() if field.min_date is not None else None,
        'max_date': field.max_date.isoformat() if field.max_date is not None else None,
        'min_selections': field.min_selections,
        'max_selections': field.max_selections,
        'first_published_at': (
            field.first_published_at.isoformat()
            if field.first_published_at is not None
            else None
        ),
        'is_published': bool(field.is_published),
        'created_at': field.created_at.isoformat(),
        'updated_at': field.updated_at.isoformat(),
    }


def serialize_admin_game_listing_field_option(
    option: GameListingFieldOptionSnapshot,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GameListingFieldOptionSnapshot`."""
    return {
        'id': str(option.id),
        'field_id': str(option.field_id),
        'game_id': str(option.game_id),
        'game_platform_id': (
            str(option.game_platform_id)
            if option.game_platform_id is not None
            else None
        ),
        'scope': option.scope,
        'option_value': option.option_value,
        'option_label': option.option_label,
        'display_order': int(option.display_order),
        'is_active': bool(option.is_active),
        'first_published_at': (
            option.first_published_at.isoformat()
            if option.first_published_at is not None
            else None
        ),
        'is_published': bool(option.is_published),
        'created_at': option.created_at.isoformat(),
        'updated_at': option.updated_at.isoformat(),
    }


def serialize_public_published_schema(
    schema: PublishedListingSchema,
) -> dict[str, object]:
    """
    Explicit public JSON whitelist for `PublishedListingSchema`.

    Deliberately excludes internal administrative metadata (`created_by`,
    `draft_revision_at_publish`).
    """
    return {
        'config_version_id': str(schema.config_version_id),
        'game_platform_id': str(schema.game_platform_id),
        'version_number': int(schema.version_number),
        'schema_hash': schema.schema_hash,
        'created_at': schema.created_at.isoformat(),
        'schema_snapshot': copy.deepcopy(schema.schema_snapshot),
    }


def serialize_admin_field_override(
    override: GamePlatformFieldOverrideSnapshot,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GamePlatformFieldOverrideSnapshot`."""
    return {
        'id': str(override.id),
        'game_id': str(override.game_id),
        'game_platform_id': str(override.game_platform_id),
        'field_id': str(override.field_id),
        'parent_scope': override.parent_scope,
        'label_override': override.label_override,
        'help_text_override': override.help_text_override,
        'clear_help_text': bool(override.clear_help_text),
        'placeholder_override': override.placeholder_override,
        'clear_placeholder': bool(override.clear_placeholder),
        'is_required_override': override.is_required_override,
        'is_active_override': override.is_active_override,
        'display_order_override': override.display_order_override,
        'min_length_override': override.min_length_override,
        'max_length_override': override.max_length_override,
        'regex_pattern_override': override.regex_pattern_override,
        'min_value_override': (
            str(override.min_value_override)
            if override.min_value_override is not None
            else None
        ),
        'max_value_override': (
            str(override.max_value_override)
            if override.max_value_override is not None
            else None
        ),
        'allow_decimal_override': override.allow_decimal_override,
        'min_date_override': (
            override.min_date_override.isoformat()
            if override.min_date_override is not None
            else None
        ),
        'max_date_override': (
            override.max_date_override.isoformat()
            if override.max_date_override is not None
            else None
        ),
        'min_selections_override': override.min_selections_override,
        'max_selections_override': override.max_selections_override,
        'first_published_at': (
            override.first_published_at.isoformat()
            if override.first_published_at is not None
            else None
        ),
        'is_published': bool(override.is_published),
        'created_at': override.created_at.isoformat(),
        'updated_at': override.updated_at.isoformat(),
    }


def serialize_admin_option_override(
    override: GamePlatformFieldOptionOverrideSnapshot,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GamePlatformFieldOptionOverrideSnapshot`."""
    return {
        'id': str(override.id),
        'game_id': str(override.game_id),
        'game_platform_id': str(override.game_platform_id),
        'field_id': str(override.field_id),
        'parent_scope': override.parent_scope,
        'mode': override.mode,
        'option_id': str(override.option_id) if override.option_id is not None else None,
        'is_excluded': bool(override.is_excluded),
        'label_override': override.label_override,
        'display_order_override': override.display_order_override,
        'added_option_value': override.added_option_value,
        'added_option_label': override.added_option_label,
        'added_display_order': override.added_display_order,
        'added_is_active': bool(override.added_is_active),
        'first_published_at': (
            override.first_published_at.isoformat()
            if override.first_published_at is not None
            else None
        ),
        'is_published': (
            bool(override.is_published) if override.is_published is not None else None
        ),
        'created_at': override.created_at.isoformat(),
        'updated_at': override.updated_at.isoformat(),
    }


def _serialize_schema_validation_issue(
    issue: SchemaValidationIssue,
) -> dict[str, object]:
    return {
        'code': issue.code,
        'severity': issue.severity,
        'message': issue.message,
        'field_id': str(issue.field_id) if issue.field_id is not None else None,
        'field_key': issue.field_key,
    }


def serialize_admin_draft_schema(
    schema: EffectiveListingSchema,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `EffectiveListingSchema`."""
    serialized_fields: list[dict[str, object]] = []
    for field in schema.fields:
        rules = field.validation_rules
        serialized_fields.append({
            'id': str(field.id),
            'field_key': field.field_key,
            'field_type': field.field_type,
            'scope': field.scope,
            'label': field.label,
            'help_text': field.help_text,
            'placeholder': field.placeholder,
            'is_required': bool(field.is_required),
            'is_active': bool(field.is_active),
            'display_order': int(field.display_order),
            'field_override_id': (
                str(field.field_override_id)
                if field.field_override_id is not None
                else None
            ),
            'has_override': bool(field.has_override),
            'first_published_at': (
                field.first_published_at.isoformat()
                if field.first_published_at is not None
                else None
            ),
            'validation_rules': {
                'min_length': rules.min_length,
                'max_length': rules.max_length,
                'regex_pattern': rules.regex_pattern,
                'min_value': str(rules.min_value) if rules.min_value is not None else None,
                'max_value': str(rules.max_value) if rules.max_value is not None else None,
                'allow_decimal': rules.allow_decimal,
                'min_date': rules.min_date.isoformat() if rules.min_date is not None else None,
                'max_date': rules.max_date.isoformat() if rules.max_date is not None else None,
                'min_selections': rules.min_selections,
                'max_selections': rules.max_selections,
            },
            'options': [
                {
                    'id': str(opt.id),
                    'option_value': opt.option_value,
                    'option_label': opt.option_label,
                    'display_order': int(opt.display_order),
                    'is_active': bool(opt.is_active),
                    'is_excluded': bool(opt.is_excluded),
                    'source': opt.source,
                    'base_option_id': (
                        str(opt.base_option_id)
                        if opt.base_option_id is not None
                        else None
                    ),
                    'override_id': (
                        str(opt.override_id) if opt.override_id is not None else None
                    ),
                    'base_is_active': opt.base_is_active,
                    'override_is_excluded': opt.override_is_excluded,
                    'first_published_at': (
                        opt.first_published_at.isoformat()
                        if opt.first_published_at is not None
                        else None
                    ),
                }
                for opt in field.options
            ],
        })

    return {
        'game_id': str(schema.game_id),
        'game_slug': schema.game_slug,
        'game_name': schema.game_name,
        'game_is_active': bool(schema.game_is_active),
        'platform_id': str(schema.platform_id),
        'platform_slug': schema.platform_slug,
        'platform_name': schema.platform_name,
        'platform_is_active': bool(schema.platform_is_active),
        'game_platform_id': str(schema.game_platform_id),
        'game_platform_is_active': bool(schema.game_platform_is_active),
        'draft_revision': int(schema.draft_revision),
        'published_revision': (
            int(schema.published_revision)
            if schema.published_revision is not None
            else None
        ),
        'current_config_version': int(schema.current_config_version),
        'has_unpublished_changes': bool(schema.has_unpublished_changes),
        'include_inactive': bool(schema.include_inactive),
        'include_excluded': bool(schema.include_excluded),
        'has_blocking_errors': any(
            issue.severity == 'error' for issue in schema.validation_issues
        ),
        'fields': serialized_fields,
        'validation_issues': [
            _serialize_schema_validation_issue(issue)
            for issue in schema.validation_issues
        ],
    }


def serialize_admin_config_version_summary(
    summary: GamePlatformConfigVersionSummary,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `GamePlatformConfigVersionSummary`."""
    return {
        'id': str(summary.id),
        'game_platform_id': str(summary.game_platform_id),
        'version_number': int(summary.version_number),
        'draft_revision_at_publish': int(summary.draft_revision_at_publish),
        'schema_hash': summary.schema_hash,
        'created_at': summary.created_at.isoformat(),
        'created_by': (
            str(summary.created_by) if summary.created_by is not None else None
        ),
    }


def serialize_admin_published_schema(
    schema: PublishedListingSchema,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `PublishedListingSchema`."""
    return {
        'config_version_id': str(schema.config_version_id),
        'game_platform_id': str(schema.game_platform_id),
        'version_number': int(schema.version_number),
        'draft_revision_at_publish': int(schema.draft_revision_at_publish),
        'schema_hash': schema.schema_hash,
        'created_at': schema.created_at.isoformat(),
        'created_by': (
            str(schema.created_by) if schema.created_by is not None else None
        ),
        'schema_snapshot': copy.deepcopy(schema.schema_snapshot),
    }


def serialize_publish_result(
    result: PublishGamePlatformConfigResult,
) -> dict[str, object]:
    """Explicit administrative JSON whitelist for `PublishGamePlatformConfigResult`."""
    return {
        'game_platform_id': str(result.game_platform_id),
        'game_id': str(result.game_id),
        'platform_id': str(result.platform_id),
        'published': bool(result.published),
        'version_created': bool(result.version_created),
        'unchanged': bool(result.unchanged),
        'config_version_id': (
            str(result.config_version_id)
            if result.config_version_id is not None
            else None
        ),
        'version_number': int(result.version_number),
        'draft_revision': int(result.draft_revision),
        'published_revision': int(result.published_revision),
        'has_unpublished_changes': bool(result.has_unpublished_changes),
        'schema_hash': result.schema_hash,
        'created_at': (
            result.created_at.isoformat() if result.created_at is not None else None
        ),
        'created_by': (
            str(result.created_by) if result.created_by is not None else None
        ),
        'first_published_entities_stamped': int(result.first_published_entities_stamped),
        'published_schema': (
            serialize_admin_published_schema(result.published_schema)
            if result.published_schema is not None
            else None
        ),
    }


def handle_catalogue_error(
    exc: Exception,
    *,
    failure_error_code: str,
    failure_message: str,
    public: bool = False,
    public_not_found_code: str | None = None,
    public_not_found_message: str | None = None,
):
    """Translate catalogue validation, lookup, conflict, and persistence errors to HTTP."""
    if isinstance(exc, CatalogueInvalidRequestError):
        return error_response('invalid_request', str(exc), 400)
    if isinstance(exc, PublicationValidationError):
        details = (
            {
                'issues': [
                    _serialize_schema_validation_issue(issue)
                    for issue in exc.issues
                ]
            }
            if exc.issues
            else None
        )
        return error_response('validation_error', str(exc), 400, details=details)

    if isinstance(
        exc,
        (
            CatalogueRequestValidationError,
            GameValidationError,
            PlatformValidationError,
            GamePlatformValidationError,
            GameListingFieldValidationError,
            GameListingFieldOptionValidationError,
            GamePlatformFieldOverrideValidationError,
            GamePlatformFieldOptionOverrideValidationError,
            SchemaResolverValidationError,
        ),
    ):
        return error_response('validation_error', str(exc), 400)

    if isinstance(exc, GameNotFoundError):
        return error_response('game_not_found', str(exc), 404)
    if isinstance(exc, PlatformNotFoundError):
        return error_response('platform_not_found', str(exc), 404)
    if isinstance(exc, GameListingFieldNotFoundError):
        return error_response('game_listing_field_not_found', str(exc), 404)
    if isinstance(exc, GameListingFieldOptionNotFoundError):
        return error_response('game_listing_field_option_not_found', str(exc), 404)
    if isinstance(exc, GamePlatformFieldOverrideNotFoundError):
        return error_response('game_platform_field_override_not_found', str(exc), 404)
    if isinstance(exc, GamePlatformFieldOptionOverrideNotFoundError):
        return error_response(
            'game_platform_field_option_override_not_found',
            str(exc),
            404,
        )

    if public and isinstance(
        exc,
        (GamePlatformNotFoundError, PublishedSchemaNotFoundError, GamePlatformConflictError),
    ):
        # Hide missing vs inactive vs unpublished distinction on public discovery endpoints.
        code = public_not_found_code or 'game_platform_not_found'
        msg = public_not_found_message or 'GamePlatform was not found.'
        return error_response(code, msg, 404)

    if isinstance(exc, GamePlatformNotFoundError):
        return error_response('game_platform_not_found', str(exc), 404)
    if isinstance(exc, PublishedSchemaNotFoundError):
        return error_response('published_schema_not_found', str(exc), 404)

    if isinstance(exc, PublicationRevisionMismatchError):
        return error_response(
            'catalogue_conflict',
            str(exc),
            409,
            details={
                'expected_draft_revision': exc.expected_draft_revision,
                'actual_draft_revision': exc.actual_draft_revision,
            },
        )

    if isinstance(
        exc,
        (
            GameConflictError,
            PlatformConflictError,
            GamePlatformConflictError,
            GameListingFieldConflictError,
            GameListingFieldOptionConflictError,
            GamePlatformFieldOverrideConflictError,
            GamePlatformFieldOptionOverrideConflictError,
            PublicationConflictError,
        ),
    ):
        return error_response('catalogue_conflict', str(exc), 409)
    if isinstance(
        exc,
        (
            GameDependencyError,
            PlatformDependencyError,
            GamePlatformDependencyError,
            GameListingFieldDependencyError,
            GameListingFieldOptionDependencyError,
            GamePlatformFieldOverrideDependencyError,
            GamePlatformFieldOptionOverrideDependencyError,
        ),
    ):
        return error_response('catalogue_dependency_error', str(exc), 409)

    if isinstance(
        exc,
        (
            GamePersistenceError,
            PlatformPersistenceError,
            GamePlatformPersistenceError,
            GameListingFieldPersistenceError,
            GameListingFieldOptionPersistenceError,
            GamePlatformFieldOverridePersistenceError,
            GamePlatformFieldOptionOverridePersistenceError,
            SchemaResolverPersistenceError,
            PublicationPersistenceError,
            GameServiceError,
            PlatformServiceError,
            GamePlatformServiceError,
            GameListingFieldServiceError,
            GameListingFieldOptionServiceError,
            GamePlatformFieldOverrideServiceError,
            GamePlatformFieldOptionOverrideServiceError,
            SchemaResolverServiceError,
            PublicationServiceError,
        ),
    ):
        return error_response(failure_error_code, failure_message, 500)

    raise exc
