"""
Administrative Catalogue Override, Draft Preview, Publication & Version History
HTTP API blueprint for GGX Backend (`/api/admin`).

Exposes RBAC-protected administrative endpoints for:
  - GamePlatformFieldOverride CRUD (`/api/admin/field-overrides`)
  - GamePlatformFieldOptionOverride Mode A & Mode B CRUD (`/api/admin/option-overrides`)
  - Draft Listing Schema Preview (`/api/admin/game-platforms/<id>/draft-schema`)
  - Configuration Publication (`/api/admin/game-platforms/<id>/publish`)
  - Configuration Version History (`/api/admin/game-platforms/<id>/config-versions`)

Authorization:
  - All `GET` endpoints require `catalogue.view_all`.
  - All `POST`, `PATCH`, and `DELETE` endpoints require `catalogue.manage`.
"""
from flask import Blueprint, request
from flask_jwt_extended import get_jwt_identity
from app.routes._catalogue_http import (
    CatalogueRequestValidationError,
    handle_catalogue_error,
    paginated_response,
    parse_int_query_param,
    parse_json_object,
    parse_optional_bool_query_param,
    parse_optional_iso_date_value,
    parse_optional_json_object,
    parse_optional_uuid_query_param,
    parse_positive_int_path_param,
    serialize_admin_config_version_summary,
    serialize_admin_draft_schema,
    serialize_admin_field_override,
    serialize_admin_option_override,
    serialize_admin_published_schema,
    serialize_publish_result,
    success_response,
    validate_json_fields,
    validate_uuid_path_param,
)
from app.services.authorization import require_permissions
from app.services.catalogue import (
    create_game_platform_field_override,
    create_inherited_option_override,
    create_platform_added_option,
    delete_game_platform_field_override,
    delete_inherited_option_override,
    delete_platform_added_option,
    get_game_platform_field_option_override,
    get_game_platform_field_override,
    get_published_listing_schema,
    list_game_platform_config_versions,
    list_game_platform_field_option_overrides,
    list_game_platform_field_overrides,
    publish_game_platform_config,
    resolve_draft_listing_schema,
    set_platform_added_option_active,
    update_game_platform_field_override,
    update_inherited_option_override,
    update_platform_added_option,
)
from app.services.catalogue.common import UNSET

catalogue_admin_config_bp = Blueprint(
    'catalogue_admin_config',
    __name__,
    url_prefix='/api/admin',
)

_UPDATE_FIELD_OVERRIDE_ALLOWED = frozenset({
    'label_override',
    'help_text_override',
    'clear_help_text',
    'placeholder_override',
    'clear_placeholder',
    'is_required_override',
    'is_active_override',
    'display_order_override',
    'min_length_override',
    'max_length_override',
    'regex_pattern_override',
    'min_value_override',
    'max_value_override',
    'allow_decimal_override',
    'min_date_override',
    'max_date_override',
    'min_selections_override',
    'max_selections_override',
})
_CREATE_FIELD_OVERRIDE_ALLOWED = _UPDATE_FIELD_OVERRIDE_ALLOWED | frozenset({
    'game_platform_id',
    'field_id',
})
_CREATE_FIELD_OVERRIDE_REQUIRED = frozenset({'game_platform_id', 'field_id'})

_MODE_A_UPDATE_ALLOWED = frozenset({
    'is_excluded',
    'label_override',
    'display_order_override',
})
_MODE_A_CREATE_ALLOWED = _MODE_A_UPDATE_ALLOWED | frozenset({
    'game_platform_id',
    'option_id',
})
_MODE_A_CREATE_REQUIRED = frozenset({'game_platform_id', 'option_id'})

_MODE_B_UPDATE_ALLOWED = frozenset({
    'added_option_value',
    'added_option_label',
    'added_display_order',
})
_MODE_B_CREATE_ALLOWED = _MODE_B_UPDATE_ALLOWED | frozenset({
    'game_platform_id',
    'field_id',
    'added_is_active',
})
_MODE_B_CREATE_REQUIRED = frozenset({
    'game_platform_id',
    'field_id',
    'added_option_value',
    'added_option_label',
})
_MODE_B_STATUS_ALLOWED = frozenset({'added_is_active'})
_MODE_B_STATUS_REQUIRED = frozenset({'added_is_active'})

_PUBLISH_ALLOWED = frozenset({'expected_draft_revision'})


def _parse_optional_expected_draft_revision(
    payload: dict[str, object],
) -> int | None:
    """
    Strictly validate optional JSON `expected_draft_revision` at the HTTP boundary.

    Accepts omitted keys, explicit `None`, or a positive Python `int` (`>= 1`).
    Rejects `bool`, `str`, `float`, zero, negative integers, lists, dicts, and
    all other types with `CatalogueRequestValidationError` (HTTP 400).
    """
    if 'expected_draft_revision' not in payload:
        return None
    raw_value = payload['expected_draft_revision']
    if raw_value is None:
        return None
    if isinstance(raw_value, bool) or not isinstance(raw_value, int) or raw_value < 1:
        raise CatalogueRequestValidationError(
            "expected_draft_revision must be a positive integer or null."
        )
    return raw_value


# ---------------------------------------------------------------------------
# Administrative Field Overrides (`/api/admin/field-overrides`)
# ---------------------------------------------------------------------------


@catalogue_admin_config_bp.route('/field-overrides', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_field_overrides():
    """List common-field overrides with filtering, search, and pagination."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        game_id = parse_optional_uuid_query_param('game_id')
        game_platform_id = parse_optional_uuid_query_param('game_platform_id')
        field_id = parse_optional_uuid_query_param('field_id')
        is_active_override = parse_optional_bool_query_param('is_active_override')
        is_required_override = parse_optional_bool_query_param('is_required_override')
        is_published = parse_optional_bool_query_param('is_published')
        result = list_game_platform_field_overrides(
            page=page,
            per_page=per_page,
            game_id=game_id,
            game_platform_id=game_platform_id,
            field_id=field_id,
            is_active_override=is_active_override,
            is_required_override=is_required_override,
            is_published=is_published,
            search=request.args.get('search'),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_field_overrides_lookup_failed',
            failure_message='Could not retrieve field overrides.',
        )

    return paginated_response(
        'field_overrides',
        [serialize_admin_field_override(item) for item in result.items],
        result,
    )


@catalogue_admin_config_bp.route('/field-overrides', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_field_override():
    """Create a GamePlatform override for a common (`scope='game'`) field."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_CREATE_FIELD_OVERRIDE_ALLOWED,
            required_fields=_CREATE_FIELD_OVERRIDE_REQUIRED,
        )
        min_date_override = (
            parse_optional_iso_date_value(
                payload['min_date_override'], label='min_date_override'
            )
            if 'min_date_override' in payload
            else None
        )
        max_date_override = (
            parse_optional_iso_date_value(
                payload['max_date_override'], label='max_date_override'
            )
            if 'max_date_override' in payload
            else None
        )
        override = create_game_platform_field_override(
            payload['game_platform_id'],  # type: ignore[arg-type]
            payload['field_id'],  # type: ignore[arg-type]
            label_override=payload['label_override'] if 'label_override' in payload else None,  # type: ignore[arg-type]
            help_text_override=payload['help_text_override'] if 'help_text_override' in payload else None,  # type: ignore[arg-type]
            clear_help_text=payload['clear_help_text'] if 'clear_help_text' in payload else False,  # type: ignore[arg-type]
            placeholder_override=payload['placeholder_override'] if 'placeholder_override' in payload else None,  # type: ignore[arg-type]
            clear_placeholder=payload['clear_placeholder'] if 'clear_placeholder' in payload else False,  # type: ignore[arg-type]
            is_required_override=payload['is_required_override'] if 'is_required_override' in payload else None,  # type: ignore[arg-type]
            is_active_override=payload['is_active_override'] if 'is_active_override' in payload else None,  # type: ignore[arg-type]
            display_order_override=payload['display_order_override'] if 'display_order_override' in payload else None,  # type: ignore[arg-type]
            min_length_override=payload['min_length_override'] if 'min_length_override' in payload else None,  # type: ignore[arg-type]
            max_length_override=payload['max_length_override'] if 'max_length_override' in payload else None,  # type: ignore[arg-type]
            regex_pattern_override=payload['regex_pattern_override'] if 'regex_pattern_override' in payload else None,  # type: ignore[arg-type]
            min_value_override=payload['min_value_override'] if 'min_value_override' in payload else None,  # type: ignore[arg-type]
            max_value_override=payload['max_value_override'] if 'max_value_override' in payload else None,  # type: ignore[arg-type]
            allow_decimal_override=payload['allow_decimal_override'] if 'allow_decimal_override' in payload else None,  # type: ignore[arg-type]
            min_date_override=min_date_override,
            max_date_override=max_date_override,
            min_selections_override=payload['min_selections_override'] if 'min_selections_override' in payload else None,  # type: ignore[arg-type]
            max_selections_override=payload['max_selections_override'] if 'max_selections_override' in payload else None,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_field_override_create_failed',
            failure_message='Could not create field override.',
        )

    return success_response(
        {'field_override': serialize_admin_field_override(override)},
        message='Field override created.',
        status_code=201,
    )


@catalogue_admin_config_bp.route('/field-overrides/<override_id>', methods=['GET'])
@require_permissions('catalogue.view_all')
def get_admin_field_override(override_id: str):
    """Retrieve one GamePlatformFieldOverride snapshot by UUID."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        override = get_game_platform_field_override(coerced_override_id)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_field_override_lookup_failed',
            failure_message='Could not retrieve field override.',
        )

    return success_response(
        {'field_override': serialize_admin_field_override(override)}
    )


@catalogue_admin_config_bp.route('/field-overrides/<override_id>', methods=['PATCH'])
@require_permissions('catalogue.manage')
def update_admin_field_override(override_id: str):
    """Partially update a GamePlatformFieldOverride preserving UNSET vs None."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_UPDATE_FIELD_OVERRIDE_ALLOWED,
            require_non_empty=True,
        )
        min_date_override = (
            parse_optional_iso_date_value(
                payload['min_date_override'], label='min_date_override'
            )
            if 'min_date_override' in payload
            else UNSET
        )
        max_date_override = (
            parse_optional_iso_date_value(
                payload['max_date_override'], label='max_date_override'
            )
            if 'max_date_override' in payload
            else UNSET
        )
        override = update_game_platform_field_override(
            coerced_override_id,
            label_override=payload['label_override'] if 'label_override' in payload else UNSET,
            help_text_override=payload['help_text_override'] if 'help_text_override' in payload else UNSET,
            clear_help_text=payload['clear_help_text'] if 'clear_help_text' in payload else UNSET,
            placeholder_override=payload['placeholder_override'] if 'placeholder_override' in payload else UNSET,
            clear_placeholder=payload['clear_placeholder'] if 'clear_placeholder' in payload else UNSET,
            is_required_override=payload['is_required_override'] if 'is_required_override' in payload else UNSET,
            is_active_override=payload['is_active_override'] if 'is_active_override' in payload else UNSET,
            display_order_override=payload['display_order_override'] if 'display_order_override' in payload else UNSET,
            min_length_override=payload['min_length_override'] if 'min_length_override' in payload else UNSET,
            max_length_override=payload['max_length_override'] if 'max_length_override' in payload else UNSET,
            regex_pattern_override=payload['regex_pattern_override'] if 'regex_pattern_override' in payload else UNSET,
            min_value_override=payload['min_value_override'] if 'min_value_override' in payload else UNSET,
            max_value_override=payload['max_value_override'] if 'max_value_override' in payload else UNSET,
            allow_decimal_override=payload['allow_decimal_override'] if 'allow_decimal_override' in payload else UNSET,
            min_date_override=min_date_override,
            max_date_override=max_date_override,
            min_selections_override=payload['min_selections_override'] if 'min_selections_override' in payload else UNSET,
            max_selections_override=payload['max_selections_override'] if 'max_selections_override' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_field_override_update_failed',
            failure_message='Could not update field override.',
        )

    return success_response(
        {'field_override': serialize_admin_field_override(override)},
        message='Field override updated.',
    )


@catalogue_admin_config_bp.route('/field-overrides/<override_id>', methods=['DELETE'])
@require_permissions('catalogue.manage')
def delete_admin_field_override(override_id: str):
    """Permanently delete an unpublished draft GamePlatformFieldOverride."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        delete_game_platform_field_override(
            coerced_override_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_field_override_delete_failed',
            failure_message='Could not delete field override.',
        )

    return success_response(
        {'deleted_field_override_id': str(coerced_override_id)},
        message='Field override deleted successfully.',
    )


# ---------------------------------------------------------------------------
# Administrative Option Overrides — Shared Reads (`/api/admin/option-overrides`)
# ---------------------------------------------------------------------------


@catalogue_admin_config_bp.route('/option-overrides', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_option_overrides():
    """List Mode A and Mode B option overrides with mode-consistent filters."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        game_id = parse_optional_uuid_query_param('game_id')
        game_platform_id = parse_optional_uuid_query_param('game_platform_id')
        field_id = parse_optional_uuid_query_param('field_id')
        option_id = parse_optional_uuid_query_param('option_id')
        is_excluded = parse_optional_bool_query_param('is_excluded')
        added_is_active = parse_optional_bool_query_param('added_is_active')
        is_published = parse_optional_bool_query_param('is_published')
        result = list_game_platform_field_option_overrides(
            page=page,
            per_page=per_page,
            game_id=game_id,
            game_platform_id=game_platform_id,
            field_id=field_id,
            option_id=option_id,
            mode=request.args.get('mode'),
            is_excluded=is_excluded,
            added_is_active=added_is_active,
            is_published=is_published,
            search=request.args.get('search'),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_option_overrides_lookup_failed',
            failure_message='Could not retrieve option overrides.',
        )

    return paginated_response(
        'option_overrides',
        [serialize_admin_option_override(item) for item in result.items],
        result,
    )


@catalogue_admin_config_bp.route('/option-overrides/<override_id>', methods=['GET'])
@require_permissions('catalogue.view_all')
def get_admin_option_override(override_id: str):
    """Retrieve one Mode A or Mode B option override snapshot by UUID."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        override = get_game_platform_field_option_override(coerced_override_id)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_option_override_lookup_failed',
            failure_message='Could not retrieve option override.',
        )

    return success_response(
        {'option_override': serialize_admin_option_override(override)}
    )


# ---------------------------------------------------------------------------
# Mode A Option Overrides (`/api/admin/option-overrides/inherited`)
# ---------------------------------------------------------------------------


@catalogue_admin_config_bp.route('/option-overrides/inherited', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_inherited_option_override():
    """Create a Mode A inherited common-option exclusion/customization override."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_MODE_A_CREATE_ALLOWED,
            required_fields=_MODE_A_CREATE_REQUIRED,
        )
        override = create_inherited_option_override(
            payload['game_platform_id'],  # type: ignore[arg-type]
            payload['option_id'],  # type: ignore[arg-type]
            is_excluded=payload['is_excluded'] if 'is_excluded' in payload else False,  # type: ignore[arg-type]
            label_override=payload['label_override'] if 'label_override' in payload else None,  # type: ignore[arg-type]
            display_order_override=payload['display_order_override'] if 'display_order_override' in payload else None,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_inherited_option_override_create_failed',
            failure_message='Could not create inherited option override.',
        )

    return success_response(
        {'option_override': serialize_admin_option_override(override)},
        message='Inherited option override created.',
        status_code=201,
    )


@catalogue_admin_config_bp.route(
    '/option-overrides/inherited/<override_id>',
    methods=['PATCH'],
)
@require_permissions('catalogue.manage')
def update_admin_inherited_option_override(override_id: str):
    """Partially update or reset a Mode A inherited option override."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_MODE_A_UPDATE_ALLOWED,
            require_non_empty=True,
        )
        override = update_inherited_option_override(
            coerced_override_id,
            is_excluded=payload['is_excluded'] if 'is_excluded' in payload else UNSET,
            label_override=payload['label_override'] if 'label_override' in payload else UNSET,
            display_order_override=payload['display_order_override'] if 'display_order_override' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_inherited_option_override_update_failed',
            failure_message='Could not update inherited option override.',
        )

    return success_response(
        {'option_override': serialize_admin_option_override(override)},
        message='Inherited option override updated.',
    )


@catalogue_admin_config_bp.route(
    '/option-overrides/inherited/<override_id>',
    methods=['DELETE'],
)
@require_permissions('catalogue.manage')
def delete_admin_inherited_option_override(override_id: str):
    """Delete a Mode A inherited option override on an unpublished GamePlatform."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        delete_inherited_option_override(
            coerced_override_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_inherited_option_override_delete_failed',
            failure_message='Could not delete inherited option override.',
        )

    return success_response(
        {'deleted_option_override_id': str(coerced_override_id)},
        message='Inherited option override deleted successfully.',
    )


# ---------------------------------------------------------------------------
# Mode B Platform-Added Options (`/api/admin/option-overrides/platform-added`)
# ---------------------------------------------------------------------------


@catalogue_admin_config_bp.route('/option-overrides/platform-added', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_platform_added_option():
    """Create a Mode B platform-added option on a common choice listing field."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_MODE_B_CREATE_ALLOWED,
            required_fields=_MODE_B_CREATE_REQUIRED,
        )
        override = create_platform_added_option(
            payload['game_platform_id'],  # type: ignore[arg-type]
            payload['field_id'],  # type: ignore[arg-type]
            payload['added_option_value'],  # type: ignore[arg-type]
            payload['added_option_label'],  # type: ignore[arg-type]
            added_display_order=payload['added_display_order'] if 'added_display_order' in payload else 0,  # type: ignore[arg-type]
            added_is_active=payload['added_is_active'] if 'added_is_active' in payload else True,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_added_option_create_failed',
            failure_message='Could not create platform-added option.',
        )

    return success_response(
        {'option_override': serialize_admin_option_override(override)},
        message=f"Created platform-added option '{override.added_option_value}'.",
        status_code=201,
    )


@catalogue_admin_config_bp.route(
    '/option-overrides/platform-added/<override_id>',
    methods=['PATCH'],
)
@require_permissions('catalogue.manage')
def update_admin_platform_added_option(override_id: str):
    """Partially update a Mode B platform-added option."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_MODE_B_UPDATE_ALLOWED,
            require_non_empty=True,
        )
        override = update_platform_added_option(
            coerced_override_id,
            added_option_value=payload['added_option_value'] if 'added_option_value' in payload else UNSET,
            added_option_label=payload['added_option_label'] if 'added_option_label' in payload else UNSET,
            added_display_order=payload['added_display_order'] if 'added_display_order' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_added_option_update_failed',
            failure_message='Could not update platform-added option.',
        )

    return success_response(
        {'option_override': serialize_admin_option_override(override)},
        message=f"Updated platform-added option '{override.added_option_value}'.",
    )


@catalogue_admin_config_bp.route(
    '/option-overrides/platform-added/<override_id>/status',
    methods=['PATCH'],
)
@require_permissions('catalogue.manage')
def set_admin_platform_added_option_status(override_id: str):
    """Activate or deactivate a Mode B platform-added option."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_MODE_B_STATUS_ALLOWED,
            required_fields=_MODE_B_STATUS_REQUIRED,
        )
        override = set_platform_added_option_active(
            coerced_override_id,
            payload['added_is_active'],  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_added_option_status_failed',
            failure_message='Could not update platform-added option status.',
        )

    state_label = 'activated' if override.added_is_active else 'deactivated'
    return success_response(
        {'option_override': serialize_admin_option_override(override)},
        message=f"Platform-added option '{override.added_option_value}' {state_label}.",
    )


@catalogue_admin_config_bp.route(
    '/option-overrides/platform-added/<override_id>',
    methods=['DELETE'],
)
@require_permissions('catalogue.manage')
def delete_admin_platform_added_option(override_id: str):
    """Permanently delete an unpublished Mode B platform-added option."""
    try:
        coerced_override_id = validate_uuid_path_param(
            override_id, label='override_id'
        )
        delete_platform_added_option(
            coerced_override_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_added_option_delete_failed',
            failure_message='Could not delete platform-added option.',
        )

    return success_response(
        {'deleted_option_override_id': str(coerced_override_id)},
        message='Platform-added option deleted successfully.',
    )


# ---------------------------------------------------------------------------
# Draft Preview, Publication & Version History (`/api/admin/game-platforms/<id>/...`)
# ---------------------------------------------------------------------------


@catalogue_admin_config_bp.route(
    '/game-platforms/<game_platform_id>/draft-schema',
    methods=['GET'],
)
@require_permissions('catalogue.view_all')
def preview_admin_draft_schema(game_platform_id: str):
    """Resolve read-only effective draft listing schema and readiness issues."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id, label='game_platform_id'
        )
        include_inactive_opt = parse_optional_bool_query_param('include_inactive')
        include_excluded_opt = parse_optional_bool_query_param('include_excluded')
        schema = resolve_draft_listing_schema(
            coerced_gp_id,
            include_inactive=(
                include_inactive_opt if include_inactive_opt is not None else False
            ),
            include_excluded=(
                include_excluded_opt if include_excluded_opt is not None else False
            ),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_draft_schema_preview_failed',
            failure_message='Could not resolve draft listing schema.',
        )

    return success_response({'draft_schema': serialize_admin_draft_schema(schema)})


@catalogue_admin_config_bp.route(
    '/game-platforms/<game_platform_id>/publish',
    methods=['POST'],
)
@require_permissions('catalogue.manage')
def publish_admin_game_platform_config(game_platform_id: str):
    """Validate and atomically publish a GamePlatform configuration version."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id, label='game_platform_id'
        )
        payload = parse_optional_json_object()
        validate_json_fields(payload, allowed_fields=_PUBLISH_ALLOWED)
        expected_draft_revision = _parse_optional_expected_draft_revision(payload)
        result = publish_game_platform_config(
            coerced_gp_id,
            actor_user_id=get_jwt_identity(),
            expected_draft_revision=expected_draft_revision,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platform_publish_failed',
            failure_message='Could not publish game-platform configuration.',
        )

    msg = (
        f"Published configuration version v{result.version_number}."
        if result.version_created
        else f"Configuration schema unchanged at v{result.version_number}."
    )
    return success_response(
        {'publication': serialize_publish_result(result)},
        message=msg,
    )


@catalogue_admin_config_bp.route(
    '/game-platforms/<game_platform_id>/config-versions',
    methods=['GET'],
)
@require_permissions('catalogue.view_all')
def list_admin_config_versions(game_platform_id: str):
    """List paginated configuration version summaries (descending version order)."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id, label='game_platform_id'
        )
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        result = list_game_platform_config_versions(
            coerced_gp_id,
            page=page,
            per_page=per_page,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_config_versions_lookup_failed',
            failure_message='Could not retrieve configuration version history.',
        )

    return paginated_response(
        'config_versions',
        [serialize_admin_config_version_summary(item) for item in result.items],
        result,
    )


@catalogue_admin_config_bp.route(
    '/game-platforms/<game_platform_id>/config-versions/<version_number>',
    methods=['GET'],
)
@require_permissions('catalogue.view_all')
def get_admin_config_version(game_platform_id: str, version_number: str):
    """Retrieve an immutable historical snapshot (allowing inactive parent entities)."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id, label='game_platform_id'
        )
        parsed_version = parse_positive_int_path_param(
            version_number, label='version_number'
        )
        published_schema = get_published_listing_schema(
            coerced_gp_id,
            version_number=parsed_version,
            allow_inactive_entities=True,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_config_version_lookup_failed',
            failure_message='Could not retrieve published configuration version.',
        )

    return success_response(
        {'config_version': serialize_admin_published_schema(published_schema)}
    )
