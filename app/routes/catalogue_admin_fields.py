"""
Administrative Listing Field & Option HTTP API blueprint for GGX Backend (`/api/admin`).

Exposes RBAC-protected CRUD and status-management endpoints for:
  - GameListingField (`/api/admin/listing-fields`)
  - GameListingFieldOption (`/api/admin/listing-fields/<field_id>/options`)

Authorization:
  - All `GET` endpoints require `catalogue.view_all`.
  - All `POST`, `PATCH`, and `DELETE` endpoints require `catalogue.manage`.
"""
from flask import Blueprint, request
from flask_jwt_extended import get_jwt_identity
from app.routes._catalogue_http import (
    handle_catalogue_error,
    paginated_response,
    parse_int_query_param,
    parse_json_object,
    parse_optional_bool_query_param,
    parse_optional_iso_date_value,
    parse_optional_uuid_query_param,
    serialize_admin_game_listing_field,
    serialize_admin_game_listing_field_option,
    success_response,
    validate_json_fields,
    validate_uuid_path_param,
)
from app.services.authorization import require_permissions
from app.services.catalogue import (
    create_game_listing_field,
    create_game_listing_field_option,
    delete_game_listing_field,
    delete_game_listing_field_option,
    get_game_listing_field,
    get_game_listing_field_option,
    list_game_listing_field_options,
    list_game_listing_fields,
    set_game_listing_field_active,
    set_game_listing_field_option_active,
    update_game_listing_field,
    update_game_listing_field_option,
)
from app.services.catalogue.common import UNSET

catalogue_admin_fields_bp = Blueprint(
    'catalogue_admin_fields',
    __name__,
    url_prefix='/api/admin',
)

_CREATE_FIELD_ALLOWED = frozenset({
    'game_id',
    'game_platform_id',
    'field_key',
    'label',
    'field_type',
    'help_text',
    'placeholder',
    'is_required',
    'display_order',
    'min_length',
    'max_length',
    'regex_pattern',
    'min_value',
    'max_value',
    'allow_decimal',
    'min_date',
    'max_date',
    'min_selections',
    'max_selections',
})
_CREATE_FIELD_REQUIRED = frozenset({'game_id', 'field_key', 'label', 'field_type'})

_UPDATE_FIELD_ALLOWED = frozenset({
    'field_key',
    'field_type',
    'label',
    'help_text',
    'placeholder',
    'is_required',
    'display_order',
    'min_length',
    'max_length',
    'regex_pattern',
    'min_value',
    'max_value',
    'allow_decimal',
    'min_date',
    'max_date',
    'min_selections',
    'max_selections',
})

_CREATE_OPTION_ALLOWED = frozenset({'option_value', 'option_label', 'display_order'})
_CREATE_OPTION_REQUIRED = frozenset({'option_value', 'option_label'})
_UPDATE_OPTION_ALLOWED = _CREATE_OPTION_ALLOWED

_STATUS_ALLOWED = frozenset({'is_active'})
_STATUS_REQUIRED = frozenset({'is_active'})


# ---------------------------------------------------------------------------
# Administrative Listing Fields (`/api/admin/listing-fields`)
# ---------------------------------------------------------------------------


@catalogue_admin_fields_bp.route('/listing-fields', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_listing_fields():
    """List GameListingField records with filtering, search, and pagination."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        game_id = parse_optional_uuid_query_param('game_id')
        game_platform_id = parse_optional_uuid_query_param('game_platform_id')
        is_active = parse_optional_bool_query_param('is_active')
        is_published = parse_optional_bool_query_param('is_published')
        result = list_game_listing_fields(
            page=page,
            per_page=per_page,
            game_id=game_id,
            game_platform_id=game_platform_id,
            scope=request.args.get('scope'),
            field_type=request.args.get('field_type'),
            is_active=is_active,
            is_published=is_published,
            search=request.args.get('search'),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_fields_lookup_failed',
            failure_message='Could not retrieve listing fields.',
        )

    return paginated_response(
        'listing_fields',
        [serialize_admin_game_listing_field(item) for item in result.items],
        result,
    )


@catalogue_admin_fields_bp.route('/listing-fields', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_listing_field():
    """Create a common (`scope='game'`) or platform-specific listing field."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_CREATE_FIELD_ALLOWED,
            required_fields=_CREATE_FIELD_REQUIRED,
        )
        min_date = (
            parse_optional_iso_date_value(payload['min_date'], label='min_date')
            if 'min_date' in payload
            else None
        )
        max_date = (
            parse_optional_iso_date_value(payload['max_date'], label='max_date')
            if 'max_date' in payload
            else None
        )
        field = create_game_listing_field(
            payload['game_id'],  # type: ignore[arg-type]
            payload['field_key'],  # type: ignore[arg-type]
            payload['label'],  # type: ignore[arg-type]
            payload['field_type'],  # type: ignore[arg-type]
            game_platform_id=payload['game_platform_id'] if 'game_platform_id' in payload else None,  # type: ignore[arg-type]
            help_text=payload['help_text'] if 'help_text' in payload else None,  # type: ignore[arg-type]
            placeholder=payload['placeholder'] if 'placeholder' in payload else None,  # type: ignore[arg-type]
            is_required=payload['is_required'] if 'is_required' in payload else False,  # type: ignore[arg-type]
            display_order=payload['display_order'] if 'display_order' in payload else 0,  # type: ignore[arg-type]
            min_length=payload['min_length'] if 'min_length' in payload else None,  # type: ignore[arg-type]
            max_length=payload['max_length'] if 'max_length' in payload else None,  # type: ignore[arg-type]
            regex_pattern=payload['regex_pattern'] if 'regex_pattern' in payload else None,  # type: ignore[arg-type]
            min_value=payload['min_value'] if 'min_value' in payload else None,  # type: ignore[arg-type]
            max_value=payload['max_value'] if 'max_value' in payload else None,  # type: ignore[arg-type]
            allow_decimal=payload['allow_decimal'] if 'allow_decimal' in payload else None,  # type: ignore[arg-type]
            min_date=min_date,
            max_date=max_date,
            min_selections=payload['min_selections'] if 'min_selections' in payload else None,  # type: ignore[arg-type]
            max_selections=payload['max_selections'] if 'max_selections' in payload else None,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_create_failed',
            failure_message='Could not create listing field.',
        )

    return success_response(
        {'listing_field': serialize_admin_game_listing_field(field)},
        message=f"Created listing field '{field.field_key}'.",
        status_code=201,
    )


@catalogue_admin_fields_bp.route('/listing-fields/<field_id>', methods=['GET'])
@require_permissions('catalogue.view_all')
def get_admin_listing_field(field_id: str):
    """Retrieve a single GameListingField snapshot by UUID."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        field = get_game_listing_field(coerced_field_id)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_lookup_failed',
            failure_message='Could not retrieve listing field.',
        )

    return success_response(
        {'listing_field': serialize_admin_game_listing_field(field)}
    )


@catalogue_admin_fields_bp.route('/listing-fields/<field_id>', methods=['PATCH'])
@require_permissions('catalogue.manage')
def update_admin_listing_field(field_id: str):
    """Partially update a GameListingField preserving UNSET vs explicit None clearing."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_UPDATE_FIELD_ALLOWED,
            require_non_empty=True,
        )
        min_date = (
            parse_optional_iso_date_value(payload['min_date'], label='min_date')
            if 'min_date' in payload
            else UNSET
        )
        max_date = (
            parse_optional_iso_date_value(payload['max_date'], label='max_date')
            if 'max_date' in payload
            else UNSET
        )
        field = update_game_listing_field(
            coerced_field_id,
            field_key=payload['field_key'] if 'field_key' in payload else UNSET,
            field_type=payload['field_type'] if 'field_type' in payload else UNSET,
            label=payload['label'] if 'label' in payload else UNSET,
            help_text=payload['help_text'] if 'help_text' in payload else UNSET,
            placeholder=payload['placeholder'] if 'placeholder' in payload else UNSET,
            is_required=payload['is_required'] if 'is_required' in payload else UNSET,
            display_order=payload['display_order'] if 'display_order' in payload else UNSET,
            min_length=payload['min_length'] if 'min_length' in payload else UNSET,
            max_length=payload['max_length'] if 'max_length' in payload else UNSET,
            regex_pattern=payload['regex_pattern'] if 'regex_pattern' in payload else UNSET,
            min_value=payload['min_value'] if 'min_value' in payload else UNSET,
            max_value=payload['max_value'] if 'max_value' in payload else UNSET,
            allow_decimal=payload['allow_decimal'] if 'allow_decimal' in payload else UNSET,
            min_date=min_date,
            max_date=max_date,
            min_selections=payload['min_selections'] if 'min_selections' in payload else UNSET,
            max_selections=payload['max_selections'] if 'max_selections' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_update_failed',
            failure_message='Could not update listing field.',
        )

    return success_response(
        {'listing_field': serialize_admin_game_listing_field(field)},
        message=f"Updated listing field '{field.field_key}'.",
    )


@catalogue_admin_fields_bp.route('/listing-fields/<field_id>/status', methods=['PATCH'])
@require_permissions('catalogue.manage')
def set_admin_listing_field_status(field_id: str):
    """Activate or deactivate a GameListingField."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_STATUS_ALLOWED,
            required_fields=_STATUS_REQUIRED,
        )
        field = set_game_listing_field_active(
            coerced_field_id,
            payload['is_active'],  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_status_failed',
            failure_message='Could not update listing field status.',
        )

    state_label = 'activated' if field.is_active else 'deactivated'
    return success_response(
        {'listing_field': serialize_admin_game_listing_field(field)},
        message=f"Listing field '{field.field_key}' {state_label}.",
    )


@catalogue_admin_fields_bp.route('/listing-fields/<field_id>', methods=['DELETE'])
@require_permissions('catalogue.manage')
def delete_admin_listing_field(field_id: str):
    """Permanently delete an unused unpublished draft GameListingField."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        delete_game_listing_field(
            coerced_field_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_delete_failed',
            failure_message='Could not delete listing field.',
        )

    return success_response(
        {'deleted_listing_field_id': str(coerced_field_id)},
        message='Listing field deleted successfully.',
    )


# ---------------------------------------------------------------------------
# Administrative Field Options (`/api/admin/listing-fields/<field_id>/options`)
# ---------------------------------------------------------------------------


@catalogue_admin_fields_bp.route('/listing-fields/<field_id>/options', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_listing_field_options(field_id: str):
    """List options belonging to an existing GameListingField (404 when field is missing)."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        is_active = parse_optional_bool_query_param('is_active')
        is_published = parse_optional_bool_query_param('is_published')
        get_game_listing_field(coerced_field_id)
        result = list_game_listing_field_options(
            page=page,
            per_page=per_page,
            field_id=coerced_field_id,
            is_active=is_active,
            is_published=is_published,
            search=request.args.get('search'),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_options_lookup_failed',
            failure_message='Could not retrieve listing field options.',
        )

    return paginated_response(
        'options',
        [serialize_admin_game_listing_field_option(item) for item in result.items],
        result,
    )


@catalogue_admin_fields_bp.route('/listing-fields/<field_id>/options', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_listing_field_option(field_id: str):
    """Create a new option on an option-capable GameListingField."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_CREATE_OPTION_ALLOWED,
            required_fields=_CREATE_OPTION_REQUIRED,
        )
        option = create_game_listing_field_option(
            coerced_field_id,
            payload['option_value'],  # type: ignore[arg-type]
            payload['option_label'],  # type: ignore[arg-type]
            display_order=payload['display_order'] if 'display_order' in payload else 0,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_option_create_failed',
            failure_message='Could not create listing field option.',
        )

    return success_response(
        {'option': serialize_admin_game_listing_field_option(option)},
        message=f"Created listing field option '{option.option_value}'.",
        status_code=201,
    )


@catalogue_admin_fields_bp.route(
    '/listing-fields/<field_id>/options/<option_id>',
    methods=['GET'],
)
@require_permissions('catalogue.view_all')
def get_admin_listing_field_option(field_id: str, option_id: str):
    """Retrieve one GameListingFieldOption scoped strictly to `<field_id>`."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        coerced_option_id = validate_uuid_path_param(option_id, label='option_id')
        option = get_game_listing_field_option(
            coerced_option_id,
            field_id=coerced_field_id,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_option_lookup_failed',
            failure_message='Could not retrieve listing field option.',
        )

    return success_response(
        {'option': serialize_admin_game_listing_field_option(option)}
    )


@catalogue_admin_fields_bp.route(
    '/listing-fields/<field_id>/options/<option_id>',
    methods=['PATCH'],
)
@require_permissions('catalogue.manage')
def update_admin_listing_field_option(field_id: str, option_id: str):
    """Partially update an option strictly scoped to `<field_id>`."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        coerced_option_id = validate_uuid_path_param(option_id, label='option_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_UPDATE_OPTION_ALLOWED,
            require_non_empty=True,
        )
        option = update_game_listing_field_option(
            coerced_option_id,
            field_id=coerced_field_id,
            option_value=payload['option_value'] if 'option_value' in payload else UNSET,
            option_label=payload['option_label'] if 'option_label' in payload else UNSET,
            display_order=payload['display_order'] if 'display_order' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_option_update_failed',
            failure_message='Could not update listing field option.',
        )

    return success_response(
        {'option': serialize_admin_game_listing_field_option(option)},
        message=f"Updated listing field option '{option.option_value}'.",
    )


@catalogue_admin_fields_bp.route(
    '/listing-fields/<field_id>/options/<option_id>/status',
    methods=['PATCH'],
)
@require_permissions('catalogue.manage')
def set_admin_listing_field_option_status(field_id: str, option_id: str):
    """Activate or deactivate an option strictly scoped to `<field_id>`."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        coerced_option_id = validate_uuid_path_param(option_id, label='option_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_STATUS_ALLOWED,
            required_fields=_STATUS_REQUIRED,
        )
        option = set_game_listing_field_option_active(
            coerced_option_id,
            payload['is_active'],  # type: ignore[arg-type]
            field_id=coerced_field_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_option_status_failed',
            failure_message='Could not update listing field option status.',
        )

    state_label = 'activated' if option.is_active else 'deactivated'
    return success_response(
        {'option': serialize_admin_game_listing_field_option(option)},
        message=f"Listing field option '{option.option_value}' {state_label}.",
    )


@catalogue_admin_fields_bp.route(
    '/listing-fields/<field_id>/options/<option_id>',
    methods=['DELETE'],
)
@require_permissions('catalogue.manage')
def delete_admin_listing_field_option(field_id: str, option_id: str):
    """Permanently delete an unused unpublished option strictly scoped to `<field_id>`."""
    try:
        coerced_field_id = validate_uuid_path_param(field_id, label='field_id')
        coerced_option_id = validate_uuid_path_param(option_id, label='option_id')
        delete_game_listing_field_option(
            coerced_option_id,
            field_id=coerced_field_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_listing_field_option_delete_failed',
            failure_message='Could not delete listing field option.',
        )

    return success_response(
        {'deleted_option_id': str(coerced_option_id)},
        message='Listing field option deleted successfully.',
    )
