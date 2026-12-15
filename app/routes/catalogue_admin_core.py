"""
Administrative Core Catalogue HTTP API blueprint for GGX Backend (`/api/admin`).

Exposes RBAC-protected CRUD and status-management endpoints for:
  - Games (`/api/admin/games`)
  - Platforms (`/api/admin/platforms`)
  - GamePlatform associations (`/api/admin/game-platforms`)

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
    parse_optional_uuid_query_param,
    serialize_admin_game,
    serialize_admin_game_platform,
    serialize_admin_platform,
    success_response,
    validate_json_fields,
    validate_uuid_path_param,
)
from app.services.authorization import require_permissions
from app.services.catalogue import (
    create_game,
    create_game_platform,
    create_platform,
    delete_game,
    delete_game_platform,
    delete_platform,
    get_game,
    get_game_platform,
    get_platform,
    list_game_platforms,
    list_games,
    list_platforms,
    set_game_active,
    set_game_platform_active,
    set_platform_active,
    update_game,
    update_game_platform,
    update_platform,
)
from app.services.catalogue.common import UNSET

admin_core_catalogue_bp = Blueprint(
    'catalogue_admin_core',
    __name__,
    url_prefix='/api/admin',
)

_CREATE_GAME_ALLOWED = frozenset({'name', 'slug', 'description', 'icon_url', 'display_order'})
_CREATE_GAME_REQUIRED = frozenset({'name', 'slug'})
_UPDATE_GAME_ALLOWED = _CREATE_GAME_ALLOWED

_CREATE_PLATFORM_ALLOWED = frozenset({'name', 'slug', 'description', 'display_order'})
_CREATE_PLATFORM_REQUIRED = frozenset({'name', 'slug'})
_UPDATE_PLATFORM_ALLOWED = _CREATE_PLATFORM_ALLOWED

_CREATE_GP_ALLOWED = frozenset({'game_id', 'platform_id', 'display_order', 'is_active'})
_CREATE_GP_REQUIRED = frozenset({'game_id', 'platform_id'})
_UPDATE_GP_ALLOWED = frozenset({'display_order'})

_STATUS_ALLOWED = frozenset({'is_active'})
_STATUS_REQUIRED = frozenset({'is_active'})


# ---------------------------------------------------------------------------
# Administrative Games (`/api/admin/games`)
# ---------------------------------------------------------------------------


@admin_core_catalogue_bp.route('/games', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_games():
    """List catalogue games (including inactive) with search, status filter, and pagination."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        is_active = parse_optional_bool_query_param('is_active')
        result = list_games(
            page=page,
            per_page=per_page,
            search=request.args.get('search'),
            is_active=is_active,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_games_lookup_failed',
            failure_message='Could not retrieve catalogue games.',
        )

    return paginated_response(
        'games',
        [serialize_admin_game(item) for item in result.items],
        result,
    )


@admin_core_catalogue_bp.route('/games', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_game():
    """Create a new catalogue game."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_CREATE_GAME_ALLOWED,
            required_fields=_CREATE_GAME_REQUIRED,
        )
        game = create_game(
            payload['name'],  # type: ignore[arg-type]
            payload['slug'],  # type: ignore[arg-type]
            description=payload['description'] if 'description' in payload else None,  # type: ignore[arg-type]
            icon_url=payload['icon_url'] if 'icon_url' in payload else None,  # type: ignore[arg-type]
            display_order=payload['display_order'] if 'display_order' in payload else 0,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_create_failed',
            failure_message='Could not create catalogue game.',
        )

    return success_response(
        {'game': serialize_admin_game(game)},
        message=f"Created game '{game.slug}'.",
        status_code=201,
    )


@admin_core_catalogue_bp.route('/games/<game_id>', methods=['GET'])
@require_permissions('catalogue.view_all')
def get_admin_game(game_id: str):
    """Retrieve one catalogue game (active or inactive) by UUID."""
    try:
        coerced_game_id = validate_uuid_path_param(game_id, label='game_id')
        game = get_game(coerced_game_id, active_only=False)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_lookup_failed',
            failure_message='Could not retrieve catalogue game.',
        )

    return success_response({'game': serialize_admin_game(game)})


@admin_core_catalogue_bp.route('/games/<game_id>', methods=['PATCH'])
@require_permissions('catalogue.manage')
def update_admin_game(game_id: str):
    """Partially update editable properties on a catalogue game."""
    try:
        coerced_game_id = validate_uuid_path_param(game_id, label='game_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_UPDATE_GAME_ALLOWED,
            require_non_empty=True,
        )
        game = update_game(
            coerced_game_id,
            name=payload['name'] if 'name' in payload else UNSET,
            slug=payload['slug'] if 'slug' in payload else UNSET,
            description=payload['description'] if 'description' in payload else UNSET,
            icon_url=payload['icon_url'] if 'icon_url' in payload else UNSET,
            display_order=payload['display_order'] if 'display_order' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_update_failed',
            failure_message='Could not update catalogue game.',
        )

    return success_response(
        {'game': serialize_admin_game(game)},
        message=f"Updated game '{game.slug}'.",
    )


@admin_core_catalogue_bp.route('/games/<game_id>/status', methods=['PATCH'])
@require_permissions('catalogue.manage')
def set_admin_game_status(game_id: str):
    """Activate or deactivate a catalogue game."""
    try:
        coerced_game_id = validate_uuid_path_param(game_id, label='game_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_STATUS_ALLOWED,
            required_fields=_STATUS_REQUIRED,
        )
        game = set_game_active(
            coerced_game_id,
            payload['is_active'],  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_status_failed',
            failure_message='Could not update catalogue game status.',
        )

    state_label = 'activated' if game.is_active else 'deactivated'
    return success_response(
        {'game': serialize_admin_game(game)},
        message=f"Game '{game.slug}' {state_label}.",
    )


@admin_core_catalogue_bp.route('/games/<game_id>', methods=['DELETE'])
@require_permissions('catalogue.manage')
def delete_admin_game(game_id: str):
    """Permanently delete an unused catalogue game."""
    try:
        coerced_game_id = validate_uuid_path_param(game_id, label='game_id')
        delete_game(
            coerced_game_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_delete_failed',
            failure_message='Could not delete catalogue game.',
        )

    return success_response(
        {'deleted_game_id': str(coerced_game_id)},
        message='Game deleted successfully.',
    )


# ---------------------------------------------------------------------------
# Administrative Platforms (`/api/admin/platforms`)
# ---------------------------------------------------------------------------


@admin_core_catalogue_bp.route('/platforms', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_platforms():
    """List catalogue platforms (including inactive) with search, status filter, and pagination."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        is_active = parse_optional_bool_query_param('is_active')
        result = list_platforms(
            page=page,
            per_page=per_page,
            search=request.args.get('search'),
            is_active=is_active,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platforms_lookup_failed',
            failure_message='Could not retrieve catalogue platforms.',
        )

    return paginated_response(
        'platforms',
        [serialize_admin_platform(item) for item in result.items],
        result,
    )


@admin_core_catalogue_bp.route('/platforms', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_platform():
    """Create a new catalogue platform."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_CREATE_PLATFORM_ALLOWED,
            required_fields=_CREATE_PLATFORM_REQUIRED,
        )
        platform = create_platform(
            payload['name'],  # type: ignore[arg-type]
            payload['slug'],  # type: ignore[arg-type]
            description=payload['description'] if 'description' in payload else None,  # type: ignore[arg-type]
            display_order=payload['display_order'] if 'display_order' in payload else 0,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_create_failed',
            failure_message='Could not create catalogue platform.',
        )

    return success_response(
        {'platform': serialize_admin_platform(platform)},
        message=f"Created platform '{platform.slug}'.",
        status_code=201,
    )


@admin_core_catalogue_bp.route('/platforms/<platform_id>', methods=['GET'])
@require_permissions('catalogue.view_all')
def get_admin_platform(platform_id: str):
    """Retrieve one catalogue platform (active or inactive) by UUID."""
    try:
        coerced_platform_id = validate_uuid_path_param(platform_id, label='platform_id')
        platform = get_platform(coerced_platform_id, active_only=False)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_lookup_failed',
            failure_message='Could not retrieve catalogue platform.',
        )

    return success_response({'platform': serialize_admin_platform(platform)})


@admin_core_catalogue_bp.route('/platforms/<platform_id>', methods=['PATCH'])
@require_permissions('catalogue.manage')
def update_admin_platform(platform_id: str):
    """Partially update editable properties on a catalogue platform."""
    try:
        coerced_platform_id = validate_uuid_path_param(platform_id, label='platform_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_UPDATE_PLATFORM_ALLOWED,
            require_non_empty=True,
        )
        platform = update_platform(
            coerced_platform_id,
            name=payload['name'] if 'name' in payload else UNSET,
            slug=payload['slug'] if 'slug' in payload else UNSET,
            description=payload['description'] if 'description' in payload else UNSET,
            display_order=payload['display_order'] if 'display_order' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_update_failed',
            failure_message='Could not update catalogue platform.',
        )

    return success_response(
        {'platform': serialize_admin_platform(platform)},
        message=f"Updated platform '{platform.slug}'.",
    )


@admin_core_catalogue_bp.route('/platforms/<platform_id>/status', methods=['PATCH'])
@require_permissions('catalogue.manage')
def set_admin_platform_status(platform_id: str):
    """Activate or deactivate a catalogue platform."""
    try:
        coerced_platform_id = validate_uuid_path_param(platform_id, label='platform_id')
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_STATUS_ALLOWED,
            required_fields=_STATUS_REQUIRED,
        )
        platform = set_platform_active(
            coerced_platform_id,
            payload['is_active'],  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_status_failed',
            failure_message='Could not update catalogue platform status.',
        )

    state_label = 'activated' if platform.is_active else 'deactivated'
    return success_response(
        {'platform': serialize_admin_platform(platform)},
        message=f"Platform '{platform.slug}' {state_label}.",
    )


@admin_core_catalogue_bp.route('/platforms/<platform_id>', methods=['DELETE'])
@require_permissions('catalogue.manage')
def delete_admin_platform(platform_id: str):
    """Permanently delete an unused catalogue platform."""
    try:
        coerced_platform_id = validate_uuid_path_param(platform_id, label='platform_id')
        delete_platform(
            coerced_platform_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_platform_delete_failed',
            failure_message='Could not delete catalogue platform.',
        )

    return success_response(
        {'deleted_platform_id': str(coerced_platform_id)},
        message='Platform deleted successfully.',
    )


# ---------------------------------------------------------------------------
# Administrative GamePlatforms (`/api/admin/game-platforms`)
# ---------------------------------------------------------------------------


@admin_core_catalogue_bp.route('/game-platforms', methods=['GET'])
@require_permissions('catalogue.view_all')
def list_admin_game_platforms():
    """List GamePlatform associations (including inactive/unpublished) with filters."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        game_id = parse_optional_uuid_query_param('game_id')
        platform_id = parse_optional_uuid_query_param('platform_id')
        is_active = parse_optional_bool_query_param('is_active')
        has_published = parse_optional_bool_query_param('has_published')
        result = list_game_platforms(
            page=page,
            per_page=per_page,
            game_id=game_id,
            platform_id=platform_id,
            is_active=is_active,
            has_published=has_published,
            search=request.args.get('search'),
            require_active_parents=False,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platforms_lookup_failed',
            failure_message='Could not retrieve game-platform associations.',
        )

    return paginated_response(
        'game_platforms',
        [serialize_admin_game_platform(item) for item in result.items],
        result,
    )


@admin_core_catalogue_bp.route('/game-platforms', methods=['POST'])
@require_permissions('catalogue.manage')
def create_admin_game_platform():
    """Create a GamePlatform association between an active Game and Platform."""
    try:
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_CREATE_GP_ALLOWED,
            required_fields=_CREATE_GP_REQUIRED,
        )
        gp = create_game_platform(
            payload['game_id'],  # type: ignore[arg-type]
            payload['platform_id'],  # type: ignore[arg-type]
            display_order=payload['display_order'] if 'display_order' in payload else 0,  # type: ignore[arg-type]
            is_active=payload['is_active'] if 'is_active' in payload else True,  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platform_create_failed',
            failure_message='Could not create game-platform association.',
        )

    return success_response(
        {'game_platform': serialize_admin_game_platform(gp)},
        message='Game-platform association created.',
        status_code=201,
    )


@admin_core_catalogue_bp.route('/game-platforms/<game_platform_id>', methods=['GET'])
@require_permissions('catalogue.view_all')
def get_admin_game_platform(game_platform_id: str):
    """Retrieve one GamePlatform association (active/inactive/unpublished) by UUID."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id,
            label='game_platform_id',
        )
        gp = get_game_platform(coerced_gp_id, public_only=False)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platform_lookup_failed',
            failure_message='Could not retrieve game-platform association.',
        )

    return success_response({'game_platform': serialize_admin_game_platform(gp)})


@admin_core_catalogue_bp.route('/game-platforms/<game_platform_id>', methods=['PATCH'])
@require_permissions('catalogue.manage')
def update_admin_game_platform(game_platform_id: str):
    """Update permitted GamePlatform attributes (`display_order`)."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id,
            label='game_platform_id',
        )
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_UPDATE_GP_ALLOWED,
            require_non_empty=True,
        )
        gp = update_game_platform(
            coerced_gp_id,
            display_order=payload['display_order'] if 'display_order' in payload else UNSET,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platform_update_failed',
            failure_message='Could not update game-platform association.',
        )

    return success_response(
        {'game_platform': serialize_admin_game_platform(gp)},
        message='Game-platform association updated.',
    )


@admin_core_catalogue_bp.route('/game-platforms/<game_platform_id>/status', methods=['PATCH'])
@require_permissions('catalogue.manage')
def set_admin_game_platform_status(game_platform_id: str):
    """Activate or deactivate a GamePlatform association."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id,
            label='game_platform_id',
        )
        payload = parse_json_object()
        validate_json_fields(
            payload,
            allowed_fields=_STATUS_ALLOWED,
            required_fields=_STATUS_REQUIRED,
        )
        gp = set_game_platform_active(
            coerced_gp_id,
            payload['is_active'],  # type: ignore[arg-type]
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platform_status_failed',
            failure_message='Could not update game-platform status.',
        )

    state_label = 'activated' if gp.is_active else 'deactivated'
    return success_response(
        {'game_platform': serialize_admin_game_platform(gp)},
        message=f'Game-platform association {state_label}.',
    )


@admin_core_catalogue_bp.route('/game-platforms/<game_platform_id>', methods=['DELETE'])
@require_permissions('catalogue.manage')
def delete_admin_game_platform(game_platform_id: str):
    """Permanently delete an unused unpublished draft GamePlatform association."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id,
            label='game_platform_id',
        )
        delete_game_platform(
            coerced_gp_id,
            actor_user_id=get_jwt_identity(),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='admin_game_platform_delete_failed',
            failure_message='Could not delete game-platform association.',
        )

    return success_response(
        {'deleted_game_platform_id': str(coerced_gp_id)},
        message='Game-platform association deleted successfully.',
    )
