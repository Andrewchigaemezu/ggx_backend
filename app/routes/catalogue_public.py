"""
Public Catalogue Discovery HTTP API blueprint for GGX Backend (`/api`).

Exposes unauthenticated read-only discovery for active Games, active Platforms,
active published GamePlatform associations (with active parent gating), and
immutable published listing schemas.
"""
from flask import Blueprint, request
from app.routes._catalogue_http import (
    handle_catalogue_error,
    paginated_response,
    parse_int_query_param,
    parse_optional_uuid_query_param,
    serialize_public_game,
    serialize_public_game_platform,
    serialize_public_platform,
    serialize_public_published_schema,
    success_response,
    validate_uuid_path_param,
)
from app.services.catalogue import (
    get_game,
    get_game_platform,
    get_platform,
    get_published_listing_schema,
    list_game_platforms,
    list_games,
    list_platforms,
)

public_catalogue_bp = Blueprint('catalogue_public', __name__, url_prefix='/api')


@public_catalogue_bp.route('/games', methods=['GET'])
def list_public_games():
    """List active catalogue games with pagination and search."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        result = list_games(
            page=page,
            per_page=per_page,
            search=request.args.get('search'),
            is_active=True,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='games_lookup_failed',
            failure_message='Could not retrieve catalogue games.',
            public=True,
        )

    return paginated_response(
        'games',
        [serialize_public_game(game) for game in result.items],
        result,
    )


@public_catalogue_bp.route('/games/<game_id>', methods=['GET'])
def get_public_game(game_id: str):
    """Retrieve details for one active catalogue game."""
    try:
        coerced_game_id = validate_uuid_path_param(game_id, label='game_id')
        game = get_game(coerced_game_id, active_only=True)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='game_lookup_failed',
            failure_message='Could not retrieve catalogue game.',
            public=True,
        )

    return success_response({'game': serialize_public_game(game)})


@public_catalogue_bp.route('/platforms', methods=['GET'])
def list_public_platforms():
    """List active catalogue platforms with pagination and search."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        result = list_platforms(
            page=page,
            per_page=per_page,
            search=request.args.get('search'),
            is_active=True,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='platforms_lookup_failed',
            failure_message='Could not retrieve catalogue platforms.',
            public=True,
        )

    return paginated_response(
        'platforms',
        [serialize_public_platform(platform) for platform in result.items],
        result,
    )


@public_catalogue_bp.route('/platforms/<platform_id>', methods=['GET'])
def get_public_platform(platform_id: str):
    """Retrieve details for one active catalogue platform."""
    try:
        coerced_platform_id = validate_uuid_path_param(platform_id, label='platform_id')
        platform = get_platform(coerced_platform_id, active_only=True)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='platform_lookup_failed',
            failure_message='Could not retrieve catalogue platform.',
            public=True,
        )

    return success_response({'platform': serialize_public_platform(platform)})


@public_catalogue_bp.route('/game-platforms', methods=['GET'])
def list_public_game_platforms():
    """List active, published GamePlatform associations with active parent gating."""
    try:
        page = parse_int_query_param('page', 1)
        per_page = parse_int_query_param('per_page', 20)
        game_id = parse_optional_uuid_query_param('game_id')
        platform_id = parse_optional_uuid_query_param('platform_id')
        result = list_game_platforms(
            page=page,
            per_page=per_page,
            game_id=game_id,
            platform_id=platform_id,
            is_active=True,
            has_published=True,
            require_active_parents=True,
            search=request.args.get('search'),
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='game_platforms_lookup_failed',
            failure_message='Could not retrieve game-platform associations.',
            public=True,
        )

    return paginated_response(
        'game_platforms',
        [serialize_public_game_platform(gp) for gp in result.items],
        result,
    )


@public_catalogue_bp.route('/game-platforms/<game_platform_id>', methods=['GET'])
def get_public_game_platform(game_platform_id: str):
    """Retrieve one active, published GamePlatform association with active parents."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id,
            label='game_platform_id',
        )
        gp = get_game_platform(coerced_gp_id, public_only=True)
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='game_platform_lookup_failed',
            failure_message='Could not retrieve game-platform association.',
            public=True,
        )

    return success_response({'game_platform': serialize_public_game_platform(gp)})


@public_catalogue_bp.route('/game-platforms/<game_platform_id>/listing-schema', methods=['GET'])
def get_public_listing_schema(game_platform_id: str):
    """Retrieve the immutable current published listing schema for a public GamePlatform."""
    try:
        coerced_gp_id = validate_uuid_path_param(
            game_platform_id,
            label='game_platform_id',
        )
        published_schema = get_published_listing_schema(
            coerced_gp_id,
            version_number=None,
            allow_inactive_entities=False,
        )
    except Exception as exc:
        return handle_catalogue_error(
            exc,
            failure_error_code='listing_schema_lookup_failed',
            failure_message='Could not retrieve published listing schema.',
            public=True,
            public_not_found_code='listing_schema_not_found',
            public_not_found_message='Published listing schema was not found.',
        )

    return success_response(
        {'listing_schema': serialize_public_published_schema(published_schema)}
    )
