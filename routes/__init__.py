"""
Routes package.

Registers API blueprints and route handlers for GGX Backend.
"""
from flask import Blueprint, jsonify

api_bp = Blueprint('api', __name__, url_prefix='/api')


@api_bp.route('/health', methods=['GET'])
def health_check():
    """
    Health check endpoint.
    Confirms that the GGX backend service is running.
    """
    return jsonify({
        'status': 'healthy',
        'message': 'GGX Backend is running',
        'service': 'ggx-backend'
    }), 200


def register_routes(app):
    """Register application blueprints."""
    app.register_blueprint(api_bp)
