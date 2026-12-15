"""
Routes package.

Registers API blueprints and route handlers for GGX Backend.
"""
from flask import Blueprint, jsonify
from app.routes.auth import auth_bp
from app.routes.users import users_bp
from app.routes.audit_logs import audit_logs_bp
from app.routes.catalogue_admin_config import catalogue_admin_config_bp
from app.routes.catalogue_admin_core import admin_core_catalogue_bp
from app.routes.catalogue_admin_fields import catalogue_admin_fields_bp
from app.routes.catalogue_public import public_catalogue_bp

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
    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(audit_logs_bp)
    app.register_blueprint(public_catalogue_bp)
    app.register_blueprint(admin_core_catalogue_bp)
    app.register_blueprint(catalogue_admin_fields_bp)
    app.register_blueprint(catalogue_admin_config_bp)
