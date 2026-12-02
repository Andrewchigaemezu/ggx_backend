"""
Authentication services package.

Contains JWT callbacks and authentication-domain services for GGX Backend.
"""
from app.services.authentication.jwt_callbacks import register_jwt_callbacks

__all__ = ['register_jwt_callbacks']
