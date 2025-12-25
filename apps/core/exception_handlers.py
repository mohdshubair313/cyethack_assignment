"""
Custom Exception Handlers for the API.

Provides consistent error response formatting across the entire API.
"""

import logging
from typing import Any, Dict, Optional

from django.core.exceptions import PermissionDenied, ValidationError as DjangoValidationError
from django.http import Http404
from rest_framework import status
from rest_framework.exceptions import APIException, ValidationError as DRFValidationError
from rest_framework.response import Response
from rest_framework.views import exception_handler

logger = logging.getLogger(__name__)


def custom_exception_handler(exc: Exception, context: Dict[str, Any]) -> Optional[Response]:
    """
    Custom exception handler that provides consistent error responses.
    
    Response Format:
    {
        "success": false,
        "error": {
            "code": "ERROR_CODE",
            "message": "Human readable message",
            "details": {} // Optional additional details
        }
    }
    """
    # Call REST framework's default exception handler first
    response = exception_handler(exc, context)
    
    if response is not None:
        # Customize the response format
        error_response = {
            'success': False,
            'error': {
                'code': _get_error_code(exc),
                'message': _get_error_message(exc, response),
                'details': _get_error_details(exc, response),
            }
        }
        response.data = error_response
        
        # Log the error
        _log_exception(exc, context)
        
        return response
    
    # Handle Django's Http404
    if isinstance(exc, Http404):
        error_response = {
            'success': False,
            'error': {
                'code': 'NOT_FOUND',
                'message': 'The requested resource was not found.',
                'details': None,
            }
        }
        return Response(error_response, status=status.HTTP_404_NOT_FOUND)
    
    # Handle Django's PermissionDenied
    if isinstance(exc, PermissionDenied):
        error_response = {
            'success': False,
            'error': {
                'code': 'PERMISSION_DENIED',
                'message': 'You do not have permission to perform this action.',
                'details': None,
            }
        }
        return Response(error_response, status=status.HTTP_403_FORBIDDEN)
    
    # Handle Django's ValidationError
    if isinstance(exc, DjangoValidationError):
        error_response = {
            'success': False,
            'error': {
                'code': 'VALIDATION_ERROR',
                'message': 'Validation failed.',
                'details': exc.message_dict if hasattr(exc, 'message_dict') else {'error': str(exc)},
            }
        }
        return Response(error_response, status=status.HTTP_400_BAD_REQUEST)
    
    # Log unhandled exceptions
    logger.exception(f"Unhandled exception: {exc}")
    
    return None


def _get_error_code(exc: Exception) -> str:
    """Get error code from exception."""
    if hasattr(exc, 'default_code'):
        return str(exc.default_code).upper()
    
    error_code_map = {
        'AuthenticationFailed': 'AUTHENTICATION_FAILED',
        'NotAuthenticated': 'NOT_AUTHENTICATED',
        'PermissionDenied': 'PERMISSION_DENIED',
        'NotFound': 'NOT_FOUND',
        'MethodNotAllowed': 'METHOD_NOT_ALLOWED',
        'ValidationError': 'VALIDATION_ERROR',
        'Throttled': 'RATE_LIMIT_EXCEEDED',
    }
    
    return error_code_map.get(exc.__class__.__name__, 'INTERNAL_ERROR')


def _get_error_message(exc: Exception, response: Response) -> str:
    """Get human-readable error message from exception."""
    if hasattr(exc, 'detail'):
        detail = exc.detail
        if isinstance(detail, str):
            return detail
        if isinstance(detail, dict):
            # Get first error message from dict
            for key, value in detail.items():
                if isinstance(value, list) and value:
                    return str(value[0])
                return str(value)
        if isinstance(detail, list) and detail:
            return str(detail[0])
    
    return str(exc)


def _get_error_details(exc: Exception, response: Response) -> Optional[Dict]:
    """Get additional error details for validation errors."""
    if isinstance(exc, (DRFValidationError, DjangoValidationError)):
        if hasattr(exc, 'detail'):
            detail = exc.detail
            if isinstance(detail, dict):
                return detail
            if isinstance(detail, list):
                return {'errors': detail}
    return None


def _log_exception(exc: Exception, context: Dict[str, Any]) -> None:
    """Log exception with context information."""
    view = context.get('view')
    request = context.get('request')
    
    log_data = {
        'exception': exc.__class__.__name__,
        'message': str(exc),
        'view': view.__class__.__name__ if view else None,
        'method': request.method if request else None,
        'path': request.path if request else None,
        'user': str(request.user) if request else None,
    }
    
    if isinstance(exc, (DRFValidationError, DjangoValidationError)):
        logger.warning(f"Validation error: {log_data}")
    elif hasattr(exc, 'status_code') and exc.status_code >= 500:
        logger.error(f"Server error: {log_data}")
    else:
        logger.info(f"Client error: {log_data}")
