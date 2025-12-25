"""
API Response utilities for consistent response formatting.
"""

from typing import Any, Dict, List, Optional, Union
from rest_framework.response import Response
from rest_framework import status


class APIResponse:
    """
    Utility class for creating consistent API responses.
    
    Success Response Format:
    {
        "success": true,
        "data": {...},
        "message": "Optional message"
    }
    
    Error Response Format:
    {
        "success": false,
        "error": {
            "code": "ERROR_CODE",
            "message": "Error message",
            "details": {...}
        }
    }
    """
    
    @staticmethod
    def success(
        data: Optional[Union[Dict, List]] = None,
        message: Optional[str] = None,
        status_code: int = status.HTTP_200_OK,
        headers: Optional[Dict] = None
    ) -> Response:
        """
        Create a success response.
        
        Args:
            data: Response data (dict or list)
            message: Optional success message
            status_code: HTTP status code (default: 200)
            headers: Optional response headers
        
        Returns:
            DRF Response object
        """
        response_data = {
            'success': True,
            'data': data,
        }
        
        if message:
            response_data['message'] = message
        
        return Response(response_data, status=status_code, headers=headers)
    
    @staticmethod
    def created(
        data: Optional[Union[Dict, List]] = None,
        message: str = "Resource created successfully."
    ) -> Response:
        """Create a 201 Created response."""
        return APIResponse.success(data, message, status.HTTP_201_CREATED)
    
    @staticmethod
    def no_content() -> Response:
        """Create a 204 No Content response."""
        return Response(status=status.HTTP_204_NO_CONTENT)
    
    @staticmethod
    def error(
        code: str,
        message: str,
        details: Optional[Dict] = None,
        status_code: int = status.HTTP_400_BAD_REQUEST
    ) -> Response:
        """
        Create an error response.
        
        Args:
            code: Error code (e.g., 'VALIDATION_ERROR')
            message: Human-readable error message
            details: Additional error details
            status_code: HTTP status code (default: 400)
        
        Returns:
            DRF Response object
        """
        response_data = {
            'success': False,
            'error': {
                'code': code,
                'message': message,
            }
        }
        
        if details:
            response_data['error']['details'] = details
        
        return Response(response_data, status=status_code)
    
    @staticmethod
    def validation_error(errors: Dict) -> Response:
        """Create a validation error response."""
        return APIResponse.error(
            code='VALIDATION_ERROR',
            message='Validation failed. Please check your input.',
            details=errors,
            status_code=status.HTTP_400_BAD_REQUEST
        )
    
    @staticmethod
    def not_found(message: str = "Resource not found.") -> Response:
        """Create a 404 Not Found response."""
        return APIResponse.error(
            code='NOT_FOUND',
            message=message,
            status_code=status.HTTP_404_NOT_FOUND
        )
    
    @staticmethod
    def unauthorized(message: str = "Authentication required.") -> Response:
        """Create a 401 Unauthorized response."""
        return APIResponse.error(
            code='UNAUTHORIZED',
            message=message,
            status_code=status.HTTP_401_UNAUTHORIZED
        )
    
    @staticmethod
    def forbidden(message: str = "You do not have permission to perform this action.") -> Response:
        """Create a 403 Forbidden response."""
        return APIResponse.error(
            code='FORBIDDEN',
            message=message,
            status_code=status.HTTP_403_FORBIDDEN
        )
