"""
Custom permissions for the Threat Monitoring Platform.

Implements role-based access control for Admin and Analyst users.
"""

from rest_framework import permissions


class IsAdmin(permissions.BasePermission):
    """
    Permission that only allows Admin users to access.
    
    Admin users have full access to all resources.
    """
    message = 'Only administrators can perform this action.'
    
    def has_permission(self, request, view):
        return (
            request.user
            and request.user.is_authenticated
            and request.user.role == 'admin'
        )


class IsAnalyst(permissions.BasePermission):
    """
    Permission that only allows Analyst users to access.
    
    Analyst users have read-only access to alerts.
    """
    message = 'Only analysts can perform this action.'
    
    def has_permission(self, request, view):
        return (
            request.user
            and request.user.is_authenticated
            and request.user.role == 'analyst'
        )


class IsAdminOrReadOnly(permissions.BasePermission):
    """
    Permission that allows:
    - Full access for Admin users
    - Read-only access for Analyst users
    
    SAFE_METHODS are: GET, HEAD, OPTIONS
    """
    message = 'You do not have permission to perform this action.'
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        # Admin has full access
        if request.user.role == 'admin':
            return True
        
        # Analyst has read-only access
        if request.user.role == 'analyst':
            return request.method in permissions.SAFE_METHODS
        
        return False


class IsAdminOrAnalystReadOnly(permissions.BasePermission):
    """
    Permission that allows:
    - Full access for Admin users
    - Read-only access for Analyst users
    - No access for other users
    """
    message = 'You must be an Admin or Analyst to access this resource.'
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        if request.user.role == 'admin':
            return True
        
        if request.user.role == 'analyst':
            return request.method in permissions.SAFE_METHODS
        
        return False
    
    def has_object_permission(self, request, view, obj):
        """Object-level permission check."""
        return self.has_permission(request, view)


class CanIngestEvents(permissions.BasePermission):
    """
    Permission that allows only Admin users to ingest (create) events.
    Both Admin and Analyst can view events.
    """
    message = 'Only administrators can ingest security events.'
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        # Write operations (POST, PUT, PATCH, DELETE) - Admin only
        if request.method not in permissions.SAFE_METHODS:
            return request.user.role == 'admin'
        
        # Read operations - both Admin and Analyst
        return request.user.role in ['admin', 'analyst']


class CanManageAlerts(permissions.BasePermission):
    """
    Permission for alert management:
    - Admin: Full access (view, update status)
    - Analyst: Read-only access
    """
    message = 'You do not have permission to manage alerts.'
    
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        
        # Write operations - Admin only
        if request.method not in permissions.SAFE_METHODS:
            return request.user.role == 'admin'
        
        # Read operations - both Admin and Analyst
        return request.user.role in ['admin', 'analyst']
