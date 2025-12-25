"""
URL Configuration for Threat Monitoring & Alert Management Platform.

This module defines the root URL patterns and API routing.
"""

from django.contrib import admin
from django.urls import path, include
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularRedocView,
    SpectacularSwaggerView,
)

# API Version prefix
API_VERSION = 'api/v1'

urlpatterns = [
    # Django Admin (secured in production)
    path('admin/', admin.site.urls),
    
    # DRF Browsable API Login/Logout
    path('api-auth/', include('rest_framework.urls', namespace='rest_framework')),
    
    # API Documentation
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('api/docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    path('api/redoc/', SpectacularRedocView.as_view(url_name='schema'), name='redoc'),
    
    # API Endpoints
    path(f'{API_VERSION}/auth/', include('apps.accounts.urls')),
    path(f'{API_VERSION}/events/', include('apps.events.urls')),
    path(f'{API_VERSION}/alerts/', include('apps.alerts.urls')),
]

