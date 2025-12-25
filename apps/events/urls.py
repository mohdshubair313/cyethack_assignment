"""
URL patterns for events app.
"""

from django.urls import path

from .views import (
    SecurityEventListCreateView,
    SecurityEventDetailView,
    SecurityEventBulkCreateView,
    SecurityEventStatsView,
)

app_name = 'events'

urlpatterns = [
    # Event CRUD
    path('', SecurityEventListCreateView.as_view(), name='event_list_create'),
    path('<int:pk>/', SecurityEventDetailView.as_view(), name='event_detail'),
    
    # Bulk operations
    path('bulk/', SecurityEventBulkCreateView.as_view(), name='event_bulk_create'),
    
    # Statistics
    path('stats/', SecurityEventStatsView.as_view(), name='event_stats'),
]
