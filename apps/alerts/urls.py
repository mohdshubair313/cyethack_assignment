"""
URL patterns for alerts app.
"""

from django.urls import path

from .views import (
    AlertListView,
    AlertDetailView,
    AlertUpdateStatusView,
    AlertBulkUpdateView,
    AlertStatsView,
)

app_name = 'alerts'

urlpatterns = [
    # Alert CRUD
    path('', AlertListView.as_view(), name='alert_list'),
    path('<int:pk>/', AlertDetailView.as_view(), name='alert_detail'),
    path('<int:pk>/status/', AlertUpdateStatusView.as_view(), name='alert_update_status'),
    
    # Bulk operations
    path('bulk-update/', AlertBulkUpdateView.as_view(), name='alert_bulk_update'),
    
    # Statistics
    path('stats/', AlertStatsView.as_view(), name='alert_stats'),
]
