"""
API Views for Alert Management.

Implements alert listing, filtering, and status management.
"""

from django.db.models import Q
from django.utils import timezone
from drf_spectacular.utils import extend_schema, extend_schema_view, OpenApiParameter
from drf_spectacular.types import OpenApiTypes
from rest_framework import generics, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView

from apps.core.permissions import CanManageAlerts, IsAdmin
from apps.core.responses import APIResponse
from apps.core.pagination import StandardPagination

from .models import Alert
from .serializers import (
    AlertListSerializer,
    AlertDetailSerializer,
    AlertUpdateStatusSerializer,
    AlertBulkUpdateSerializer,
)


@extend_schema_view(
    get=extend_schema(
        tags=['Alerts'],
        summary='List alerts',
        description='Returns a paginated list of alerts. Supports filtering by severity and status.',
        parameters=[
            OpenApiParameter(
                name='status',
                type=OpenApiTypes.STR,
                description='Filter by alert status',
                enum=['open', 'acknowledged', 'resolved'],
            ),
            OpenApiParameter(
                name='severity',
                type=OpenApiTypes.STR,
                description='Filter by event severity',
                enum=['high', 'critical'],
            ),
            OpenApiParameter(
                name='event_type',
                type=OpenApiTypes.STR,
                description='Filter by event type',
            ),
        ],
    ),
)
class AlertListView(generics.ListAPIView):
    """
    List all alerts with filtering support.
    
    Both Admin and Analyst users can view alerts.
    Supports filtering by status, severity, and event type.
    """
    permission_classes = [IsAuthenticated, CanManageAlerts]
    serializer_class = AlertListSerializer
    pagination_class = StandardPagination
    
    def get_queryset(self):
        """
        Get queryset with optional filters.
        Uses select_related to avoid N+1 queries.
        """
        queryset = Alert.objects.select_related(
            'event',
            'acknowledged_by',
            'resolved_by'
        ).all()
        
        # Filter by status
        alert_status = self.request.query_params.get('status')
        if alert_status:
            queryset = queryset.filter(status=alert_status.lower())
        
        # Filter by severity (from related event)
        severity = self.request.query_params.get('severity')
        if severity:
            queryset = queryset.filter(event__severity=severity.lower())
        
        # Filter by event type
        event_type = self.request.query_params.get('event_type')
        if event_type:
            queryset = queryset.filter(event__event_type=event_type.lower())
        
        return queryset.order_by('-created_at')


@extend_schema(
    tags=['Alerts'],
    summary='Get alert details',
    description='Returns detailed information about a specific alert.',
)
class AlertDetailView(generics.RetrieveAPIView):
    """
    Retrieve detailed information about an alert.
    """
    permission_classes = [IsAuthenticated, CanManageAlerts]
    serializer_class = AlertDetailSerializer
    lookup_field = 'pk'
    
    def get_queryset(self):
        return Alert.objects.select_related(
            'event',
            'acknowledged_by',
            'resolved_by'
        ).all()
    
    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        serializer = self.get_serializer(instance)
        return APIResponse.success(data=serializer.data)


@extend_schema(
    tags=['Alerts'],
    summary='Update alert status',
    description='Update the status of an alert (Admin only). Status can be: open, acknowledged, resolved.',
)
class AlertUpdateStatusView(generics.UpdateAPIView):
    """
    Update alert status (Admin only).
    
    Tracks who made the status change and when.
    """
    permission_classes = [IsAuthenticated, IsAdmin]
    serializer_class = AlertUpdateStatusSerializer
    lookup_field = 'pk'
    
    def get_queryset(self):
        return Alert.objects.select_related(
            'event',
            'acknowledged_by',
            'resolved_by'
        ).all()
    
    def update(self, request, *args, **kwargs):
        partial = kwargs.pop('partial', False)
        instance = self.get_object()
        serializer = self.get_serializer(
            instance,
            data=request.data,
            partial=partial
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        
        # Return detailed response
        detail_serializer = AlertDetailSerializer(instance)
        return APIResponse.success(
            data=detail_serializer.data,
            message=f'Alert status updated to {instance.status}.'
        )


@extend_schema(
    tags=['Alerts'],
    summary='Bulk update alert status',
    description='Update the status of multiple alerts at once (Admin only).',
)
class AlertBulkUpdateView(APIView):
    """
    Bulk update alert status (Admin only).
    
    Allows changing status of multiple alerts in a single request.
    """
    permission_classes = [IsAuthenticated, IsAdmin]
    serializer_class = AlertBulkUpdateSerializer
    
    def post(self, request):
        serializer = AlertBulkUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        
        alert_ids = serializer.validated_data['alert_ids']
        new_status = serializer.validated_data['status']
        notes = serializer.validated_data.get('notes', '')
        user = request.user
        
        # Get alerts and update
        alerts = Alert.objects.filter(id__in=alert_ids)
        update_data = {'status': new_status}
        
        if notes:
            update_data['notes'] = notes
        
        if new_status == Alert.Status.ACKNOWLEDGED:
            update_data['acknowledged_at'] = timezone.now()
            update_data['acknowledged_by'] = user
        elif new_status == Alert.Status.RESOLVED:
            update_data['resolved_at'] = timezone.now()
            update_data['resolved_by'] = user
        
        updated_count = alerts.update(**update_data)
        
        return APIResponse.success(
            data={'updated_count': updated_count},
            message=f'Successfully updated {updated_count} alerts to {new_status}.'
        )


@extend_schema(
    tags=['Alerts'],
    summary='Get alert statistics',
    description='Returns aggregated statistics about alerts.',
)
class AlertStatsView(APIView):
    """
    Get alert statistics.
    
    Returns counts grouped by status and severity.
    """
    permission_classes = [IsAuthenticated, CanManageAlerts]
    
    def get(self, request):
        from django.db.models import Count
        
        # Get counts by status
        status_stats = dict(
            Alert.objects.values('status')
            .annotate(count=Count('id'))
            .values_list('status', 'count')
        )
        
        # Get counts by severity (from related event)
        severity_stats = dict(
            Alert.objects.values('event__severity')
            .annotate(count=Count('id'))
            .values_list('event__severity', 'count')
        )
        
        # Total counts
        total = Alert.objects.count()
        open_alerts = Alert.objects.filter(status=Alert.Status.OPEN).count()
        
        return APIResponse.success(
            data={
                'total_alerts': total,
                'open_alerts': open_alerts,
                'by_status': status_stats,
                'by_severity': severity_stats,
            }
        )
