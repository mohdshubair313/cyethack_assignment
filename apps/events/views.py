"""
API Views for Security Event Management.

Implements event ingestion, listing, and detail endpoints.
"""

from django.db.models import Q
from drf_spectacular.utils import extend_schema, extend_schema_view, OpenApiParameter
from drf_spectacular.types import OpenApiTypes
from rest_framework import generics, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView

from apps.core.permissions import CanIngestEvents
from apps.core.responses import APIResponse
from apps.core.pagination import StandardPagination

from .models import SecurityEvent
from .serializers import (
    SecurityEventCreateSerializer,
    SecurityEventDetailSerializer,
    SecurityEventListSerializer,
    SecurityEventBulkSerializer,
)


@extend_schema_view(
    get=extend_schema(
        tags=['Events'],
        summary='List security events',
        description='Returns a paginated list of security events. Supports filtering by severity, event type, and source.',
        parameters=[
            OpenApiParameter(
                name='severity',
                type=OpenApiTypes.STR,
                description='Filter by severity (low, medium, high, critical)',
                enum=['low', 'medium', 'high', 'critical'],
            ),
            OpenApiParameter(
                name='event_type',
                type=OpenApiTypes.STR,
                description='Filter by event type',
            ),
            OpenApiParameter(
                name='source_name',
                type=OpenApiTypes.STR,
                description='Filter by source name (partial match)',
            ),
            OpenApiParameter(
                name='search',
                type=OpenApiTypes.STR,
                description='Search in description and source name',
            ),
        ],
    ),
    post=extend_schema(
        tags=['Events'],
        summary='Create a security event',
        description='Ingest a new security event. Automatically creates an alert for High/Critical severity events.',
    ),
)
class SecurityEventListCreateView(generics.ListCreateAPIView):
    """
    List security events or create a new event.
    
    GET: Returns paginated list with optional filters
    POST: Create a new security event (Admin only)
    """
    permission_classes = [IsAuthenticated, CanIngestEvents]
    pagination_class = StandardPagination
    
    def get_serializer_class(self):
        if self.request.method == 'POST':
            return SecurityEventCreateSerializer
        return SecurityEventListSerializer
    
    def get_queryset(self):
        """
        Get queryset with optional filters.
        Uses select_related to avoid N+1 queries.
        """
        queryset = SecurityEvent.objects.select_related('alert').all()
        
        # Filter by severity
        severity = self.request.query_params.get('severity')
        if severity:
            queryset = queryset.filter(severity=severity.lower())
        
        # Filter by event type
        event_type = self.request.query_params.get('event_type')
        if event_type:
            queryset = queryset.filter(event_type=event_type.lower())
        
        # Filter by source name (partial match)
        source_name = self.request.query_params.get('source_name')
        if source_name:
            queryset = queryset.filter(source_name__icontains=source_name)
        
        # Search in description and source name
        search = self.request.query_params.get('search')
        if search:
            queryset = queryset.filter(
                Q(description__icontains=search) |
                Q(source_name__icontains=search)
            )
        
        # Order by most recent first
        return queryset.order_by('-created_at')
    
    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        event = serializer.save()
        
        # Return detailed response
        detail_serializer = SecurityEventDetailSerializer(event)
        return APIResponse.created(
            data=detail_serializer.data,
            message='Security event ingested successfully.'
        )


@extend_schema(
    tags=['Events'],
    summary='Get security event details',
    description='Returns detailed information about a specific security event.',
)
class SecurityEventDetailView(generics.RetrieveAPIView):
    """
    Retrieve detailed information about a security event.
    """
    permission_classes = [IsAuthenticated, CanIngestEvents]
    serializer_class = SecurityEventDetailSerializer
    lookup_field = 'pk'
    
    def get_queryset(self):
        return SecurityEvent.objects.select_related('alert').all()
    
    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        serializer = self.get_serializer(instance)
        return APIResponse.success(data=serializer.data)


@extend_schema(
    tags=['Events'],
    summary='Bulk ingest security events',
    description='Ingest multiple security events in a single request (Admin only). Automatically creates alerts for High/Critical severity events.',
)
class SecurityEventBulkCreateView(APIView):
    """
    Bulk create security events.
    
    Allows ingesting multiple events in a single API call for efficiency.
    """
    permission_classes = [IsAuthenticated, CanIngestEvents]
    serializer_class = SecurityEventBulkSerializer
    
    def post(self, request):
        serializer = SecurityEventBulkSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        events = serializer.save()
        
        return APIResponse.created(
            data={
                'count': len(events),
                'events': SecurityEventListSerializer(events, many=True).data,
            },
            message=f'Successfully ingested {len(events)} security events.'
        )


@extend_schema(
    tags=['Events'],
    summary='Get event statistics',
    description='Returns aggregated statistics about security events.',
)
class SecurityEventStatsView(APIView):
    """
    Get security event statistics.
    
    Returns counts grouped by severity and event type.
    """
    permission_classes = [IsAuthenticated, CanIngestEvents]
    
    def get(self, request):
        from django.db.models import Count
        
        # Get counts by severity
        severity_stats = dict(
            SecurityEvent.objects.values('severity')
            .annotate(count=Count('id'))
            .values_list('severity', 'count')
        )
        
        # Get counts by event type
        type_stats = dict(
            SecurityEvent.objects.values('event_type')
            .annotate(count=Count('id'))
            .values_list('event_type', 'count')
        )
        
        # Total counts
        total = SecurityEvent.objects.count()
        high_severity = SecurityEvent.objects.filter(
            severity__in=['high', 'critical']
        ).count()
        
        return APIResponse.success(
            data={
                'total_events': total,
                'high_severity_events': high_severity,
                'by_severity': severity_stats,
                'by_event_type': type_stats,
            }
        )
