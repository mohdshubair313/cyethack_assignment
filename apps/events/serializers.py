"""
Serializers for Security Events.

Handles event ingestion and retrieval with proper validation.
"""

from rest_framework import serializers

from .models import SecurityEvent


class SecurityEventCreateSerializer(serializers.ModelSerializer):
    """
    Serializer for creating security events (POST - event ingestion).
    
    Validates all required fields and normalizes input data.
    """
    
    class Meta:
        model = SecurityEvent
        fields = [
            'id', 'source_name', 'event_type', 'severity',
            'description', 'metadata', 'source_ip', 'target_ip',
            'external_id', 'created_at'
        ]
        read_only_fields = ['id', 'created_at']
    
    def validate_source_name(self, value):
        """Validate and normalize source name."""
        if not value or not value.strip():
            raise serializers.ValidationError(
                'Source name cannot be empty.'
            )
        return value.strip()
    
    def validate_description(self, value):
        """Validate description has sufficient detail."""
        if len(value.strip()) < 10:
            raise serializers.ValidationError(
                'Description must be at least 10 characters long.'
            )
        return value.strip()
    
    def validate_event_type(self, value):
        """Validate event type is a valid choice."""
        valid_types = [choice[0] for choice in SecurityEvent.EventType.choices]
        if value not in valid_types:
            raise serializers.ValidationError(
                f'Invalid event type. Must be one of: {", ".join(valid_types)}'
            )
        return value
    
    def validate_severity(self, value):
        """Validate severity is a valid choice."""
        valid_severities = [choice[0] for choice in SecurityEvent.Severity.choices]
        if value not in valid_severities:
            raise serializers.ValidationError(
                f'Invalid severity. Must be one of: {", ".join(valid_severities)}'
            )
        return value


class SecurityEventDetailSerializer(serializers.ModelSerializer):
    """
    Serializer for retrieving security event details.
    
    Includes all fields and computed properties.
    """
    is_high_severity = serializers.SerializerMethodField()
    has_alert = serializers.SerializerMethodField()
    alert_id = serializers.SerializerMethodField()
    
    class Meta:
        model = SecurityEvent
        fields = [
            'id', 'source_name', 'event_type', 'severity',
            'description', 'metadata', 'source_ip', 'target_ip',
            'external_id', 'is_high_severity', 'has_alert', 'alert_id',
            'created_at', 'updated_at'
        ]
    
    def get_is_high_severity(self, obj):
        return obj.is_high_severity
    
    def get_has_alert(self, obj):
        return hasattr(obj, 'alert') and obj.alert is not None
    
    def get_alert_id(self, obj):
        if hasattr(obj, 'alert') and obj.alert:
            return obj.alert.id
        return None


class SecurityEventListSerializer(serializers.ModelSerializer):
    """
    Serializer for listing security events.
    
    Lightweight serializer with essential fields only.
    """
    
    class Meta:
        model = SecurityEvent
        fields = [
            'id', 'source_name', 'event_type', 'severity',
            'description', 'created_at'
        ]


class BulkSecurityEventCreateSerializer(serializers.ListSerializer):
    """
    Serializer for bulk event ingestion.
    
    Allows creating multiple events in a single request.
    """
    child = SecurityEventCreateSerializer()
    
    def create(self, validated_data):
        events = [SecurityEvent(**item) for item in validated_data]
        return SecurityEvent.objects.bulk_create(events)


class SecurityEventBulkSerializer(serializers.Serializer):
    """
    Wrapper serializer for bulk event ingestion.
    """
    events = SecurityEventCreateSerializer(many=True)
    
    def create(self, validated_data):
        events_data = validated_data['events']
        events = [SecurityEvent(**item) for item in events_data]
        created_events = SecurityEvent.objects.bulk_create(events)
        
        # Trigger alert creation for high-severity events
        # Note: bulk_create doesn't trigger signals, so we handle it manually
        from apps.alerts.models import Alert
        alerts_to_create = []
        for event in created_events:
            if event.is_high_severity:
                alerts_to_create.append(Alert(event=event, status=Alert.Status.OPEN))
        
        if alerts_to_create:
            Alert.objects.bulk_create(alerts_to_create)
        
        return created_events
