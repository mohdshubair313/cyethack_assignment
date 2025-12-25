"""
Serializers for Alerts.

Handles alert retrieval and status updates.
"""

from django.utils import timezone
from rest_framework import serializers

from .models import Alert
from apps.events.serializers import SecurityEventListSerializer


class AlertListSerializer(serializers.ModelSerializer):
    """
    Serializer for listing alerts.
    
    Includes essential event information without deep nesting.
    """
    event_type = serializers.CharField(source='event.event_type', read_only=True)
    source_name = serializers.CharField(source='event.source_name', read_only=True)
    severity = serializers.CharField(source='event.severity', read_only=True)
    event_description = serializers.CharField(source='event.description', read_only=True)
    
    class Meta:
        model = Alert
        fields = [
            'id', 'status', 'event_id', 'event_type', 'source_name',
            'severity', 'event_description', 'created_at'
        ]


class AlertDetailSerializer(serializers.ModelSerializer):
    """
    Serializer for detailed alert information.
    
    Includes full event details and status change history.
    """
    event = SecurityEventListSerializer(read_only=True)
    acknowledged_by_email = serializers.EmailField(
        source='acknowledged_by.email', read_only=True
    )
    resolved_by_email = serializers.EmailField(
        source='resolved_by.email', read_only=True
    )
    
    class Meta:
        model = Alert
        fields = [
            'id', 'status', 'event', 'notes',
            'created_at', 'updated_at',
            'acknowledged_at', 'acknowledged_by_email',
            'resolved_at', 'resolved_by_email'
        ]


class AlertUpdateStatusSerializer(serializers.ModelSerializer):
    """
    Serializer for updating alert status (Admin only).
    
    Handles status transitions and records who made changes.
    """
    status = serializers.ChoiceField(
        choices=Alert.Status.choices,
        required=True
    )
    notes = serializers.CharField(required=False, allow_blank=True)
    
    class Meta:
        model = Alert
        fields = ['status', 'notes']
    
    def validate_status(self, value):
        """Validate status transition is logical."""
        current_status = self.instance.status if self.instance else None
        
        # Define valid transitions
        valid_transitions = {
            Alert.Status.OPEN: [Alert.Status.ACKNOWLEDGED, Alert.Status.RESOLVED],
            Alert.Status.ACKNOWLEDGED: [Alert.Status.OPEN, Alert.Status.RESOLVED],
            Alert.Status.RESOLVED: [Alert.Status.OPEN],  # Allow reopening
        }
        
        if current_status and value not in valid_transitions.get(current_status, []):
            if current_status != value:  # Allow setting to same status
                raise serializers.ValidationError(
                    f"Cannot transition from '{current_status}' to '{value}'."
                )
        
        return value
    
    def update(self, instance, validated_data):
        """Update alert status with tracking."""
        new_status = validated_data.get('status', instance.status)
        user = self.context['request'].user
        
        # Track status changes
        if new_status == Alert.Status.ACKNOWLEDGED and instance.status != Alert.Status.ACKNOWLEDGED:
            instance.acknowledged_at = timezone.now()
            instance.acknowledged_by = user
        
        if new_status == Alert.Status.RESOLVED and instance.status != Alert.Status.RESOLVED:
            instance.resolved_at = timezone.now()
            instance.resolved_by = user
        
        # If reopening, clear resolution data
        if new_status == Alert.Status.OPEN:
            instance.resolved_at = None
            instance.resolved_by = None
        
        instance.status = new_status
        instance.notes = validated_data.get('notes', instance.notes)
        instance.save()
        
        return instance


class AlertBulkUpdateSerializer(serializers.Serializer):
    """
    Serializer for bulk alert status updates.
    """
    alert_ids = serializers.ListField(
        child=serializers.IntegerField(),
        min_length=1,
        max_length=100,
        help_text='List of alert IDs to update'
    )
    status = serializers.ChoiceField(
        choices=Alert.Status.choices,
        required=True
    )
    notes = serializers.CharField(required=False, allow_blank=True)
    
    def validate_alert_ids(self, value):
        """Validate all alert IDs exist."""
        existing_ids = set(
            Alert.objects.filter(id__in=value).values_list('id', flat=True)
        )
        missing_ids = set(value) - existing_ids
        
        if missing_ids:
            raise serializers.ValidationError(
                f"Alerts not found: {list(missing_ids)}"
            )
        
        return value
