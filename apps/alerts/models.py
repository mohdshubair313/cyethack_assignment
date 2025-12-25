"""
Alert Model.

Automatically generated alerts for high-severity security events.
"""

from django.db import models

from apps.core.models import TimeStampedModel
from apps.events.models import SecurityEvent


class Alert(TimeStampedModel):
    """
    Model representing an alert generated from a security event.
    
    Alerts are automatically created for High and Critical severity events
    and can be managed (acknowledged, resolved) by Admin users.
    """
    
    class Status(models.TextChoices):
        OPEN = 'open', 'Open'
        ACKNOWLEDGED = 'acknowledged', 'Acknowledged'
        RESOLVED = 'resolved', 'Resolved'
    
    # Reference to the triggering event
    event = models.OneToOneField(
        SecurityEvent,
        on_delete=models.CASCADE,
        related_name='alert',
        help_text='The security event that triggered this alert'
    )
    
    # Alert status
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.OPEN,
        db_index=True,
        help_text='Current status of the alert'
    )
    
    # Status change tracking
    acknowledged_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text='Timestamp when alert was acknowledged'
    )
    
    resolved_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text='Timestamp when alert was resolved'
    )
    
    # Who handled the alert
    acknowledged_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='acknowledged_alerts',
        help_text='User who acknowledged the alert'
    )
    
    resolved_by = models.ForeignKey(
        'accounts.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='resolved_alerts',
        help_text='User who resolved the alert'
    )
    
    # Notes for tracking resolution
    notes = models.TextField(
        blank=True,
        help_text='Notes about the alert resolution'
    )
    
    class Meta:
        db_table = 'alerts'
        verbose_name = 'Alert'
        verbose_name_plural = 'Alerts'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['status', '-created_at']),
            models.Index(fields=['status']),
            models.Index(fields=['-created_at']),
        ]
    
    def __str__(self):
        return f"Alert #{self.id} - {self.status} - Event: {self.event.event_type}"
    
    @property
    def severity(self):
        """Get severity from related event."""
        return self.event.severity
    
    @property
    def event_type(self):
        """Get event type from related event."""
        return self.event.event_type
    
    @property
    def source_name(self):
        """Get source name from related event."""
        return self.event.source_name
