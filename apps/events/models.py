"""
Security Event Model.

Stores security events from various sources with severity levels and metadata.
"""

from django.db import models
from django.core.validators import MinLengthValidator

from apps.core.models import TimeStampedModel


class SecurityEvent(TimeStampedModel):
    """
    Model representing a security event from surveillance, SIEM, or AI detectors.
    
    Automatically generates alerts for High and Critical severity events.
    """
    
    class EventType(models.TextChoices):
        INTRUSION = 'intrusion', 'Intrusion'
        MALWARE = 'malware', 'Malware'
        ANOMALY = 'anomaly', 'Anomaly'
        PHISHING = 'phishing', 'Phishing'
        DATA_BREACH = 'data_breach', 'Data Breach'
        UNAUTHORIZED_ACCESS = 'unauthorized_access', 'Unauthorized Access'
        DDOS = 'ddos', 'DDoS Attack'
        OTHER = 'other', 'Other'
    
    class Severity(models.TextChoices):
        LOW = 'low', 'Low'
        MEDIUM = 'medium', 'Medium'
        HIGH = 'high', 'High'
        CRITICAL = 'critical', 'Critical'
    
    # Source information
    source_name = models.CharField(
        max_length=255,
        db_index=True,
        validators=[MinLengthValidator(1)],
        help_text='Name of the source system that detected the event'
    )
    
    # Event classification
    event_type = models.CharField(
        max_length=50,
        choices=EventType.choices,
        db_index=True,
        help_text='Type of security event'
    )
    
    severity = models.CharField(
        max_length=20,
        choices=Severity.choices,
        db_index=True,
        help_text='Severity level of the event'
    )
    
    # Event details
    description = models.TextField(
        validators=[MinLengthValidator(10)],
        help_text='Detailed description of the security event'
    )
    
    # Additional metadata (JSON for flexibility)
    metadata = models.JSONField(
        default=dict,
        blank=True,
        help_text='Additional event metadata in JSON format'
    )
    
    # Source IP and target (common security event fields)
    source_ip = models.GenericIPAddressField(
        null=True,
        blank=True,
        help_text='IP address of the event source'
    )
    
    target_ip = models.GenericIPAddressField(
        null=True,
        blank=True,
        help_text='IP address of the target system'
    )
    
    # Reference for tracking
    external_id = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        db_index=True,
        help_text='External reference ID from source system'
    )
    
    class Meta:
        db_table = 'security_events'
        verbose_name = 'Security Event'
        verbose_name_plural = 'Security Events'
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['source_name', 'event_type']),
            models.Index(fields=['severity', 'created_at']),
            models.Index(fields=['event_type', 'severity']),
            models.Index(fields=['-created_at']),
        ]
    
    def __str__(self):
        return f"{self.source_name} - {self.event_type} - {self.severity} ({self.created_at.strftime('%Y-%m-%d %H:%M')})"
    
    @property
    def is_high_severity(self):
        """Check if this event requires an alert."""
        return self.severity in [self.Severity.HIGH, self.Severity.CRITICAL]
    
    def save(self, *args, **kwargs):
        """Override save to normalize data."""
        # Normalize source name
        self.source_name = self.source_name.strip()
        super().save(*args, **kwargs)
