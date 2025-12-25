"""
Django Signals for Security Events.

Automatically creates alerts when high-severity events are detected.
"""

import logging
from django.db.models.signals import post_save
from django.dispatch import receiver

from .models import SecurityEvent

logger = logging.getLogger(__name__)


@receiver(post_save, sender=SecurityEvent)
def create_alert_for_high_severity_event(sender, instance, created, **kwargs):
    """
    Automatically create an alert when a High or Critical severity event is created.
    
    This signal ensures that critical security events are immediately flagged
    for attention by creating an associated alert.
    """
    if not created:
        return
    
    if instance.is_high_severity:
        # Import here to avoid circular imports
        from apps.alerts.models import Alert
        
        try:
            alert = Alert.objects.create(
                event=instance,
                status=Alert.Status.OPEN,
            )
            logger.info(
                f"Alert created for {instance.severity} severity event: "
                f"Event ID: {instance.id}, Alert ID: {alert.id}"
            )
        except Exception as e:
            logger.error(
                f"Failed to create alert for event {instance.id}: {str(e)}"
            )
