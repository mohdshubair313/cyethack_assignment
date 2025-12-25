"""
Django app configuration for events.
"""

from django.apps import AppConfig


class EventsConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'apps.events'
    verbose_name = 'Security Events'
    
    def ready(self):
        # Import signals to register them
        import apps.events.signals  # noqa: F401
