"""
Django Admin configuration for Security Events.
"""

from django.contrib import admin

from .models import SecurityEvent


@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    """
    Admin configuration for SecurityEvent model.
    """
    list_display = (
        'id', 'source_name', 'event_type', 'severity',
        'created_at', 'has_alert'
    )
    list_filter = ('severity', 'event_type', 'source_name', 'created_at')
    search_fields = ('source_name', 'description', 'external_id')
    readonly_fields = ('created_at', 'updated_at')
    ordering = ('-created_at',)
    date_hierarchy = 'created_at'
    
    fieldsets = (
        ('Source Information', {
            'fields': ('source_name', 'external_id')
        }),
        ('Event Details', {
            'fields': ('event_type', 'severity', 'description')
        }),
        ('Network Information', {
            'fields': ('source_ip', 'target_ip'),
            'classes': ('collapse',)
        }),
        ('Metadata', {
            'fields': ('metadata',),
            'classes': ('collapse',)
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def has_alert(self, obj):
        """Check if this event has an associated alert."""
        return hasattr(obj, 'alert') and obj.alert is not None
    has_alert.boolean = True
    has_alert.short_description = 'Has Alert'
