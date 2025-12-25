"""
Django Admin configuration for Alerts.
"""

from django.contrib import admin

from .models import Alert


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    """
    Admin configuration for Alert model.
    """
    list_display = (
        'id', 'status', 'event_type_display', 'severity_display',
        'source_name_display', 'created_at'
    )
    list_filter = ('status', 'created_at', 'event__severity', 'event__event_type')
    search_fields = ('event__source_name', 'event__description', 'notes')
    readonly_fields = (
        'created_at', 'updated_at', 'acknowledged_at', 'resolved_at'
    )
    ordering = ('-created_at',)
    date_hierarchy = 'created_at'
    raw_id_fields = ('event', 'acknowledged_by', 'resolved_by')
    
    fieldsets = (
        ('Alert Information', {
            'fields': ('event', 'status', 'notes')
        }),
        ('Status History', {
            'fields': (
                'acknowledged_at', 'acknowledged_by',
                'resolved_at', 'resolved_by'
            ),
            'classes': ('collapse',)
        }),
        ('Timestamps', {
            'fields': ('created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    def event_type_display(self, obj):
        return obj.event.event_type
    event_type_display.short_description = 'Event Type'
    
    def severity_display(self, obj):
        return obj.event.severity
    severity_display.short_description = 'Severity'
    
    def source_name_display(self, obj):
        return obj.event.source_name
    source_name_display.short_description = 'Source'
