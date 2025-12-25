"""
Management command to seed the database with sample data.

Usage: python manage.py seed_data
"""

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.accounts.models import User
from apps.events.models import SecurityEvent


class Command(BaseCommand):
    help = 'Seed the database with sample users and security events'
    
    def handle(self, *args, **options):
        self.stdout.write('Seeding database...')
        
        # Create admin user
        admin, created = User.objects.get_or_create(
            email='admin@cyethack.com',
            defaults={
                'first_name': 'Admin',
                'last_name': 'User',
                'role': User.Role.ADMIN,
            }
        )
        if created:
            admin.set_password('admin123')
            admin.save()
            self.stdout.write(self.style.SUCCESS('Created admin user'))
        
        # Create analyst user
        analyst, created = User.objects.get_or_create(
            email='analyst@cyethack.com',
            defaults={
                'first_name': 'Analyst',
                'last_name': 'User',
                'role': User.Role.ANALYST,
            }
        )
        if created:
            analyst.set_password('analyst123')
            analyst.save()
            self.stdout.write(self.style.SUCCESS('Created analyst user'))
        
        # Create sample events
        sample_events = [
            {
                'source_name': 'Firewall-Primary',
                'event_type': SecurityEvent.EventType.INTRUSION,
                'severity': SecurityEvent.Severity.LOW,
                'description': 'Minor port scan detected from 192.168.1.100',
            },
            {
                'source_name': 'IDS-DMZ',
                'event_type': SecurityEvent.EventType.MALWARE,
                'severity': SecurityEvent.Severity.HIGH,
                'description': 'Malware signature detected in uploaded file',
            },
            {
                'source_name': 'SIEM-Central',
                'event_type': SecurityEvent.EventType.UNAUTHORIZED_ACCESS,
                'severity': SecurityEvent.Severity.CRITICAL,
                'description': 'Multiple failed login attempts from unknown IP',
            },
            {
                'source_name': 'AI-Detector',
                'event_type': SecurityEvent.EventType.ANOMALY,
                'severity': SecurityEvent.Severity.MEDIUM,
                'description': 'Unusual network traffic pattern detected',
            },
        ]
        
        for event_data in sample_events:
            event, created = SecurityEvent.objects.get_or_create(
                source_name=event_data['source_name'],
                event_type=event_data['event_type'],
                defaults=event_data
            )
            if created:
                self.stdout.write(f'Created event: {event.source_name}')
        
        self.stdout.write(self.style.SUCCESS('Database seeding complete!'))
        self.stdout.write('')
        self.stdout.write('Test credentials:')
        self.stdout.write('  Admin: admin@cyethack.com / admin123')
        self.stdout.write('  Analyst: analyst@cyethack.com / analyst123')
