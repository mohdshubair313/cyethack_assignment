"""
Tests for Models.
"""

import pytest
from django.core.exceptions import ValidationError
from apps.accounts.models import User
from apps.events.models import SecurityEvent
from apps.alerts.models import Alert


@pytest.mark.django_db
class TestUserModel:
    """Tests for User model."""
    
    def test_create_user(self):
        user = User.objects.create_user(
            email='test@example.com',
            password='TestPass123!',
            first_name='Test',
            last_name='User'
        )
        assert user.email == 'test@example.com'
        assert user.role == User.Role.ANALYST
        assert user.check_password('TestPass123!')
    
    def test_create_superuser(self):
        user = User.objects.create_superuser(
            email='admin@example.com',
            password='AdminPass123!'
        )
        assert user.is_superuser
        assert user.is_staff
        assert user.role == User.Role.ADMIN
    
    def test_user_str(self):
        user = User.objects.create_user(
            email='test@example.com',
            password='TestPass123!'
        )
        assert str(user) == 'test@example.com'


@pytest.mark.django_db
class TestSecurityEventModel:
    """Tests for SecurityEvent model."""
    
    def test_create_event(self):
        event = SecurityEvent.objects.create(
            source_name='Test Source',
            event_type=SecurityEvent.EventType.MALWARE,
            severity=SecurityEvent.Severity.HIGH,
            description='Test malware detection event.'
        )
        assert event.source_name == 'Test Source'
        assert event.is_high_severity is True
    
    def test_low_severity_not_high(self):
        event = SecurityEvent.objects.create(
            source_name='Test Source',
            event_type=SecurityEvent.EventType.ANOMALY,
            severity=SecurityEvent.Severity.LOW,
            description='Low severity test event.'
        )
        assert event.is_high_severity is False


@pytest.mark.django_db
class TestAlertModel:
    """Tests for Alert model."""
    
    def test_alert_properties(self, high_severity_event):
        alert = high_severity_event.alert
        assert alert.severity == high_severity_event.severity
        assert alert.event_type == high_severity_event.event_type
        assert alert.source_name == high_severity_event.source_name
