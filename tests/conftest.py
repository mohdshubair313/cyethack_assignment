"""
Pytest configuration and fixtures for the test suite.

Provides reusable fixtures for testing authentication, events, and alerts.
"""

import pytest
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from apps.accounts.models import User
from apps.events.models import SecurityEvent
from apps.alerts.models import Alert


# =============================================================================
# DATABASE FIXTURES
# =============================================================================

@pytest.fixture
def api_client():
    """Return an API client for making requests."""
    return APIClient()


# =============================================================================
# USER FIXTURES
# =============================================================================

@pytest.fixture
def admin_user(db):
    """Create and return an admin user."""
    user = User.objects.create_user(
        email='admin@example.com',
        password='AdminPass123!',
        first_name='Admin',
        last_name='User',
        role=User.Role.ADMIN
    )
    return user


@pytest.fixture
def analyst_user(db):
    """Create and return an analyst user."""
    user = User.objects.create_user(
        email='analyst@example.com',
        password='AnalystPass123!',
        first_name='Analyst',
        last_name='User',
        role=User.Role.ANALYST
    )
    return user


@pytest.fixture
def inactive_user(db):
    """Create and return an inactive user."""
    user = User.objects.create_user(
        email='inactive@example.com',
        password='InactivePass123!',
        first_name='Inactive',
        last_name='User',
        role=User.Role.ANALYST,
        is_active=False
    )
    return user


# =============================================================================
# AUTHENTICATED CLIENT FIXTURES
# =============================================================================

@pytest.fixture
def admin_client(api_client, admin_user):
    """Return an API client authenticated as admin."""
    refresh = RefreshToken.for_user(admin_user)
    api_client.credentials(HTTP_AUTHORIZATION=f'Bearer {refresh.access_token}')
    return api_client


@pytest.fixture
def analyst_client(api_client, analyst_user):
    """Return an API client authenticated as analyst."""
    refresh = RefreshToken.for_user(analyst_user)
    api_client.credentials(HTTP_AUTHORIZATION=f'Bearer {refresh.access_token}')
    return api_client


def get_tokens_for_user(user):
    """Generate JWT tokens for a user."""
    refresh = RefreshToken.for_user(user)
    return {
        'access': str(refresh.access_token),
        'refresh': str(refresh),
    }


# =============================================================================
# EVENT FIXTURES
# =============================================================================

@pytest.fixture
def low_severity_event(db):
    """Create a low severity event (no alert created)."""
    return SecurityEvent.objects.create(
        source_name='Test Firewall',
        event_type=SecurityEvent.EventType.ANOMALY,
        severity=SecurityEvent.Severity.LOW,
        description='Minor network anomaly detected in DMZ zone.'
    )


@pytest.fixture
def medium_severity_event(db):
    """Create a medium severity event (no alert created)."""
    return SecurityEvent.objects.create(
        source_name='IDS System',
        event_type=SecurityEvent.EventType.INTRUSION,
        severity=SecurityEvent.Severity.MEDIUM,
        description='Potential port scanning activity detected from external IP.'
    )


@pytest.fixture
def high_severity_event(db):
    """Create a high severity event (alert automatically created)."""
    return SecurityEvent.objects.create(
        source_name='SIEM Platform',
        event_type=SecurityEvent.EventType.MALWARE,
        severity=SecurityEvent.Severity.HIGH,
        description='Malware signature detected in uploaded file on web server.'
    )


@pytest.fixture
def critical_severity_event(db):
    """Create a critical severity event (alert automatically created)."""
    return SecurityEvent.objects.create(
        source_name='AI Threat Detector',
        event_type=SecurityEvent.EventType.DATA_BREACH,
        severity=SecurityEvent.Severity.CRITICAL,
        description='Critical data exfiltration attempt detected. Immediate action required.'
    )


@pytest.fixture
def multiple_events(db):
    """Create multiple security events with varying severities."""
    events = []
    
    # Low severity
    events.append(SecurityEvent.objects.create(
        source_name='Firewall-1',
        event_type=SecurityEvent.EventType.ANOMALY,
        severity=SecurityEvent.Severity.LOW,
        description='Minor traffic anomaly in segment A.'
    ))
    
    # Medium severity
    events.append(SecurityEvent.objects.create(
        source_name='IDS-2',
        event_type=SecurityEvent.EventType.PHISHING,
        severity=SecurityEvent.Severity.MEDIUM,
        description='Suspicious email flagged by anti-phishing filter.'
    ))
    
    # High severity
    events.append(SecurityEvent.objects.create(
        source_name='SIEM-3',
        event_type=SecurityEvent.EventType.UNAUTHORIZED_ACCESS,
        severity=SecurityEvent.Severity.HIGH,
        description='Unauthorized login attempt from unknown location.'
    ))
    
    # Critical severity
    events.append(SecurityEvent.objects.create(
        source_name='AI-Detector-4',
        event_type=SecurityEvent.EventType.DDOS,
        severity=SecurityEvent.Severity.CRITICAL,
        description='DDoS attack in progress targeting main API servers.'
    ))
    
    return events


# =============================================================================
# ALERT FIXTURES
# =============================================================================

@pytest.fixture
def open_alert(high_severity_event):
    """Return the alert created for high severity event (already created by signal)."""
    return high_severity_event.alert


@pytest.fixture
def acknowledged_alert(critical_severity_event, admin_user):
    """Create an acknowledged alert."""
    alert = critical_severity_event.alert
    alert.status = Alert.Status.ACKNOWLEDGED
    alert.acknowledged_by = admin_user
    alert.save()
    return alert


@pytest.fixture
def resolved_alert(db, admin_user):
    """Create a resolved alert."""
    event = SecurityEvent.objects.create(
        source_name='Security Scanner',
        event_type=SecurityEvent.EventType.MALWARE,
        severity=SecurityEvent.Severity.HIGH,
        description='Resolved malware threat from quarantined system.'
    )
    alert = event.alert
    alert.status = Alert.Status.RESOLVED
    alert.resolved_by = admin_user
    alert.notes = 'Malware removed and system cleaned.'
    alert.save()
    return alert


@pytest.fixture
def multiple_alerts(multiple_events):
    """Return alerts from multiple events (only high/critical have alerts)."""
    return [event.alert for event in multiple_events if event.is_high_severity]


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

@pytest.fixture
def create_event():
    """Factory fixture for creating events."""
    def _create_event(
        source_name='Test Source',
        event_type=SecurityEvent.EventType.ANOMALY,
        severity=SecurityEvent.Severity.LOW,
        description='Test event description that is long enough.'
    ):
        return SecurityEvent.objects.create(
            source_name=source_name,
            event_type=event_type,
            severity=severity,
            description=description
        )
    return _create_event


@pytest.fixture
def create_user():
    """Factory fixture for creating users."""
    def _create_user(
        email='test@example.com',
        password='TestPass123!',
        first_name='Test',
        last_name='User',
        role=User.Role.ANALYST
    ):
        return User.objects.create_user(
            email=email,
            password=password,
            first_name=first_name,
            last_name=last_name,
            role=role
        )
    return _create_user
