"""
Factory classes for creating test data.

Uses factory_boy for generating test fixtures.
"""

import factory
from faker import Faker

from apps.accounts.models import User
from apps.events.models import SecurityEvent
from apps.alerts.models import Alert

fake = Faker()


class UserFactory(factory.django.DjangoModelFactory):
    """Factory for creating User instances."""
    
    class Meta:
        model = User
    
    email = factory.LazyAttribute(lambda _: fake.unique.email())
    first_name = factory.LazyAttribute(lambda _: fake.first_name())
    last_name = factory.LazyAttribute(lambda _: fake.last_name())
    role = User.Role.ANALYST
    is_active = True
    
    @factory.post_generation
    def password(self, create, extracted, **kwargs):
        password = extracted or 'TestPass123!'
        self.set_password(password)
        if create:
            self.save()


class AdminUserFactory(UserFactory):
    """Factory for creating Admin users."""
    role = User.Role.ADMIN


class SecurityEventFactory(factory.django.DjangoModelFactory):
    """Factory for creating SecurityEvent instances."""
    
    class Meta:
        model = SecurityEvent
    
    source_name = factory.LazyAttribute(lambda _: fake.company())
    event_type = factory.Iterator([
        SecurityEvent.EventType.INTRUSION,
        SecurityEvent.EventType.MALWARE,
        SecurityEvent.EventType.ANOMALY,
    ])
    severity = factory.Iterator([
        SecurityEvent.Severity.LOW,
        SecurityEvent.Severity.MEDIUM,
        SecurityEvent.Severity.HIGH,
        SecurityEvent.Severity.CRITICAL,
    ])
    description = factory.LazyAttribute(
        lambda _: fake.paragraph(nb_sentences=3)
    )


class HighSeverityEventFactory(SecurityEventFactory):
    """Factory for creating high severity events."""
    severity = SecurityEvent.Severity.HIGH


class CriticalSeverityEventFactory(SecurityEventFactory):
    """Factory for creating critical severity events."""
    severity = SecurityEvent.Severity.CRITICAL


class AlertFactory(factory.django.DjangoModelFactory):
    """Factory for creating Alert instances."""
    
    class Meta:
        model = Alert
    
    event = factory.SubFactory(HighSeverityEventFactory)
    status = Alert.Status.OPEN
