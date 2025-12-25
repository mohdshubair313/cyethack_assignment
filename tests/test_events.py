"""
Tests for Security Event Management.

Tests event creation, listing, filtering, and bulk operations.
"""

import pytest
from rest_framework import status

from apps.events.models import SecurityEvent
from apps.alerts.models import Alert


@pytest.mark.django_db
class TestEventCreation:
    """Tests for event creation endpoint."""
    
    url = '/api/v1/events/'
    
    def test_create_event_admin_success(self, admin_client):
        """Test admin can create security event."""
        data = {
            'source_name': 'Test IDS',
            'event_type': 'intrusion',
            'severity': 'medium',
            'description': 'Port scan detected from external IP address 192.168.1.100'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['success'] is True
        assert response.data['data']['source_name'] == 'Test IDS'
        assert SecurityEvent.objects.filter(source_name='Test IDS').exists()
    
    def test_create_event_analyst_denied(self, analyst_client):
        """Test analyst cannot create security event (read-only access)."""
        data = {
            'source_name': 'Test IDS',
            'event_type': 'intrusion',
            'severity': 'medium',
            'description': 'Test event from analyst'
        }
        
        response = analyst_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_create_event_unauthenticated_denied(self, api_client):
        """Test unauthenticated user cannot create event."""
        data = {
            'source_name': 'Test IDS',
            'event_type': 'intrusion',
            'severity': 'medium',
            'description': 'Test event from unauthenticated user'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_create_high_severity_event_creates_alert(self, admin_client):
        """Test that high severity event automatically creates an alert."""
        data = {
            'source_name': 'Critical System',
            'event_type': 'malware',
            'severity': 'high',
            'description': 'Malware detected on production server requiring immediate attention.'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        event_id = response.data['data']['id']
        
        # Verify alert was created
        event = SecurityEvent.objects.get(id=event_id)
        assert hasattr(event, 'alert')
        assert event.alert.status == Alert.Status.OPEN
    
    def test_create_critical_severity_event_creates_alert(self, admin_client):
        """Test that critical severity event automatically creates an alert."""
        data = {
            'source_name': 'AI Detector',
            'event_type': 'data_breach',
            'severity': 'critical',
            'description': 'Data exfiltration attempt detected. Immediate action required.'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        event_id = response.data['data']['id']
        
        event = SecurityEvent.objects.get(id=event_id)
        assert hasattr(event, 'alert')
    
    def test_create_low_severity_event_no_alert(self, admin_client):
        """Test that low severity event does not create an alert."""
        data = {
            'source_name': 'Firewall',
            'event_type': 'anomaly',
            'severity': 'low',
            'description': 'Minor traffic anomaly detected in DMZ, no action required.'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        event_id = response.data['data']['id']
        
        event = SecurityEvent.objects.get(id=event_id)
        assert not Alert.objects.filter(event=event).exists()
    
    def test_create_event_with_optional_fields(self, admin_client):
        """Test event creation with optional fields like IPs and metadata."""
        data = {
            'source_name': 'Network Monitor',
            'event_type': 'unauthorized_access',
            'severity': 'high',
            'description': 'Unauthorized SSH access attempt from suspicious IP address.',
            'source_ip': '192.168.1.100',
            'target_ip': '10.0.0.5',
            'external_id': 'EXT-12345',
            'metadata': {'port': 22, 'attempts': 5}
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['data']['source_ip'] == '192.168.1.100'
        assert response.data['data']['target_ip'] == '10.0.0.5'
    
    def test_create_event_invalid_event_type(self, admin_client):
        """Test event creation fails with invalid event type."""
        data = {
            'source_name': 'Test',
            'event_type': 'invalid_type',
            'severity': 'low',
            'description': 'Test event with invalid type'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_create_event_invalid_severity(self, admin_client):
        """Test event creation fails with invalid severity."""
        data = {
            'source_name': 'Test',
            'event_type': 'anomaly',
            'severity': 'ultra_high',
            'description': 'Test event with invalid severity'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_create_event_short_description(self, admin_client):
        """Test event creation fails with too short description."""
        data = {
            'source_name': 'Test',
            'event_type': 'anomaly',
            'severity': 'low',
            'description': 'Short'  # Less than 10 characters
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
class TestEventListing:
    """Tests for event listing endpoint."""
    
    url = '/api/v1/events/'
    
    def test_list_events_admin_success(self, admin_client, multiple_events):
        """Test admin can list all events."""
        response = admin_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['success'] is True
        assert len(response.data['data']['results']) == len(multiple_events)
    
    def test_list_events_analyst_success(self, analyst_client, multiple_events):
        """Test analyst can list all events (read access)."""
        response = analyst_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['data']['results']) == len(multiple_events)
    
    def test_list_events_unauthenticated_denied(self, api_client, multiple_events):
        """Test unauthenticated user cannot list events."""
        response = api_client.get(self.url)
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_list_events_filter_by_severity(self, admin_client, multiple_events):
        """Test filtering events by severity."""
        response = admin_client.get(f'{self.url}?severity=critical')
        
        assert response.status_code == status.HTTP_200_OK
        results = response.data['data']['results']
        assert all(e['severity'] == 'critical' for e in results)
    
    def test_list_events_filter_by_event_type(self, admin_client, multiple_events):
        """Test filtering events by event type."""
        response = admin_client.get(f'{self.url}?event_type=anomaly')
        
        assert response.status_code == status.HTTP_200_OK
        results = response.data['data']['results']
        assert all(e['event_type'] == 'anomaly' for e in results)
    
    def test_list_events_filter_by_source(self, admin_client, multiple_events):
        """Test filtering events by source name."""
        response = admin_client.get(f'{self.url}?source_name=SIEM')
        
        assert response.status_code == status.HTTP_200_OK
        results = response.data['data']['results']
        assert all('SIEM' in e['source_name'] for e in results)
    
    def test_list_events_search(self, admin_client, multiple_events):
        """Test searching events."""
        response = admin_client.get(f'{self.url}?search=DDoS')
        
        assert response.status_code == status.HTTP_200_OK
        results = response.data['data']['results']
        assert len(results) >= 1
    
    def test_list_events_pagination(self, admin_client, multiple_events):
        """Test events pagination."""
        response = admin_client.get(f'{self.url}?page_size=2')
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['data']['results']) <= 2
        assert 'pagination' in response.data['data']


@pytest.mark.django_db
class TestEventDetail:
    """Tests for event detail endpoint."""
    
    def test_get_event_detail_success(self, admin_client, high_severity_event):
        """Test getting event details."""
        url = f'/api/v1/events/{high_severity_event.id}/'
        
        response = admin_client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['data']['id'] == high_severity_event.id
        assert response.data['data']['is_high_severity'] is True
        assert response.data['data']['has_alert'] is True
    
    def test_get_event_detail_not_found(self, admin_client):
        """Test getting non-existent event returns 404."""
        url = '/api/v1/events/99999/'
        
        response = admin_client.get(url)
        
        assert response.status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.django_db
class TestBulkEventCreation:
    """Tests for bulk event creation endpoint."""
    
    url = '/api/v1/events/bulk/'
    
    def test_bulk_create_events_success(self, admin_client):
        """Test admin can bulk create events."""
        data = {
            'events': [
                {
                    'source_name': 'IDS-1',
                    'event_type': 'intrusion',
                    'severity': 'low',
                    'description': 'Test bulk event 1 for testing purposes.'
                },
                {
                    'source_name': 'IDS-2',
                    'event_type': 'malware',
                    'severity': 'critical',
                    'description': 'Test bulk event 2 - critical severity requiring alert.'
                }
            ]
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['data']['count'] == 2
    
    def test_bulk_create_analyst_denied(self, analyst_client):
        """Test analyst cannot bulk create events."""
        data = {
            'events': [
                {
                    'source_name': 'IDS-1',
                    'event_type': 'intrusion',
                    'severity': 'low',
                    'description': 'Test bulk event from analyst'
                }
            ]
        }
        
        response = analyst_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.django_db
class TestEventStats:
    """Tests for event statistics endpoint."""
    
    url = '/api/v1/events/stats/'
    
    def test_get_event_stats(self, admin_client, multiple_events):
        """Test getting event statistics."""
        response = admin_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert 'total_events' in response.data['data']
        assert 'high_severity_events' in response.data['data']
        assert 'by_severity' in response.data['data']
        assert 'by_event_type' in response.data['data']
