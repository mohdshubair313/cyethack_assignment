"""
Tests for Alert Management.

Tests alert listing, filtering, and status updates.
"""

import pytest
from rest_framework import status

from apps.alerts.models import Alert
from apps.events.models import SecurityEvent


@pytest.mark.django_db
class TestAlertListing:
    """Tests for alert listing endpoint."""
    
    url = '/api/v1/alerts/'
    
    def test_list_alerts_admin_success(self, admin_client, multiple_alerts):
        """Test admin can list all alerts."""
        response = admin_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['success'] is True
        assert len(response.data['data']['results']) == len(multiple_alerts)
    
    def test_list_alerts_analyst_success(self, analyst_client, multiple_alerts):
        """Test analyst can list all alerts (read access)."""
        response = analyst_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['data']['results']) == len(multiple_alerts)
    
    def test_list_alerts_unauthenticated_denied(self, api_client, multiple_alerts):
        """Test unauthenticated user cannot list alerts."""
        response = api_client.get(self.url)
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_list_alerts_filter_by_status(self, admin_client, open_alert, acknowledged_alert):
        """Test filtering alerts by status."""
        response = admin_client.get(f'{self.url}?status=open')
        
        assert response.status_code == status.HTTP_200_OK
        results = response.data['data']['results']
        assert all(a['status'] == 'open' for a in results)
    
    def test_list_alerts_filter_by_severity(self, admin_client, multiple_alerts):
        """Test filtering alerts by severity."""
        response = admin_client.get(f'{self.url}?severity=critical')
        
        assert response.status_code == status.HTTP_200_OK
        results = response.data['data']['results']
        assert all(a['severity'] == 'critical' for a in results)
    
    def test_list_alerts_pagination(self, admin_client, multiple_alerts):
        """Test alerts pagination."""
        response = admin_client.get(f'{self.url}?page_size=1')
        
        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['data']['results']) <= 1
        assert 'pagination' in response.data['data']


@pytest.mark.django_db
class TestAlertDetail:
    """Tests for alert detail endpoint."""
    
    def test_get_alert_detail_admin_success(self, admin_client, open_alert):
        """Test admin can get alert details."""
        url = f'/api/v1/alerts/{open_alert.id}/'
        
        response = admin_client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['data']['id'] == open_alert.id
        assert response.data['data']['status'] == 'open'
        assert 'event' in response.data['data']
    
    def test_get_alert_detail_analyst_success(self, analyst_client, open_alert):
        """Test analyst can get alert details (read access)."""
        url = f'/api/v1/alerts/{open_alert.id}/'
        
        response = analyst_client.get(url)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['data']['id'] == open_alert.id
    
    def test_get_alert_detail_not_found(self, admin_client):
        """Test getting non-existent alert returns 404."""
        url = '/api/v1/alerts/99999/'
        
        response = admin_client.get(url)
        
        assert response.status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.django_db
class TestAlertStatusUpdate:
    """Tests for alert status update endpoint."""
    
    def test_update_status_admin_success(self, admin_client, open_alert):
        """Test admin can update alert status."""
        url = f'/api/v1/alerts/{open_alert.id}/status/'
        data = {'status': 'acknowledged'}
        
        response = admin_client.patch(url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        open_alert.refresh_from_db()
        assert open_alert.status == Alert.Status.ACKNOWLEDGED
        assert open_alert.acknowledged_by is not None
        assert open_alert.acknowledged_at is not None
    
    def test_update_status_analyst_denied(self, analyst_client, open_alert):
        """Test analyst cannot update alert status."""
        url = f'/api/v1/alerts/{open_alert.id}/status/'
        data = {'status': 'acknowledged'}
        
        response = analyst_client.patch(url, data, format='json')
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_update_status_resolve(self, admin_client, acknowledged_alert):
        """Test resolving an acknowledged alert."""
        url = f'/api/v1/alerts/{acknowledged_alert.id}/status/'
        data = {
            'status': 'resolved',
            'notes': 'Issue has been addressed and resolved.'
        }
        
        response = admin_client.patch(url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        acknowledged_alert.refresh_from_db()
        assert acknowledged_alert.status == Alert.Status.RESOLVED
        assert acknowledged_alert.resolved_by is not None
        assert acknowledged_alert.resolved_at is not None
        assert acknowledged_alert.notes == 'Issue has been addressed and resolved.'
    
    def test_update_status_reopen(self, admin_client, resolved_alert):
        """Test reopening a resolved alert."""
        url = f'/api/v1/alerts/{resolved_alert.id}/status/'
        data = {'status': 'open'}
        
        response = admin_client.patch(url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        resolved_alert.refresh_from_db()
        assert resolved_alert.status == Alert.Status.OPEN
        # Resolution data should be cleared
        assert resolved_alert.resolved_at is None
        assert resolved_alert.resolved_by is None
    
    def test_update_status_invalid_transition(self, admin_client, open_alert):
        """Test invalid status transition is rejected."""
        # Note: The current implementation allows most transitions,
        # but we test the validation exists
        url = f'/api/v1/alerts/{open_alert.id}/status/'
        data = {'status': 'invalid_status'}
        
        response = admin_client.patch(url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
class TestAlertBulkUpdate:
    """Tests for bulk alert status update endpoint."""
    
    url = '/api/v1/alerts/bulk-update/'
    
    def test_bulk_update_admin_success(self, admin_client, multiple_alerts):
        """Test admin can bulk update alert statuses."""
        alert_ids = [a.id for a in multiple_alerts]
        data = {
            'alert_ids': alert_ids,
            'status': 'acknowledged'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['data']['updated_count'] == len(alert_ids)
        
        # Verify all alerts were updated
        for alert_id in alert_ids:
            alert = Alert.objects.get(id=alert_id)
            assert alert.status == Alert.Status.ACKNOWLEDGED
    
    def test_bulk_update_analyst_denied(self, analyst_client, multiple_alerts):
        """Test analyst cannot bulk update alerts."""
        alert_ids = [a.id for a in multiple_alerts]
        data = {
            'alert_ids': alert_ids,
            'status': 'acknowledged'
        }
        
        response = analyst_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_bulk_update_with_notes(self, admin_client, multiple_alerts):
        """Test bulk update with notes."""
        alert_ids = [a.id for a in multiple_alerts]
        data = {
            'alert_ids': alert_ids,
            'status': 'resolved',
            'notes': 'Bulk resolved - false positives confirmed.'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
    
    def test_bulk_update_invalid_alert_ids(self, admin_client):
        """Test bulk update fails with invalid alert IDs."""
        data = {
            'alert_ids': [99999, 99998],
            'status': 'acknowledged'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
class TestAlertStats:
    """Tests for alert statistics endpoint."""
    
    url = '/api/v1/alerts/stats/'
    
    def test_get_alert_stats_admin(self, admin_client, multiple_alerts):
        """Test admin can get alert statistics."""
        response = admin_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert 'total_alerts' in response.data['data']
        assert 'open_alerts' in response.data['data']
        assert 'by_status' in response.data['data']
        assert 'by_severity' in response.data['data']
    
    def test_get_alert_stats_analyst(self, analyst_client, multiple_alerts):
        """Test analyst can get alert statistics (read access)."""
        response = analyst_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK


@pytest.mark.django_db
class TestAlertAutoCreation:
    """Tests for automatic alert creation from high-severity events."""
    
    def test_high_severity_event_creates_open_alert(self, db):
        """Test high severity event automatically creates an open alert."""
        event = SecurityEvent.objects.create(
            source_name='Test System',
            event_type=SecurityEvent.EventType.MALWARE,
            severity=SecurityEvent.Severity.HIGH,
            description='High severity test event for alert creation.'
        )
        
        assert hasattr(event, 'alert')
        assert event.alert.status == Alert.Status.OPEN
        assert event.alert.event_id == event.id
    
    def test_critical_severity_event_creates_open_alert(self, db):
        """Test critical severity event automatically creates an open alert."""
        event = SecurityEvent.objects.create(
            source_name='Critical Monitor',
            event_type=SecurityEvent.EventType.DATA_BREACH,
            severity=SecurityEvent.Severity.CRITICAL,
            description='Critical severity test event for alert creation.'
        )
        
        assert hasattr(event, 'alert')
        assert event.alert.status == Alert.Status.OPEN
    
    def test_low_severity_event_no_alert(self, db):
        """Test low severity event does not create an alert."""
        event = SecurityEvent.objects.create(
            source_name='Low Priority System',
            event_type=SecurityEvent.EventType.ANOMALY,
            severity=SecurityEvent.Severity.LOW,
            description='Low severity test event - no alert expected.'
        )
        
        assert not Alert.objects.filter(event=event).exists()
    
    def test_medium_severity_event_no_alert(self, db):
        """Test medium severity event does not create an alert."""
        event = SecurityEvent.objects.create(
            source_name='Medium Priority System',
            event_type=SecurityEvent.EventType.PHISHING,
            severity=SecurityEvent.Severity.MEDIUM,
            description='Medium severity test event - no alert expected.'
        )
        
        assert not Alert.objects.filter(event=event).exists()
