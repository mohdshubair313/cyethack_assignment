"""
Tests for Role-Based Access Control (RBAC).
"""

import pytest
from rest_framework import status


@pytest.mark.django_db
class TestAdminPermissions:
    """Tests for Admin role permissions."""
    
    def test_admin_can_create_event(self, admin_client):
        """Test admin can create security events."""
        response = admin_client.post(
            '/api/v1/events/',
            {
                'source_name': 'Admin Test',
                'event_type': 'intrusion',
                'severity': 'low',
                'description': 'Admin creating a test event successfully.'
            },
            format='json'
        )
        assert response.status_code == status.HTTP_201_CREATED
    
    def test_admin_can_update_alert_status(self, admin_client, open_alert):
        """Test admin can update alert status."""
        response = admin_client.patch(
            f'/api/v1/alerts/{open_alert.id}/status/',
            {'status': 'acknowledged'},
            format='json'
        )
        assert response.status_code == status.HTTP_200_OK
    
    def test_admin_can_list_users(self, admin_client, analyst_user):
        """Test admin can list all users."""
        response = admin_client.get('/api/v1/auth/users/')
        assert response.status_code == status.HTTP_200_OK


@pytest.mark.django_db
class TestAnalystPermissions:
    """Tests for Analyst role permissions (read-only access)."""
    
    def test_analyst_cannot_create_event(self, analyst_client):
        """Test analyst cannot create security events."""
        response = analyst_client.post(
            '/api/v1/events/',
            {
                'source_name': 'Analyst Test',
                'event_type': 'intrusion',
                'severity': 'low',
                'description': 'Analyst attempting to create event.'
            },
            format='json'
        )
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_analyst_cannot_update_alert_status(self, analyst_client, open_alert):
        """Test analyst cannot update alert status."""
        response = analyst_client.patch(
            f'/api/v1/alerts/{open_alert.id}/status/',
            {'status': 'acknowledged'},
            format='json'
        )
        assert response.status_code == status.HTTP_403_FORBIDDEN
    
    def test_analyst_can_view_events(self, analyst_client, multiple_events):
        """Test analyst can view events (read access)."""
        response = analyst_client.get('/api/v1/events/')
        assert response.status_code == status.HTTP_200_OK
    
    def test_analyst_can_view_alerts(self, analyst_client, multiple_alerts):
        """Test analyst can view alerts (read access)."""
        response = analyst_client.get('/api/v1/alerts/')
        assert response.status_code == status.HTTP_200_OK


@pytest.mark.django_db
class TestUnauthenticatedAccess:
    """Tests for unauthenticated access."""
    
    def test_unauthenticated_cannot_access_events(self, api_client):
        response = api_client.get('/api/v1/events/')
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_unauthenticated_cannot_access_alerts(self, api_client):
        response = api_client.get('/api/v1/alerts/')
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_unauthenticated_can_register(self, api_client):
        response = api_client.post(
            '/api/v1/auth/register/',
            {
                'email': 'newuser@example.com',
                'password': 'SecurePass123!',
                'password_confirm': 'SecurePass123!',
                'first_name': 'New',
                'last_name': 'User'
            },
            format='json'
        )
        assert response.status_code == status.HTTP_201_CREATED
