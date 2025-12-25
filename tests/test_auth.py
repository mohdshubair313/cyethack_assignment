"""
Tests for User Authentication.

Tests registration, login, logout, and token management.
"""

import pytest
from django.urls import reverse
from rest_framework import status

from apps.accounts.models import User


@pytest.mark.django_db
class TestUserRegistration:
    """Tests for user registration endpoint."""
    
    url = '/api/v1/auth/register/'
    
    def test_registration_success(self, api_client):
        """Test successful user registration."""
        data = {
            'email': 'newuser@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'first_name': 'New',
            'last_name': 'User'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['success'] is True
        assert 'tokens' in response.data['data']
        assert 'access' in response.data['data']['tokens']
        assert 'refresh' in response.data['data']['tokens']
        assert User.objects.filter(email='newuser@example.com').exists()
    
    def test_registration_default_role_is_analyst(self, api_client):
        """Test that new users default to analyst role."""
        data = {
            'email': 'analyst@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'first_name': 'New',
            'last_name': 'Analyst'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        user = User.objects.get(email='analyst@example.com')
        assert user.role == User.Role.ANALYST
    
    def test_registration_with_admin_role(self, api_client):
        """Test registration with admin role specified."""
        data = {
            'email': 'admin@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'first_name': 'Admin',
            'last_name': 'User',
            'role': 'admin'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_201_CREATED
        user = User.objects.get(email='admin@example.com')
        assert user.role == User.Role.ADMIN
    
    def test_registration_password_mismatch(self, api_client):
        """Test registration fails when passwords don't match."""
        data = {
            'email': 'test@example.com',
            'password': 'SecurePass123!',
            'password_confirm': 'DifferentPass123!',
            'first_name': 'Test',
            'last_name': 'User'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.data['success'] is False
    
    def test_registration_duplicate_email(self, api_client, admin_user):
        """Test registration fails with duplicate email."""
        data = {
            'email': admin_user.email,
            'password': 'SecurePass123!',
            'password_confirm': 'SecurePass123!',
            'first_name': 'Test',
            'last_name': 'User'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.data['success'] is False
    
    def test_registration_weak_password(self, api_client):
        """Test registration fails with weak password."""
        data = {
            'email': 'test@example.com',
            'password': '123',
            'password_confirm': '123',
            'first_name': 'Test',
            'last_name': 'User'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_registration_missing_required_fields(self, api_client):
        """Test registration fails with missing required fields."""
        data = {
            'email': 'test@example.com',
            'password': 'SecurePass123!',
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
class TestUserLogin:
    """Tests for user login endpoint."""
    
    url = '/api/v1/auth/login/'
    
    def test_login_success(self, api_client, admin_user):
        """Test successful login returns tokens."""
        data = {
            'email': admin_user.email,
            'password': 'AdminPass123!'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['success'] is True
        assert 'tokens' in response.data['data']
        assert 'access' in response.data['data']['tokens']
        assert 'refresh' in response.data['data']['tokens']
        assert response.data['data']['user']['email'] == admin_user.email
    
    def test_login_invalid_credentials(self, api_client, admin_user):
        """Test login fails with wrong password."""
        data = {
            'email': admin_user.email,
            'password': 'WrongPassword123!'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.data['success'] is False
    
    def test_login_nonexistent_user(self, api_client):
        """Test login fails for non-existent user."""
        data = {
            'email': 'nonexistent@example.com',
            'password': 'SomePassword123!'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_login_inactive_user(self, api_client, inactive_user):
        """Test login fails for inactive user."""
        data = {
            'email': inactive_user.email,
            'password': 'InactivePass123!'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_login_case_insensitive_email(self, api_client, admin_user):
        """Test login works with different email case."""
        data = {
            'email': admin_user.email.upper(),
            'password': 'AdminPass123!'
        }
        
        response = api_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK


@pytest.mark.django_db
class TestUserLogout:
    """Tests for user logout endpoint."""
    
    url = '/api/v1/auth/logout/'
    
    def test_logout_success(self, admin_client, admin_user):
        """Test successful logout."""
        from rest_framework_simplejwt.tokens import RefreshToken
        refresh = RefreshToken.for_user(admin_user)
        
        response = admin_client.post(
            self.url,
            {'refresh': str(refresh)},
            format='json'
        )
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['success'] is True
    
    def test_logout_without_token(self, admin_client):
        """Test logout fails without refresh token."""
        response = admin_client.post(self.url, {}, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_logout_unauthenticated(self, api_client):
        """Test logout fails for unauthenticated user."""
        response = api_client.post(self.url, {'refresh': 'some-token'}, format='json')
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.django_db
class TestTokenRefresh:
    """Tests for token refresh endpoint."""
    
    url = '/api/v1/auth/token/refresh/'
    
    def test_token_refresh_success(self, api_client, admin_user):
        """Test successful token refresh."""
        from rest_framework_simplejwt.tokens import RefreshToken
        refresh = RefreshToken.for_user(admin_user)
        
        response = api_client.post(
            self.url,
            {'refresh': str(refresh)},
            format='json'
        )
        
        assert response.status_code == status.HTTP_200_OK
        assert 'access' in response.data['data']
    
    def test_token_refresh_invalid_token(self, api_client):
        """Test token refresh fails with invalid token."""
        response = api_client.post(
            self.url,
            {'refresh': 'invalid-token'},
            format='json'
        )
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.django_db
class TestUserProfile:
    """Tests for user profile endpoint."""
    
    url = '/api/v1/auth/profile/'
    
    def test_get_profile_success(self, admin_client, admin_user):
        """Test getting own profile."""
        response = admin_client.get(self.url)
        
        assert response.status_code == status.HTTP_200_OK
        assert response.data['success'] is True
        assert response.data['data']['email'] == admin_user.email
        assert response.data['data']['role'] == admin_user.role
    
    def test_get_profile_unauthenticated(self, api_client):
        """Test profile access fails for unauthenticated user."""
        response = api_client.get(self.url)
        
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    
    def test_update_profile_success(self, admin_client, admin_user):
        """Test updating profile."""
        data = {
            'first_name': 'Updated',
            'last_name': 'Name'
        }
        
        response = admin_client.patch(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        admin_user.refresh_from_db()
        assert admin_user.first_name == 'Updated'
        assert admin_user.last_name == 'Name'


@pytest.mark.django_db
class TestChangePassword:
    """Tests for password change endpoint."""
    
    url = '/api/v1/auth/change-password/'
    
    def test_change_password_success(self, admin_client, admin_user):
        """Test successful password change."""
        data = {
            'current_password': 'AdminPass123!',
            'new_password': 'NewSecurePass123!',
            'new_password_confirm': 'NewSecurePass123!'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_200_OK
        admin_user.refresh_from_db()
        assert admin_user.check_password('NewSecurePass123!')
    
    def test_change_password_wrong_current(self, admin_client):
        """Test password change fails with wrong current password."""
        data = {
            'current_password': 'WrongPassword!',
            'new_password': 'NewSecurePass123!',
            'new_password_confirm': 'NewSecurePass123!'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
    
    def test_change_password_mismatch(self, admin_client):
        """Test password change fails when new passwords don't match."""
        data = {
            'current_password': 'AdminPass123!',
            'new_password': 'NewSecurePass123!',
            'new_password_confirm': 'DifferentPass123!'
        }
        
        response = admin_client.post(self.url, data, format='json')
        
        assert response.status_code == status.HTTP_400_BAD_REQUEST
