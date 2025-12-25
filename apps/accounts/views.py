"""
API Views for User authentication and management.

Implements registration, login, logout, and profile endpoints.
"""

from django.contrib.auth import update_session_auth_hash
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import generics, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenRefreshView

from apps.core.permissions import IsAdmin
from apps.core.responses import APIResponse
from apps.core.pagination import StandardPagination

from .models import User
from .serializers import (
    UserRegistrationSerializer,
    UserLoginSerializer,
    UserProfileSerializer,
    UserUpdateSerializer,
    ChangePasswordSerializer,
    UserListSerializer,
)


@extend_schema(
    tags=['Authentication'],
    summary='Register a new user',
    description='Create a new user account with email and password.',
)
class UserRegistrationView(generics.CreateAPIView):
    """
    Register a new user.
    
    Creates a new user account and returns user details.
    By default, new users are assigned the 'analyst' role.
    """
    queryset = User.objects.all()
    serializer_class = UserRegistrationSerializer
    permission_classes = [AllowAny]
    
    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        
        # Generate tokens for immediate login
        refresh = RefreshToken.for_user(user)
        
        return APIResponse.created(
            data={
                'user': UserProfileSerializer(user).data,
                'tokens': {
                    'access': str(refresh.access_token),
                    'refresh': str(refresh),
                }
            },
            message='User registered successfully.'
        )


@extend_schema(
    tags=['Authentication'],
    summary='User login',
    description='Authenticate user and return JWT tokens.',
)
class UserLoginView(APIView):
    """
    Authenticate user and return JWT tokens.
    
    Returns access and refresh tokens on successful authentication.
    """
    permission_classes = [AllowAny]
    serializer_class = UserLoginSerializer
    
    def post(self, request):
        serializer = UserLoginSerializer(
            data=request.data,
            context={'request': request}
        )
        serializer.is_valid(raise_exception=True)
        
        user = serializer.validated_data['user']
        tokens = serializer.validated_data['tokens']
        
        return APIResponse.success(
            data={
                'user': UserProfileSerializer(user).data,
                'tokens': tokens,
            },
            message='Login successful.'
        )


@extend_schema(
    tags=['Authentication'],
    summary='User logout',
    description='Logout user by blacklisting the refresh token.',
)
class UserLogoutView(APIView):
    """
    Logout user by blacklisting the refresh token.
    """
    permission_classes = [IsAuthenticated]
    
    def post(self, request):
        try:
            refresh_token = request.data.get('refresh')
            if not refresh_token:
                return APIResponse.error(
                    code='MISSING_TOKEN',
                    message='Refresh token is required.',
                    status_code=status.HTTP_400_BAD_REQUEST
                )
            
            token = RefreshToken(refresh_token)
            token.blacklist()
            
            return APIResponse.success(
                message='Logout successful.'
            )
        except Exception as e:
            return APIResponse.error(
                code='INVALID_TOKEN',
                message='Invalid or expired token.',
                status_code=status.HTTP_400_BAD_REQUEST
            )


@extend_schema(
    tags=['Authentication'],
    summary='Refresh access token',
    description='Get a new access token using the refresh token.',
)
class CustomTokenRefreshView(TokenRefreshView):
    """
    Refresh access token using refresh token.
    """
    def post(self, request, *args, **kwargs):
        response = super().post(request, *args, **kwargs)
        
        if response.status_code == 200:
            return APIResponse.success(
                data={
                    'access': response.data['access'],
                    'refresh': response.data.get('refresh'),
                },
                message='Token refreshed successfully.'
            )
        return response


@extend_schema_view(
    get=extend_schema(
        tags=['Authentication'],
        summary='Get current user profile',
        description='Returns the profile of the authenticated user.',
    ),
    put=extend_schema(
        tags=['Authentication'],
        summary='Update user profile',
        description='Update the profile of the authenticated user.',
    ),
    patch=extend_schema(
        tags=['Authentication'],
        summary='Partial update user profile',
        description='Partially update the profile of the authenticated user.',
    ),
)
class UserProfileView(generics.RetrieveUpdateAPIView):
    """
    Get or update the current user's profile.
    """
    permission_classes = [IsAuthenticated]
    
    def get_serializer_class(self):
        if self.request.method in ['PUT', 'PATCH']:
            return UserUpdateSerializer
        return UserProfileSerializer
    
    def get_object(self):
        return self.request.user
    
    def retrieve(self, request, *args, **kwargs):
        user = self.get_object()
        serializer = self.get_serializer(user)
        return APIResponse.success(data=serializer.data)
    
    def update(self, request, *args, **kwargs):
        partial = kwargs.pop('partial', False)
        instance = self.get_object()
        serializer = self.get_serializer(instance, data=request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        
        return APIResponse.success(
            data=UserProfileSerializer(instance).data,
            message='Profile updated successfully.'
        )


@extend_schema(
    tags=['Authentication'],
    summary='Change password',
    description='Change the password for the authenticated user.',
)
class ChangePasswordView(APIView):
    """
    Change the password for the authenticated user.
    """
    permission_classes = [IsAuthenticated]
    serializer_class = ChangePasswordSerializer
    
    def post(self, request):
        serializer = ChangePasswordSerializer(
            data=request.data,
            context={'request': request}
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        
        # Keep the user logged in after password change
        update_session_auth_hash(request, request.user)
        
        return APIResponse.success(
            message='Password changed successfully.'
        )


@extend_schema_view(
    get=extend_schema(
        tags=['Users'],
        summary='List all users',
        description='Returns a paginated list of all users. Admin only.',
    ),
)
class UserListView(generics.ListAPIView):
    """
    List all users (Admin only).
    """
    permission_classes = [IsAuthenticated, IsAdmin]
    serializer_class = UserListSerializer
    pagination_class = StandardPagination
    
    def get_queryset(self):
        queryset = User.objects.all()
        
        # Filter by role
        role = self.request.query_params.get('role')
        if role:
            queryset = queryset.filter(role=role)
        
        # Filter by active status
        is_active = self.request.query_params.get('is_active')
        if is_active is not None:
            queryset = queryset.filter(is_active=is_active.lower() == 'true')
        
        return queryset.order_by('-date_joined')
