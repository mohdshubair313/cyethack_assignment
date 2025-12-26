# Threat Monitoring & Alert Management Platform
## Technical Report

---

**Submitted By:** Shaikh Mohd Shubair
**Date:** December 2024  
**Assignment:** django Developer - CYETHACK Solutions

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Technology Stack](#2-technology-stack)
3. [System Architecture](#3-system-architecture)
4. [Database Design](#4-database-design)
5. [API Documentation](#5-api-documentation)
6. [Security Implementation](#6-security-implementation)
7. [Testing](#7-testing)
8. [Setup Instructions](#8-setup-instructions)
9. [Conclusion](#9-conclusion)

---

## 1. Executive Summary

### 1.1 Project Overview

This project is a **Backend API System** for a simplified Threat Monitoring & Alert Management Platform built using **Django** and **Django REST Framework (DRF)**.

### 1.2 Key Features

| Feature | Description |
|---------|-------------|
| **JWT Authentication** | Secure token-based user authentication |
| **Role-Based Access Control** | Admin (full access) and Analyst (read-only) roles |
| **Event Ingestion** | REST APIs to receive security events from multiple sources |
| **Automatic Alert Generation** | Alerts auto-created for HIGH/CRITICAL severity events |
| **Alert Management** | Status tracking (Open → Acknowledged → Resolved) |
| **API Documentation** | Swagger/OpenAPI documentation |

### 1.3 Problem Statement

The system is designed to:
- Ingest security events from surveillance systems, SIEM tools, and AI-based threat detectors
- Automatically flag critical threats by generating alerts
- Provide secure APIs for managing and viewing alerts
- Implement proper role-based access control

---

## 2. Technology Stack

| Component | Technology | Version |
|-----------|------------|---------|
| **Language** | Python | 3.10+ |
| **Framework** | Django | 4.2 |
| **API Framework** | Django REST Framework | 3.14+ |
| **Database** | SQLite | 3.x |
| **Authentication** | djangorestframework-simplejwt | 5.3+ |
| **API Docs** | drf-spectacular | 0.27+ |
| **Testing** | pytest + pytest-django | 7.4+ |

### 2.1 Why These Technologies?

- **Django**: Robust, secure, batteries-included framework
- **DRF**: Industry-standard for building REST APIs in Python
- **SQLite**: Simple, file-based database suitable for development (easily switchable to PostgreSQL)
- **JWT**: Stateless, secure authentication mechanism
- **pytest**: Comprehensive testing with fixtures and coverage

---

## 3. System Architecture

### 3.1 High-Level Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    SECURITY SOURCES                          │
│   Firewall  │  IDS System  │  SIEM Platform  │  AI Detector │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    DJANGO BACKEND API                        │
│  ┌─────────────────────────────────────────────────────────┐│
│  │              Authentication Layer (JWT)                  ││
│  └─────────────────────────────────────────────────────────┘│
│                           │                                  │
│  ┌─────────────┐  ┌──────┴──────┐  ┌─────────────┐         │
│  │  Accounts   │  │   Events    │  │   Alerts    │         │
│  │    App      │  │    App      │  │    App      │         │
│  └─────────────┘  └──────┬──────┘  └──────▲──────┘         │
│                          │                 │                 │
│                          └─── Signal ──────┘                 │
│                                                              │
│  ┌─────────────────────────────────────────────────────────┐│
│  │                 SQLite Database                          ││
│  └─────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────┘
```

### 3.2 Application Modules

| Module | Responsibility |
|--------|----------------|
| **apps.accounts** | User registration, login, JWT token management, role management |
| **apps.events** | Security event ingestion, listing, filtering, statistics |
| **apps.alerts** | Alert management, status updates, bulk operations |
| **apps.core** | Shared utilities - permissions, pagination, error handling |

### 3.3 Request Flow

```
Client Request
     │
     ▼
┌────────────────┐
│  URL Router    │
└───────┬────────┘
        │
        ▼
┌────────────────┐
│ Authentication │ ──── JWT Token Validation
└───────┬────────┘
        │
        ▼
┌────────────────┐
│  Permissions   │ ──── Role Check (Admin/Analyst)
└───────┬────────┘
        │
        ▼
┌────────────────┐
│    View        │ ──── Business Logic
└───────┬────────┘
        │
        ▼
┌────────────────┐
│  Serializer    │ ──── Data Validation/Transformation
└───────┬────────┘
        │
        ▼
┌────────────────┐
│   Database     │
└────────────────┘
```

---

## 4. Database Design

### 4.1 Entity Relationship Diagram

```
┌─────────────────┐         ┌─────────────────┐
│     USERS       │         │ SECURITY_EVENTS │
├─────────────────┤         ├─────────────────┤
│ id (PK)         │         │ id (PK)         │
│ email           │         │ source_name     │
│ password        │         │ event_type      │
│ first_name      │         │ severity        │
│ last_name       │         │ description     │
│ role            │◄──┐     │ source_ip       │
│ is_active       │   │     │ target_ip       │
│ created_at      │   │     │ metadata        │
└─────────────────┘   │     │ created_at      │
                      │     └────────┬────────┘
                      │              │
                      │              │ 1:1
                      │              ▼
                      │     ┌─────────────────┐
                      │     │     ALERTS      │
                      │     ├─────────────────┤
                      │     │ id (PK)         │
                      │     │ event_id (FK)   │
                      │     │ status          │
                      │     │ notes           │
                      └─────│ acknowledged_by │
                            │ acknowledged_at │
                      ┌─────│ resolved_by     │
                      │     │ resolved_at     │
                      │     │ created_at      │
                      │     └─────────────────┘
                      │
             (FK to Users)
```

### 4.2 Table Specifications

#### Users Table
| Field | Type | Constraints |
|-------|------|-------------|
| id | Integer | Primary Key, Auto-increment |
| email | String(255) | Unique, Indexed |
| password | String | Hashed (PBKDF2) |
| role | String(20) | Choices: admin, analyst |
| is_active | Boolean | Default: True |

#### SecurityEvents Table
| Field | Type | Constraints |
|-------|------|-------------|
| id | Integer | Primary Key |
| source_name | String(255) | Required, Indexed |
| event_type | String(50) | Choices: intrusion, malware, etc. |
| severity | String(20) | Choices: low, medium, high, critical |
| description | Text | Min 10 characters |
| created_at | DateTime | Auto-generated, Indexed |

#### Alerts Table
| Field | Type | Constraints |
|-------|------|-------------|
| id | Integer | Primary Key |
| event_id | Integer | Foreign Key (OneToOne) |
| status | String(20) | Choices: open, acknowledged, resolved |
| notes | Text | Optional |
| acknowledged_by | Integer | Foreign Key to Users |
| resolved_by | Integer | Foreign Key to Users |

### 4.3 Database Indexes

Indexes are created on frequently queried fields for performance optimization:
- `users.email`
- `users.role`
- `security_events.severity`
- `security_events.event_type`
- `security_events.created_at`
- `alerts.status`

---

## 5. API Documentation

### 5.1 Base URL
```
http://localhost:8000/api/v1/
```

### 5.2 Authentication Endpoints

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/auth/register/` | Register new user | No |
| POST | `/auth/login/` | Login & get JWT tokens | No |
| POST | `/auth/logout/` | Logout (blacklist token) | Yes |
| POST | `/auth/token/refresh/` | Refresh access token | Yes |
| GET | `/auth/profile/` | Get current user profile | Yes |
| PUT | `/auth/profile/` | Update profile | Yes |
| POST | `/auth/change-password/` | Change password | Yes |
| GET | `/auth/users/` | List all users | Admin |

### 5.3 Events Endpoints

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/events/` | List events (paginated) | Yes |
| POST | `/events/` | Create event | Admin |
| GET | `/events/{id}/` | Get event details | Yes |
| POST | `/events/bulk/` | Bulk create events | Admin |
| GET | `/events/stats/` | Event statistics | Yes |

**Query Parameters:**
- `?severity=critical` - Filter by severity
- `?event_type=malware` - Filter by type
- `?source_name=Firewall` - Filter by source
- `?search=keyword` - Search in description
- `?page=1&page_size=20` - Pagination

### 5.4 Alerts Endpoints

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/alerts/` | List alerts (paginated) | Yes |
| GET | `/alerts/{id}/` | Get alert details | Yes |
| PATCH | `/alerts/{id}/status/` | Update alert status | Admin |
| POST | `/alerts/bulk-update/` | Bulk update alerts | Admin |
| GET | `/alerts/stats/` | Alert statistics | Yes |

### 5.5 Response Format

**Success Response:**
```json
{
    "success": true,
    "data": { ... },
    "message": "Operation successful"
}
```

**Error Response:**
```json
{
    "success": false,
    "error": {
        "code": "VALIDATION_ERROR",
        "message": "Validation failed",
        "details": { ... }
    }
}
```

---

## 6. Security Implementation

### 6.1 Authentication

- **JWT (JSON Web Tokens)** for stateless authentication
- Access token lifetime: 60 minutes
- Refresh token lifetime: 7 days
- Token blacklisting on logout

### 6.2 Password Security

- Django's PBKDF2 algorithm with SHA256
- Minimum 8 characters required
- Common password validation
- Numeric password prevention

### 6.3 Role-Based Access Control

| Role | Create Events | View Events | Update Alerts | View Alerts |
|------|--------------|-------------|---------------|-------------|
| Admin | ✅ | ✅ | ✅ | ✅ |
| Analyst | ❌ | ✅ | ❌ | ✅ |

### 6.4 Input Validation

- All inputs validated through DRF serializers
- SQL injection prevention via Django ORM
- XSS prevention through proper escaping

### 6.5 Rate Limiting

- Anonymous users: 100 requests/hour
- Authenticated users: 1000 requests/hour

---

## 7. Testing

### 7.1 Test Coverage

| Test File | Tests | Coverage |
|-----------|-------|----------|
| test_auth.py | 25 | Authentication flows |
| test_events.py | 22 | Event CRUD operations |
| test_alerts.py | 24 | Alert management |
| test_permissions.py | 12 | RBAC verification |
| test_models.py | 3 | Model validations |
| **Total** | **86** | **All passing** |

### 7.2 Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=apps --cov-report=html

# Run specific test file
pytest tests/test_auth.py -v
```

### 7.3 Test Categories

1. **Unit Tests** - Model validations, serializer tests
2. **Integration Tests** - API endpoint tests
3. **Permission Tests** - Role-based access verification

---

## 8. Setup Instructions

### 8.1 Prerequisites

- Python 3.10 or higher
- pip (Python package manager)

### 8.2 Installation Steps

```bash
# 1. Navigate to project directory
cd assignment_cyethack

# 2. Create virtual environment
python -m venv venv

# 3. Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Run migrations
python manage.py migrate

# 6. Create sample data
python manage.py seed_data

# 7. Run the server
python manage.py runserver
```

### 8.3 Test Credentials

| Role | Email | Password |
|------|-------|----------|
| Admin | admin@cyethack.com | admin123 |
| Analyst | analyst@cyethack.com | analyst123 |

### 8.4 Access Points

| URL | Description |
|-----|-------------|
| http://127.0.0.1:8000/api/docs/ | Swagger UI |
| http://127.0.0.1:8000/api/redoc/ | ReDoc Documentation |
| http://127.0.0.1:8000/admin/ | Django Admin |

---

## 9. Conclusion

This project successfully implements all the required features:

✅ **JWT-based Authentication** with token refresh and blacklisting  
✅ **Role-Based Access Control** with Admin and Analyst roles  
✅ **Security Event Ingestion** via REST APIs  
✅ **Automatic Alert Generation** for high-severity events  
✅ **Alert Management** with status tracking  
✅ **Proper Database Design** with indexes for optimization  
✅ **Comprehensive Testing** with 86 passing tests  
✅ **API Documentation** via Swagger/OpenAPI  
✅ **Security Best Practices** including input validation and rate limiting  

The system is production-ready and can be easily extended or integrated with other security tools.

---

## Appendix: Project Repository

**GitHub Repository:** https://github.com/mohdshubair313/cyethack_assignment

**Demo Video:** 

---