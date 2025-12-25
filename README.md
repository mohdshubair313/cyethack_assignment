# 🛡️ Threat Monitoring & Alert Management Platform

A production-ready **Backend API System** for managing security events and alerts, built with **Django** and **Django REST Framework (DRF)**.

---

## 📋 Table of Contents

1. [What This App Does](#-what-this-app-does)
2. [Tech Stack](#-tech-stack)
3. [Project Structure](#-project-structure)
4. [Database Design](#-database-design)
5. [How to Run](#-how-to-run)
6. [API Documentation](#-api-documentation)
7. [Application Flow](#-application-flow)
8. [User Roles & Permissions](#-user-roles--permissions)
9. [Testing](#-testing)
10. [Security Features](#-security-features)

---

## 🎯 What This App Does

This is a **Security Monitoring Backend System** that:

1. **Ingests Security Events** - Receives security events from various sources like Firewalls, IDS systems, SIEM platforms, and AI threat detectors
2. **Automatically Generates Alerts** - When a HIGH or CRITICAL severity event is detected, an alert is automatically created
3. **Manages Alerts** - Security teams can view, acknowledge, and resolve alerts
4. **Role-Based Access Control** - Admin users have full access, Analyst users have read-only access

### Real-World Use Case

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Firewall   │     │  IDS/SIEM   │     │ AI Detector │
└──────┬──────┘     └──────┬──────┘     └──────┬──────┘
       │                   │                   │
       └───────────────────┼───────────────────┘
                           │
                           ▼
              ┌─────────────────────────┐
              │   THIS BACKEND API      │
              │                         │
              │  • Stores Events        │
              │  • Creates Alerts       │
              │  • Manages Security     │
              └─────────────────────────┘
                           │
                           ▼
              ┌─────────────────────────┐
              │   Security Team         │
              │   (Admin / Analyst)     │
              └─────────────────────────┘
```

---

## 🛠️ Tech Stack

| Technology | Purpose |
|------------|---------|
| **Python 3.10+** | Programming Language |
| **Django 4.2** | Web Framework |
| **Django REST Framework** | REST API Development |
| **SQLite** | Database (Default) |
| **JWT (Simple JWT)** | Authentication |
| **drf-spectacular** | API Documentation (Swagger/OpenAPI) |
| **pytest** | Testing Framework |

---

## 📁 Project Structure

```
threat_monitor/
│
├── apps/                          # Application modules
│   ├── accounts/                  # User authentication & management
│   │   ├── models.py              # Custom User model with roles
│   │   ├── serializers.py         # Auth serializers
│   │   ├── views.py               # Auth API endpoints
│   │   └── urls.py                # Auth URL routing
│   │
│   ├── events/                    # Security event management
│   │   ├── models.py              # SecurityEvent model
│   │   ├── signals.py             # Auto-alert creation signal
│   │   ├── serializers.py         # Event serializers
│   │   └── views.py               # Event API endpoints
│   │
│   ├── alerts/                    # Alert management
│   │   ├── models.py              # Alert model
│   │   ├── serializers.py         # Alert serializers
│   │   └── views.py               # Alert API endpoints
│   │
│   └── core/                      # Shared utilities
│       ├── permissions.py         # Role-based permissions
│       ├── responses.py           # Consistent API responses
│       ├── pagination.py          # Custom pagination
│       └── exception_handlers.py  # Error handling
│
├── tests/                         # Test suite (86 tests)
│   ├── conftest.py                # Test fixtures
│   ├── test_auth.py               # Authentication tests
│   ├── test_events.py             # Event tests
│   ├── test_alerts.py             # Alert tests
│   └── test_permissions.py        # Permission tests
│
├── threat_monitor/                # Django project settings
│   ├── settings.py                # Configuration
│   ├── urls.py                    # Root URL routing
│   └── wsgi.py                    # WSGI application
│
├── manage.py                      # Django management script
├── requirements.txt               # Python dependencies
├── pytest.ini                     # Pytest configuration
└── db.sqlite3                     # SQLite database file
```

---

## 🗄️ Database Design

### Database: **SQLite** (Default)

SQLite is used for simplicity. Can be easily switched to PostgreSQL for production.

### Database Schema

```
┌─────────────────────────────────────────────────────────────────┐
│                         DATABASE TABLES                          │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────┐
│       USERS         │
├─────────────────────┤
│ id (Primary Key)    │
│ email (Unique)      │
│ password (Hashed)   │
│ first_name          │
│ last_name           │
│ role (admin/analyst)│────────────────────┐
│ is_active           │                    │
│ created_at          │                    │
└─────────────────────┘                    │
                                           │
┌─────────────────────┐                    │
│  SECURITY_EVENTS    │                    │
├─────────────────────┤                    │
│ id (Primary Key)    │                    │
│ source_name         │                    │
│ event_type          │                    │
│ severity            │                    │
│ description         │                    │
│ source_ip           │                    │
│ target_ip           │                    │
│ metadata (JSON)     │                    │
│ created_at          │                    │
└──────────┬──────────┘                    │
           │                               │
           │ One-to-One                    │
           ▼                               │
┌─────────────────────┐                    │
│       ALERTS        │                    │
├─────────────────────┤                    │
│ id (Primary Key)    │                    │
│ event_id (FK)       │                    │
│ status              │                    │
│ notes               │                    │
│ acknowledged_by(FK) ├────────────────────┤
│ acknowledged_at     │                    │
│ resolved_by (FK)    ├────────────────────┘
│ resolved_at         │
│ created_at          │
└─────────────────────┘
```

### Event Types
- `intrusion` - Intrusion attempt
- `malware` - Malware detected
- `anomaly` - Anomaly detected
- `phishing` - Phishing attempt
- `data_breach` - Data breach
- `unauthorized_access` - Unauthorized access
- `ddos` - DDoS attack
- `other` - Other events

### Severity Levels
- `low` - Low priority
- `medium` - Medium priority
- `high` - High priority (Alert created automatically)
- `critical` - Critical priority (Alert created automatically)

### Alert Statuses
- `open` - New alert, not yet addressed
- `acknowledged` - Someone is looking into it
- `resolved` - Issue has been fixed

---

## 🚀 How to Run

### Prerequisites
- Python 3.10 or higher
- pip (Python package manager)

### Step 1: Clone/Navigate to Project
```bash
cd e:\assignment_cyethack
```

### Step 2: Create Virtual Environment
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/Mac
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Run Database Migrations
```bash
python manage.py migrate
```

### Step 5: Create Sample Data (Optional)
```bash
python manage.py seed_data
```
This creates:
- Admin user: `admin@cyethack.com` / `admin123`
- Analyst user: `analyst@cyethack.com` / `analyst123`
- Sample security events and alerts

### Step 6: Run the Server
```bash
python manage.py runserver
```

Server will start at: **http://127.0.0.1:8000/**

---

## 📡 API Documentation

### Interactive Documentation

| URL | Description |
|-----|-------------|
| http://127.0.0.1:8000/api/docs/ | Swagger UI |
| http://127.0.0.1:8000/api/redoc/ | ReDoc |
| http://127.0.0.1:8000/api/v1/events/ | DRF Browsable API |

### Authentication APIs

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/v1/auth/register/` | Register new user | No |
| POST | `/api/v1/auth/login/` | Login & get JWT tokens | No |
| POST | `/api/v1/auth/logout/` | Logout (blacklist token) | Yes |
| POST | `/api/v1/auth/token/refresh/` | Refresh access token | Yes |
| GET | `/api/v1/auth/profile/` | Get user profile | Yes |
| PUT | `/api/v1/auth/profile/` | Update user profile | Yes |
| POST | `/api/v1/auth/change-password/` | Change password | Yes |
| GET | `/api/v1/auth/users/` | List all users | Admin only |

### Events APIs

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/v1/events/` | List all events | Yes |
| POST | `/api/v1/events/` | Create new event | Admin only |
| GET | `/api/v1/events/{id}/` | Get event details | Yes |
| POST | `/api/v1/events/bulk/` | Bulk create events | Admin only |
| GET | `/api/v1/events/stats/` | Get event statistics | Yes |

**Query Parameters for filtering:**
- `?severity=critical` - Filter by severity
- `?event_type=malware` - Filter by event type
- `?source_name=Firewall` - Filter by source
- `?search=keyword` - Search in description

### Alerts APIs

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/v1/alerts/` | List all alerts | Yes |
| GET | `/api/v1/alerts/{id}/` | Get alert details | Yes |
| PATCH | `/api/v1/alerts/{id}/status/` | Update alert status | Admin only |
| POST | `/api/v1/alerts/bulk-update/` | Bulk update alerts | Admin only |
| GET | `/api/v1/alerts/stats/` | Get alert statistics | Yes |

**Query Parameters for filtering:**
- `?status=open` - Filter by status
- `?severity=critical` - Filter by severity

---

## 🔄 Application Flow

### Flow 1: User Authentication

```
User                          Backend                         Database
  │                              │                               │
  │  POST /auth/register/        │                               │
  │  {email, password, name}     │                               │
  │ ─────────────────────────────>                               │
  │                              │  Validate & Hash Password     │
  │                              │ ───────────────────────────────>
  │                              │                               │
  │                              │  Store User                   │
  │                              │ <───────────────────────────────
  │                              │                               │
  │                              │  Generate JWT Tokens          │
  │  {access_token, refresh}     │                               │
  │ <─────────────────────────────                               │
  │                              │                               │
```

### Flow 2: Event Ingestion with Auto-Alert

```
Security System              Backend                         Database
  │                              │                               │
  │  POST /events/               │                               │
  │  {source, type, severity}    │                               │
  │ ─────────────────────────────>                               │
  │                              │                               │
  │                              │  1. Verify JWT Token          │
  │                              │  2. Check Admin Role          │
  │                              │  3. Validate Data             │
  │                              │                               │
  │                              │  Save Event                   │
  │                              │ ───────────────────────────────>
  │                              │                               │
  │                              │  🔔 SIGNAL TRIGGERED          │
  │                              │                               │
  │                              │  Is severity HIGH/CRITICAL?   │
  │                              │  YES → Create Alert           │
  │                              │ ───────────────────────────────>
  │                              │                               │
  │  {event + alert created}     │                               │
  │ <─────────────────────────────                               │
```

### Flow 3: Alert Lifecycle

```
    ┌──────────┐        ┌──────────────┐        ┌──────────┐
    │   OPEN   │───────>│ ACKNOWLEDGED │───────>│ RESOLVED │
    │          │        │              │        │          │
    │ (New     │        │ (Being       │        │ (Fixed)  │
    │  Alert)  │        │  investigated│        │          │
    └──────────┘        └──────────────┘        └──────────┘
         │                                            │
         └────────────── Can Reopen ──────────────────┘
```

---

## 👥 User Roles & Permissions

| Action | Admin | Analyst |
|--------|-------|---------|
| Register/Login | ✅ | ✅ |
| View Events | ✅ | ✅ |
| Create Events | ✅ | ❌ |
| View Alerts | ✅ | ✅ |
| Update Alert Status | ✅ | ❌ |
| Bulk Operations | ✅ | ❌ |
| View All Users | ✅ | ❌ |

---

## 🧪 Testing

### Run All Tests
```bash
pytest
```

### Run Tests with Verbose Output
```bash
pytest -v
```

### Run Tests with Coverage
```bash
pytest --cov=apps --cov-report=html
```

### Test Summary
- **Total Tests**: 86
- **Test Files**: 5
  - `test_auth.py` - Authentication tests
  - `test_events.py` - Event CRUD tests
  - `test_alerts.py` - Alert management tests
  - `test_permissions.py` - Role-based access tests
  - `test_models.py` - Model tests

---

## 🔐 Security Features

| Feature | Implementation |
|---------|----------------|
| **Authentication** | JWT (JSON Web Tokens) |
| **Password Security** | Django's PBKDF2 hashing |
| **Token Blacklisting** | Logout invalidates tokens |
| **Role-Based Access** | Admin vs Analyst permissions |
| **Input Validation** | DRF serializer validation |
| **Rate Limiting** | 100 req/hour (anon), 1000 req/hour (user) |
| **CORS** | Configurable allowed origins |

---

## 📝 API Usage Examples

### 1. Login
```bash
curl -X POST http://127.0.0.1:8000/api/v1/auth/login/ \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@cyethack.com", "password": "admin123"}'
```

### 2. Create Event (use token from login)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/events/ \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access_token>" \
  -d '{
    "source_name": "Firewall-Primary",
    "event_type": "intrusion",
    "severity": "critical",
    "description": "Unauthorized access attempt detected"
  }'
```

### 3. List Alerts
```bash
curl http://127.0.0.1:8000/api/v1/alerts/ \
  -H "Authorization: Bearer <access_token>"
```

### 4. Update Alert Status
```bash
curl -X PATCH http://127.0.0.1:8000/api/v1/alerts/1/status/ \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access_token>" \
  -d '{"status": "acknowledged", "notes": "Investigating the issue"}'
```

---

## 🎯 Quick Testing with DRF Browsable API

1. Start the server: `python manage.py runserver`
2. Open browser: http://127.0.0.1:8000/api/v1/events/
3. Click "Log in" (top right)
4. Use credentials: `admin@cyethack.com` / `admin123`
5. Now you can test all APIs directly in the browser!

---

## 📄 License

MIT License

---

## 👨‍💻 Author

Built for CYETHACK Solutions Private Limited - Backend Developer Assignment
