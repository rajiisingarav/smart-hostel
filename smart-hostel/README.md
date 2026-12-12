# Smart Hostel Management System

A complete hostel management web app built with **Flask**, **SQLite**, and plain **HTML / CSS / JavaScript**.
Students register, see their room and fees, file complaints and track them. Wardens manage students, rooms,
allocations, fees, complaints, visitors and announcements from one dashboard.

## Features

| # | Feature | Where |
|---|---------|-------|
| 1 | Modern homepage with a live **room board** (free / taken / closed beds) | `/` |
| 2 | Student registration and login (Student ID or email) | `/register`, `/login` |
| 3 | Admin (warden) login | `/admin/login` |
| 4 | Admin dashboard with statistics and block occupancy | `/admin` |
| 5 | Add, edit, delete and search students | `/admin/students` |
| 6 | Room availability management (beds, rent, maintenance status) | `/admin/rooms` |
| 7 | Room allocation, moving and vacating (no overbooking) | `/admin/allocations` |
| 8 | Hostel fee records, single or bulk billing, mark paid, overdue detection | `/admin/fees` |
| 9 | Student complaint submission | `/student/complaints` |
| 10 | Complaint tracking (Pending → In Progress → Resolved) with warden responses | student + `/admin/complaints` |
| 11 | Visitor entry records with check-in / check-out | `/admin/visitors` |
| 12 | Hostel announcements with priority levels | `/admin/announcements` |
| 13 | Student dashboard (room, roommates, fees, complaints, notices) and profile | `/student` |
| 14 | Logout (POST, clears the session) | sidebar button |

## Quick start

Requires Python 3.9+.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. The database (`instance/hostel.db`) is created and filled with sample data on first run.

### Demo accounts

| Role | Username / ID | Password |
|------|---------------|----------|
| Admin (warden) | `admin` | `Admin@123` |
| Student | `HST001` (also HST002 … HST008) | `Student@123` |

**Change the admin password before any real use** (see *Resetting data* below).

## Running the tests

```bash
pip install pytest
python -m pytest tests -q
```

The suite runs against a temporary database and covers authentication, CSRF, lockout, every CRUD flow,
allocation rules, fee status, the complaint lifecycle, validation, SQL-injection and XSS safety.

## Project structure

```
smart-hostel/
├── app.py              # Flask app: routes, auth, validation, DB helpers
├── schema.sql          # SQLite schema (7 tables, constraints, foreign keys)
├── seed.py             # Sample data loaded on first run
├── requirements.txt
├── templates/
│   ├── base.html, layout_app.html, _macros.html, _flash.html, error.html
│   ├── index.html, login.html, register.html, admin_login.html
│   ├── admin/          # dashboard, students, rooms, allocations, fees, complaints, visitors, announcements
│   └── student/        # dashboard, complaints, fees, announcements, profile
├── static/
│   ├── css/style.css   # responsive design, no framework
│   └── js/main.js      # menus, form validation, delete confirmations
├── tests/test_app.py
└── instance/           # SQLite DB and secret key are created here (git-ignored)
```

## Database

`admins`, `students`, `rooms`, `fees`, `complaints`, `visitors`, `announcements`.
A student's room is stored as `students.room_id`; occupancy is counted from it, so capacity can never drift out of sync.
Deleting a student cascades to their fees, complaints and visitor records. Deleting a room is blocked while occupied.

## Security notes

- Passwords hashed with Werkzeug (scrypt/PBKDF2); never stored in plain text.
- CSRF token required on every POST; logout is POST-only.
- All SQL uses parameterised queries; Jinja auto-escaping prevents XSS.
- Session is cleared and re-issued at login; cookies are `HttpOnly` and `SameSite=Lax`.
- 5 failed logins within 5 minutes lock that account name temporarily (in-memory; use Flask-Limiter or a reverse proxy for multi-process deployments).
- Role checks on every protected route; students cannot reach admin pages and vice versa.
- Server-side validation on every form (client-side validation is only a convenience).
- Security headers: `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`.

### Configuration (environment variables)

| Variable | Purpose |
|----------|---------|
| `SECRET_KEY` | Session signing key. If unset, a random key is generated once in `instance/secret_key`. |
| `HOSTEL_DB` | Path to the SQLite file (default `instance/hostel.db`). |
| `PORT` | Port for `python app.py` (default 5000). |
| `HTTPS_ONLY=1` | Mark the session cookie `Secure` (set this behind HTTPS). |
| `FLASK_DEBUG=1` | Enable debug mode (development only). |

### Production

Do not use the built-in server in production. For example:

```bash
pip install gunicorn
gunicorn -w 2 -b 0.0.0.0:8000 app:app
```

Run `python -c "import app; app.init_db()"` once first to create the database, set `SECRET_KEY` and `HTTPS_ONLY=1`,
and change the demo passwords.

## Resetting data

Stop the app, delete `instance/hostel.db`, and start it again to get fresh sample data.
To change the admin password, edit `ADMIN_PASS` in `seed.py` before the first run, or update the hash directly:

```bash
python -c "import sqlite3; from werkzeug.security import generate_password_hash as g; \
db=sqlite3.connect('instance/hostel.db'); db.execute('UPDATE admins SET password_hash=? WHERE username=?',(g('NewStrongPass1'),'admin')); db.commit()"
```

## License

MIT: free to use, modify and distribute.
