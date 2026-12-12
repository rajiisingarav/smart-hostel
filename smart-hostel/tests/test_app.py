"""End-to-end tests using Flask's test client against a temporary SQLite DB."""
import os
import re
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_tmp = tempfile.mkdtemp()
os.environ["HOSTEL_DB"] = os.path.join(_tmp, "test.db")
os.environ["SECRET_KEY"] = "test-secret"

import app as hostel  # noqa: E402


@pytest.fixture()
def client():
    if os.path.exists(hostel.DB_PATH):
        os.remove(hostel.DB_PATH)
    hostel.FAILED.clear()
    hostel.init_db()
    hostel.app.config["TESTING"] = True
    with hostel.app.test_client() as c:
        yield c


def token(c, url="/"):
    html = c.get(url).get_data(as_text=True)
    m = re.search(r'name="_csrf" value="([^"]+)"', html)
    return m.group(1) if m else None


def post(c, url, data=None, page=None, **kw):
    data = dict(data or {})
    data["_csrf"] = token(c, page or url)
    return c.post(url, data=data, follow_redirects=kw.get("follow", True))


def admin(c):
    r = post(c, "/admin/login", {"username": "admin", "password": "Admin@123"})
    assert r.status_code == 200 and "Dashboard" in r.get_data(as_text=True)


def student(c, sid="HST001", pw="Student@123"):
    return post(c, "/login", {"identifier": sid, "password": pw})


# ---------------- public / auth ----------------

def test_homepage_shows_board(client):
    html = client.get("/").get_data(as_text=True)
    assert "Room board" in html and "A101" in html and "Fire safety drill" in html


def test_protected_routes_redirect(client):
    for url in ("/admin", "/admin/students", "/student", "/student/complaints"):
        r = client.get(url)
        assert r.status_code == 302 and "login" in r.headers["Location"]


def test_csrf_required(client):
    assert client.post("/login", data={"identifier": "HST001", "password": "Student@123"}).status_code == 400


def test_student_login_logout(client):
    assert "Hello, Arjun" in student(client).get_data(as_text=True)
    assert client.get("/admin").status_code == 302          # student cannot reach admin
    html = post(client, "/logout", page="/student").get_data(as_text=True)
    assert "signed out" in html
    assert client.get("/student").status_code == 302


def test_login_by_email_and_bad_password(client):
    assert "Hello, Priya" in student(client, "priya@example.com").get_data(as_text=True)
    client.get("/logout")
    r = post(client, "/login", {"identifier": "HST001", "password": "wrong"})
    assert r.status_code == 401 and "Incorrect" in r.get_data(as_text=True)


def test_login_lockout(client):
    for _ in range(5):
        post(client, "/login", {"identifier": "HST002", "password": "bad"})
    r = post(client, "/login", {"identifier": "HST002", "password": "Student@123"})
    assert r.status_code == 429


def test_admin_login_and_student_cannot_use_admin(client):
    r = post(client, "/admin/login", {"username": "admin", "password": "nope"})
    assert r.status_code == 401
    admin(client)
    assert client.get("/student").status_code == 302         # admin cannot use student area


def test_registration_validation_and_success(client):
    bad = post(client, "/register", {"student_id": "x", "full_name": "A", "email": "bad", "phone": "12",
                                     "course": "", "year": "9", "password": "short", "confirm_password": "x"})
    html = bad.get_data(as_text=True)
    assert bad.status_code == 400 and "valid email" in html and "Passwords do not match" in html
    ok = post(client, "/register", {"student_id": "NEW100", "full_name": "Test Student", "email": "t@example.com",
                                    "phone": "9999999999", "course": "BCA", "year": "1",
                                    "password": "Passw0rdX", "confirm_password": "Passw0rdX"})
    assert "Hello, Test" in ok.get_data(as_text=True)
    row = hostel.sqlite3.connect(hostel.DB_PATH).execute(
        "SELECT password_hash FROM students WHERE student_id='NEW100'").fetchone()
    assert row[0].startswith(("scrypt:", "pbkdf2:")) and "Passw0rdX" not in row[0]


def test_duplicate_registration_rejected(client):
    r = post(client, "/register", {"student_id": "HST001", "full_name": "Dup Person", "email": "arjun@example.com",
                                   "phone": "9999999999", "course": "BCA", "year": "1",
                                   "password": "Passw0rdX", "confirm_password": "Passw0rdX"})
    assert r.status_code == 400 and "already registered" in r.get_data(as_text=True)


# ---------------- admin ----------------

def test_admin_dashboard_stats(client):
    admin(client)
    html = client.get("/admin").get_data(as_text=True)
    for label in ("Students", "Beds occupied", "Open complaints", "Fees outstanding", "Visitors inside"):
        assert label in html


def test_student_crud(client):
    admin(client)
    data = {"student_id": "CRUD01", "full_name": "Crud Tester", "email": "crud@example.com", "phone": "9000000001",
            "course": "BA", "year": "2", "password": "Passw0rdX"}
    assert "Crud Tester" in post(client, "/admin/students/new", data).get_data(as_text=True)
    sid = hostel.sqlite3.connect(hostel.DB_PATH).execute("SELECT id FROM students WHERE student_id='CRUD01'").fetchone()[0]
    data.update(full_name="Crud Edited", password="")
    r = post(client, f"/admin/students/{sid}/edit", data)
    assert "Crud Edited" in r.get_data(as_text=True)
    bad = post(client, f"/admin/students/{sid}/edit", {**data, "email": "nope"})
    assert bad.status_code == 400
    assert "deleted" in post(client, f"/admin/students/{sid}/delete", page="/admin/students").get_data(as_text=True)
    assert hostel.sqlite3.connect(hostel.DB_PATH).execute("SELECT 1 FROM students WHERE id=?", (sid,)).fetchone() is None
    assert "Arjun Kumar" in client.get("/admin/students?q=Arjun").get_data(as_text=True)


def test_room_management(client):
    admin(client)
    r = post(client, "/admin/rooms", {"room_no": "Z901", "block": "Z", "floor": "1", "room_type": "Standard",
                                      "capacity": "2", "monthly_rent": "3000", "status": "Active"})
    assert "Z901" in r.get_data(as_text=True)
    dup = post(client, "/admin/rooms", {"room_no": "Z901", "block": "Z", "floor": "1", "room_type": "Standard",
                                        "capacity": "2", "monthly_rent": "3000", "status": "Active"})
    assert "already exists" in dup.get_data(as_text=True)
    invalid = post(client, "/admin/rooms", {"room_no": "Q1", "block": "Z", "floor": "1", "room_type": "Standard",
                                            "capacity": "99", "monthly_rent": "-5", "status": "Active"})
    assert "Capacity must be" in invalid.get_data(as_text=True)
    rid = hostel.sqlite3.connect(hostel.DB_PATH).execute("SELECT id FROM rooms WHERE room_no='Z901'").fetchone()[0]
    r = post(client, f"/admin/rooms/{rid}/edit", {"room_no": "Z901", "block": "Z", "floor": "1", "room_type": "Deluxe",
                                                  "capacity": "3", "monthly_rent": "3500", "status": "Maintenance"})
    assert "Maintenance" in r.get_data(as_text=True)
    assert "deleted" in post(client, f"/admin/rooms/{rid}/delete", page="/admin/rooms").get_data(as_text=True)
    assert hostel.sqlite3.connect(hostel.DB_PATH).execute("SELECT 1 FROM rooms WHERE id=?", (rid,)).fetchone() is None


def test_cannot_delete_occupied_room(client):
    admin(client)
    db = hostel.sqlite3.connect(hostel.DB_PATH)
    rid = db.execute("SELECT id FROM rooms WHERE room_no='A101'").fetchone()[0]
    html = post(client, f"/admin/rooms/{rid}/delete", page="/admin/rooms").get_data(as_text=True)
    assert "Vacate all students" in html


def test_allocation_rules(client):
    admin(client)
    db = hostel.sqlite3.connect(hostel.DB_PATH)
    sid = db.execute("SELECT id FROM students WHERE student_id='HST006'").fetchone()[0]
    a101 = db.execute("SELECT id FROM rooms WHERE room_no='A101'").fetchone()[0]   # suite, 1 bed, taken
    c203 = db.execute("SELECT id FROM rooms WHERE room_no='C203'").fetchone()[0]   # maintenance
    b102 = db.execute("SELECT id FROM rooms WHERE room_no='B102'").fetchone()[0]
    assert "is full" in post(client, "/admin/allocations", {"student_id": sid, "room_id": a101}).get_data(as_text=True)
    assert "maintenance" in post(client, "/admin/allocations", {"student_id": sid, "room_id": c203}).get_data(as_text=True)
    ok = post(client, "/admin/allocations", {"student_id": sid, "room_id": b102}).get_data(as_text=True)
    assert "allocated to room B102" in ok
    assert "already in this room" in post(client, "/admin/allocations", {"student_id": sid, "room_id": b102}).get_data(as_text=True)
    assert "vacated" in post(client, f"/admin/allocations/{sid}/vacate", page="/admin/allocations").get_data(as_text=True)


def test_fees_flow(client):
    admin(client)
    db = hostel.sqlite3.connect(hostel.DB_PATH)
    sid = db.execute("SELECT id FROM students WHERE student_id='HST004'").fetchone()[0]
    r = post(client, "/admin/fees", {"student_id": sid, "description": "Mess fee", "amount": "1500", "due_date": "2030-01-01"})
    assert "Fee added" in r.get_data(as_text=True)
    assert "Amount must be" in post(client, "/admin/fees", {"student_id": sid, "description": "Mess fee", "amount": "0", "due_date": "2030-01-01"}).get_data(as_text=True)
    assert "Fee added for" in post(client, "/admin/fees", {"student_id": "all", "description": "Electricity", "amount": "300", "due_date": "2030-02-01"}).get_data(as_text=True)
    fid = db.execute("SELECT id FROM fees WHERE description='Mess fee'").fetchone()[0]
    assert "Payment recorded" in post(client, f"/admin/fees/{fid}/pay", {"payment_method": "UPI"}, page="/admin/fees").get_data(as_text=True)
    assert "Overdue" in client.get("/admin/fees?status=Overdue").get_data(as_text=True)


def test_complaint_lifecycle(client):
    student(client, "HST004")
    bad = post(client, "/student/complaints", {"category": "Plumbing", "subject": "x", "description": "short"})
    assert "at least 5 characters" in bad.get_data(as_text=True)
    ok = post(client, "/student/complaints", {"category": "Plumbing", "subject": "Shower broken",
                                              "description": "The shower head has fallen off the wall."})
    html = ok.get_data(as_text=True)
    assert "submitted" in html and "Shower broken" in html and "Pending" in html
    client.get("/logout")
    post(client, "/logout", page="/")
    admin(client)
    cid = hostel.sqlite3.connect(hostel.DB_PATH).execute("SELECT id FROM complaints WHERE subject='Shower broken'").fetchone()[0]
    r = post(client, f"/admin/complaints/{cid}/update", {"status": "Resolved", "admin_response": "Fixed today"}, page="/admin/complaints")
    assert "marked Resolved" in r.get_data(as_text=True)
    post(client, "/logout", page="/admin")
    student(client, "HST004")
    html = client.get("/student/complaints").get_data(as_text=True)
    assert "Fixed today" in html and "Resolved" in html


def test_visitors(client):
    admin(client)
    db = hostel.sqlite3.connect(hostel.DB_PATH)
    sid = db.execute("SELECT id FROM students WHERE student_id='HST005'").fetchone()[0]
    bad = post(client, "/admin/visitors", {"student_id": sid, "visitor_name": "V", "visitor_phone": "1", "relation": "Parent", "purpose": "x"})
    assert "10-13 digits" in bad.get_data(as_text=True)
    ok = post(client, "/admin/visitors", {"student_id": sid, "visitor_name": "Guest One", "visitor_phone": "9812300000",
                                          "relation": "Friend", "purpose": "Project work"})
    assert "checked in" in ok.get_data(as_text=True)
    vid = db.execute("SELECT id FROM visitors WHERE visitor_name='Guest One'").fetchone()[0]
    assert "checked out" in post(client, f"/admin/visitors/{vid}/checkout", page="/admin/visitors").get_data(as_text=True)


def test_announcements_visible_to_students(client):
    admin(client)
    r = post(client, "/admin/announcements", {"title": "Holiday notice", "body": "Hostel closes on Friday.", "priority": "Important"})
    assert "Holiday notice" in r.get_data(as_text=True)
    post(client, "/logout", page="/admin")
    student(client)
    assert "Holiday notice" in client.get("/student/announcements").get_data(as_text=True)


def test_student_pages_and_profile(client):
    student(client)
    for url in ("/student", "/student/fees", "/student/complaints", "/student/announcements", "/student/profile"):
        assert client.get(url).status_code == 200
    r = post(client, "/student/profile", {"phone": "9000011111", "guardian_name": "G", "guardian_phone": "",
                                          "current_password": "Student@123", "new_password": "NewPass123"})
    assert "Profile updated" in r.get_data(as_text=True)
    post(client, "/logout", page="/student")
    assert "Hello, Arjun" in student(client, "HST001", "NewPass123").get_data(as_text=True)


def test_sql_injection_and_xss_safe(client):
    r = post(client, "/login", {"identifier": "' OR 1=1 --", "password": "x"})
    assert r.status_code == 401
    admin(client)
    post(client, "/admin/announcements", {"title": "<script>alert(1)</script>", "body": "body text", "priority": "Normal"})
    html = client.get("/admin/announcements").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_404(client):
    assert client.get("/nope").status_code == 404
