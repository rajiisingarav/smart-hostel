"""Smart Hostel Management System - Flask + SQLite."""
import os
import re
import secrets
import sqlite3
import time
from datetime import date, datetime
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.environ.get("HOSTEL_DB", os.path.join(INSTANCE_DIR, "hostel.db"))

app = Flask(__name__)


def _load_secret_key():
    """Use SECRET_KEY from env, else a persistent random key stored in instance/."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, "secret_key")
    if not os.path.exists(path):
        with open(path, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path) as fh:
        return fh.read().strip()


app.config.update(
    SECRET_KEY=_load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ONLY") == "1",
    MAX_CONTENT_LENGTH=1024 * 1024,
)

# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def init_db(seed=True):
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    with open(os.path.join(BASE_DIR, "schema.sql")) as fh:
        db.executescript(fh.read())
    db.commit()
    if seed and db.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0:
        from seed import seed_database
        seed_database(db)
    db.close()


# --------------------------------------------------------------------------
# Security: CSRF, auth decorators, login throttling
# --------------------------------------------------------------------------

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_from_csrf():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Invalid or missing CSRF token. Reload the page and try again.")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store" if session.get("role") else "no-cache"
    return resp


def login_required(role):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if session.get("role") != role:
                flash("Please sign in to continue.", "warn")
                return redirect(url_for("admin_login" if role == "admin" else "login"))
            return fn(*a, **kw)
        return wrapper
    return deco


FAILED = {}  # key -> (count, first_ts)
MAX_TRIES, WINDOW = 5, 300


def is_locked(key):
    rec = FAILED.get(key)
    if not rec:
        return False
    count, first = rec
    if time.time() - first > WINDOW:
        FAILED.pop(key, None)
        return False
    return count >= MAX_TRIES


def note_failure(key):
    count, first = FAILED.get(key, (0, time.time()))
    FAILED[key] = (count + 1, first)


def start_session(role, uid, name):
    session.clear()
    session["role"], session["uid"], session["name"] = role, uid, name
    session.permanent = False
    csrf_token()


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?\d{10,13}$")
SID_RE = re.compile(r"^[A-Za-z0-9\-/]{3,20}$")
ROOM_RE = re.compile(r"^[A-Za-z0-9\-]{1,10}$")
CATEGORIES = ["Maintenance", "Electrical", "Plumbing", "Cleanliness", "Food / Mess",
              "Internet", "Security", "Noise", "Other"]
RELATIONS = ["Parent", "Guardian", "Sibling", "Relative", "Friend", "Other"]
ROOM_TYPES = ["Standard", "Deluxe", "Suite"]
PRIORITIES = ["Normal", "Important", "Urgent"]
STATUSES = ["Pending", "In Progress", "Resolved", "Rejected"]
PAY_METHODS = ["Cash", "UPI", "Card", "Bank transfer"]


def clean(name, maxlen=200):
    return (request.form.get(name) or "").strip()[:maxlen]


def password_errors(pw):
    errs = []
    if len(pw) < 8:
        errs.append("Password must be at least 8 characters.")
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        errs.append("Password must contain letters and numbers.")
    return errs


def parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


def student_form(existing=None, need_password=True):
    """Validate student fields. Returns (data, errors)."""
    d = {k: clean(k) for k in ("student_id", "full_name", "email", "phone", "course",
                               "guardian_name", "guardian_phone")}
    d["year"] = clean("year", 2)
    pw = request.form.get("password", "")
    errs = []
    if not SID_RE.match(d["student_id"]):
        errs.append("Student ID must be 3-20 letters, numbers, '-' or '/'.")
    if len(d["full_name"]) < 3:
        errs.append("Full name must be at least 3 characters.")
    if not EMAIL_RE.match(d["email"]):
        errs.append("Enter a valid email address.")
    if not PHONE_RE.match(d["phone"]):
        errs.append("Phone must be 10-13 digits (optional leading +).")
    if len(d["course"]) < 2:
        errs.append("Course is required.")
    if not d["year"].isdigit() or not 1 <= int(d["year"]) <= 6:
        errs.append("Year must be between 1 and 6.")
    if d["guardian_phone"] and not PHONE_RE.match(d["guardian_phone"]):
        errs.append("Guardian phone must be 10-13 digits.")
    if need_password or pw:
        errs += password_errors(pw)
    sid = existing["id"] if existing else -1
    if query("SELECT 1 FROM students WHERE student_id=? AND id!=?", (d["student_id"], sid), one=True):
        errs.append("That Student ID is already registered.")
    if query("SELECT 1 FROM students WHERE lower(email)=lower(?) AND id!=?", (d["email"], sid), one=True):
        errs.append("That email is already registered.")
    d["password"] = pw
    return d, errs


def flash_all(errors):
    for e in errors:
        flash(e, "error")


# --------------------------------------------------------------------------
# Template filters / context
# --------------------------------------------------------------------------

@app.template_filter("money")
def money(v):
    return "₹{:,.0f}".format(v or 0)


@app.template_filter("dt")
def fmt_dt(v):
    if not v:
        return "—"
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            d = datetime.strptime(v, f)
            return d.strftime("%d %b %Y, %H:%M") if f != "%Y-%m-%d" else d.strftime("%d %b %Y")
        except ValueError:
            continue
    return v


@app.context_processor
def inject_common():
    return {"CATEGORIES": CATEGORIES, "RELATIONS": RELATIONS, "ROOM_TYPES": ROOM_TYPES,
            "PRIORITIES": PRIORITIES, "STATUSES": STATUSES, "PAY_METHODS": PAY_METHODS,
            "today": date.today().isoformat()}


FEE_STATUS = ("CASE WHEN f.paid_on IS NOT NULL THEN 'Paid' "
              "WHEN f.due_date < date('now') THEN 'Overdue' ELSE 'Pending' END")

ROOMS_SQL = ("SELECT r.*, (SELECT COUNT(*) FROM students s WHERE s.room_id=r.id) AS occupied "
             "FROM rooms r")


# --------------------------------------------------------------------------
# Public pages & auth
# --------------------------------------------------------------------------

@app.route("/")
def index():
    rooms = query(ROOMS_SQL + " ORDER BY r.block, r.room_no")
    stats = {
        "rooms": len(rooms),
        "beds_free": sum(max(r["capacity"] - r["occupied"], 0) for r in rooms if r["status"] == "Active"),
        "students": query("SELECT COUNT(*) c FROM students", one=True)["c"],
    }
    notices = query("SELECT * FROM announcements ORDER BY created_at DESC, id DESC LIMIT 3")
    return render_template("index.html", rooms=rooms, stats=stats, notices=notices)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        d, errs = student_form()
        if d["password"] != request.form.get("confirm_password", ""):
            errs.append("Passwords do not match.")
        if errs:
            flash_all(errs)
            return render_template("register.html", f=d), 400
        sid = execute(
            "INSERT INTO students (student_id, full_name, email, phone, course, year, guardian_name,"
            " guardian_phone, password_hash) VALUES (?,?,?,?,?,?,?,?,?)",
            (d["student_id"], d["full_name"], d["email"].lower(), d["phone"], d["course"],
             int(d["year"]), d["guardian_name"], d["guardian_phone"],
             generate_password_hash(d["password"])))
        start_session("student", sid, d["full_name"])
        flash("Welcome! Your account is ready.", "success")
        return redirect(url_for("student_dashboard"))
    return render_template("register.html", f={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ident = clean("identifier", 100)
        key = "s:" + ident.lower()
        if is_locked(key):
            flash("Too many failed attempts. Try again in a few minutes.", "error")
            return render_template("login.html"), 429
        row = query("SELECT * FROM students WHERE lower(student_id)=lower(?) OR lower(email)=lower(?)",
                    (ident, ident), one=True)
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            FAILED.pop(key, None)
            start_session("student", row["id"], row["full_name"])
            return redirect(url_for("student_dashboard"))
        note_failure(key)
        flash("Incorrect Student ID/email or password.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        user = clean("username", 50).lower()
        key = "a:" + user
        if is_locked(key):
            flash("Too many failed attempts. Try again in a few minutes.", "error")
            return render_template("admin_login.html"), 429
        row = query("SELECT * FROM admins WHERE lower(username)=?", (user,), one=True)
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            FAILED.pop(key, None)
            start_session("admin", row["id"], row["full_name"])
            return redirect(url_for("admin_dashboard"))
        note_failure(key)
        flash("Incorrect username or password.", "error")
        return render_template("admin_login.html"), 401
    return render_template("admin_login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------

@app.route("/admin")
@login_required("admin")
def admin_dashboard():
    one = lambda sql: query(sql, one=True)[0]
    rooms = query(ROOMS_SQL + " ORDER BY r.block, r.room_no")
    capacity = sum(r["capacity"] for r in rooms if r["status"] == "Active")
    occupied = sum(r["occupied"] for r in rooms)
    stats = {
        "students": one("SELECT COUNT(*) FROM students"),
        "rooms": len(rooms),
        "capacity": capacity,
        "occupied": occupied,
        "free": max(capacity - occupied, 0),
        "pending_complaints": one("SELECT COUNT(*) FROM complaints WHERE status IN ('Pending','In Progress')"),
        "fees_due": one("SELECT COALESCE(SUM(amount),0) FROM fees WHERE paid_on IS NULL"),
        "fees_collected": one("SELECT COALESCE(SUM(amount),0) FROM fees WHERE paid_on IS NOT NULL"),
        "visitors_inside": one("SELECT COUNT(*) FROM visitors WHERE time_out IS NULL"),
        "unallocated": one("SELECT COUNT(*) FROM students WHERE room_id IS NULL"),
    }
    blocks = {}
    for r in rooms:
        b = blocks.setdefault(r["block"], {"cap": 0, "occ": 0})
        if r["status"] == "Active":
            b["cap"] += r["capacity"]
        b["occ"] += r["occupied"]
    complaints = query("SELECT c.*, s.full_name FROM complaints c JOIN students s ON s.id=c.student_id "
                       "ORDER BY c.created_at DESC, c.id DESC LIMIT 5")
    notices = query("SELECT * FROM announcements ORDER BY created_at DESC, id DESC LIMIT 4")
    return render_template("admin/dashboard.html", stats=stats, blocks=blocks,
                           complaints=complaints, notices=notices)


# ---- students ----

@app.route("/admin/students")
@login_required("admin")
def admin_students():
    q = clean("q", 60)
    like = f"%{q}%"
    rows = query("SELECT s.*, r.room_no, r.block FROM students s LEFT JOIN rooms r ON r.id=s.room_id "
                 "WHERE s.full_name LIKE ? OR s.student_id LIKE ? OR s.email LIKE ? OR s.course LIKE ? "
                 "ORDER BY s.full_name", (like, like, like, like))
    return render_template("admin/students.html", students=rows, q=q)


@app.route("/admin/students/new", methods=["GET", "POST"])
@login_required("admin")
def admin_student_add():
    if request.method == "POST":
        d, errs = student_form()
        if errs:
            flash_all(errs)
            return render_template("admin/student_form.html", f=d, editing=False), 400
        execute("INSERT INTO students (student_id, full_name, email, phone, course, year, guardian_name,"
                " guardian_phone, password_hash) VALUES (?,?,?,?,?,?,?,?,?)",
                (d["student_id"], d["full_name"], d["email"].lower(), d["phone"], d["course"],
                 int(d["year"]), d["guardian_name"], d["guardian_phone"],
                 generate_password_hash(d["password"])))
        flash(f"Student {d['full_name']} added.", "success")
        return redirect(url_for("admin_students"))
    return render_template("admin/student_form.html", f={}, editing=False)


@app.route("/admin/students/<int:sid>/edit", methods=["GET", "POST"])
@login_required("admin")
def admin_student_edit(sid):
    s = query("SELECT * FROM students WHERE id=?", (sid,), one=True) or abort(404)
    if request.method == "POST":
        d, errs = student_form(existing=s, need_password=False)
        if errs:
            flash_all(errs)
            return render_template("admin/student_form.html", f=d, editing=True, sid=sid), 400
        pw_hash = generate_password_hash(d["password"]) if d["password"] else s["password_hash"]
        execute("UPDATE students SET student_id=?, full_name=?, email=?, phone=?, course=?, year=?,"
                " guardian_name=?, guardian_phone=?, password_hash=? WHERE id=?",
                (d["student_id"], d["full_name"], d["email"].lower(), d["phone"], d["course"],
                 int(d["year"]), d["guardian_name"], d["guardian_phone"], pw_hash, sid))
        flash("Student details updated.", "success")
        return redirect(url_for("admin_students"))
    return render_template("admin/student_form.html", f=dict(s), editing=True, sid=sid)


@app.route("/admin/students/<int:sid>/delete", methods=["POST"])
@login_required("admin")
def admin_student_delete(sid):
    s = query("SELECT full_name FROM students WHERE id=?", (sid,), one=True) or abort(404)
    execute("DELETE FROM students WHERE id=?", (sid,))
    flash(f"Student {s['full_name']} and their records were deleted.", "success")
    return redirect(url_for("admin_students"))


# ---- rooms ----

def room_form():
    d = {k: clean(k) for k in ("room_no", "block", "room_type", "status")}
    d["floor"], d["capacity"], d["monthly_rent"] = clean("floor", 3), clean("capacity", 2), clean("monthly_rent", 10)
    errs = []
    if not ROOM_RE.match(d["room_no"]):
        errs.append("Room number must be 1-10 letters, numbers or '-'.")
    if not d["block"] or len(d["block"]) > 20:
        errs.append("Block is required (max 20 characters).")
    if d["room_type"] not in ROOM_TYPES:
        errs.append("Choose a valid room type.")
    if d["status"] not in ("Active", "Maintenance"):
        errs.append("Choose a valid status.")
    if not d["floor"].lstrip("-").isdigit() or not 0 <= int(d["floor"]) <= 30:
        errs.append("Floor must be between 0 and 30.")
    if not d["capacity"].isdigit() or not 1 <= int(d["capacity"]) <= 8:
        errs.append("Capacity must be between 1 and 8 beds.")
    try:
        if float(d["monthly_rent"]) < 0:
            raise ValueError
    except ValueError:
        errs.append("Monthly rent must be a positive number.")
    return d, errs


@app.route("/admin/rooms", methods=["GET", "POST"])
@login_required("admin")
def admin_rooms():
    if request.method == "POST":
        d, errs = room_form()
        if not errs and query("SELECT 1 FROM rooms WHERE room_no=?", (d["room_no"],), one=True):
            errs.append("A room with that number already exists.")
        if errs:
            flash_all(errs)
        else:
            execute("INSERT INTO rooms (room_no, block, floor, room_type, capacity, monthly_rent, status)"
                    " VALUES (?,?,?,?,?,?,?)",
                    (d["room_no"], d["block"], int(d["floor"]), d["room_type"], int(d["capacity"]),
                     float(d["monthly_rent"]), d["status"]))
            flash(f"Room {d['room_no']} added.", "success")
            return redirect(url_for("admin_rooms"))
    rooms = query(ROOMS_SQL + " ORDER BY r.block, r.room_no")
    return render_template("admin/rooms.html", rooms=rooms, edit=None)


@app.route("/admin/rooms/<int:rid>/edit", methods=["GET", "POST"])
@login_required("admin")
def admin_room_edit(rid):
    r = query(ROOMS_SQL + " WHERE r.id=?", (rid,), one=True) or abort(404)
    if request.method == "POST":
        d, errs = room_form()
        if not errs and query("SELECT 1 FROM rooms WHERE room_no=? AND id!=?", (d["room_no"], rid), one=True):
            errs.append("A room with that number already exists.")
        if not errs and int(d["capacity"]) < r["occupied"]:
            errs.append(f"Capacity cannot be below the {r['occupied']} students currently in this room.")
        if errs:
            flash_all(errs)
        else:
            execute("UPDATE rooms SET room_no=?, block=?, floor=?, room_type=?, capacity=?, monthly_rent=?,"
                    " status=? WHERE id=?",
                    (d["room_no"], d["block"], int(d["floor"]), d["room_type"], int(d["capacity"]),
                     float(d["monthly_rent"]), d["status"], rid))
            flash("Room updated.", "success")
            return redirect(url_for("admin_rooms"))
    rooms = query(ROOMS_SQL + " ORDER BY r.block, r.room_no")
    return render_template("admin/rooms.html", rooms=rooms, edit=r)


@app.route("/admin/rooms/<int:rid>/delete", methods=["POST"])
@login_required("admin")
def admin_room_delete(rid):
    r = query(ROOMS_SQL + " WHERE r.id=?", (rid,), one=True) or abort(404)
    if r["occupied"]:
        flash("Vacate all students from this room before deleting it.", "error")
    else:
        execute("DELETE FROM rooms WHERE id=?", (rid,))
        flash(f"Room {r['room_no']} deleted.", "success")
    return redirect(url_for("admin_rooms"))


# ---- allocation ----

@app.route("/admin/allocations", methods=["GET", "POST"])
@login_required("admin")
def admin_allocations():
    if request.method == "POST":
        sid, rid = clean("student_id", 10), clean("room_id", 10)
        s = query("SELECT * FROM students WHERE id=?", (sid,), one=True) if sid.isdigit() else None
        r = query(ROOMS_SQL + " WHERE r.id=?", (rid,), one=True) if rid.isdigit() else None
        if not s or not r:
            flash("Choose both a student and a room.", "error")
        elif r["status"] != "Active":
            flash(f"Room {r['room_no']} is under maintenance.", "error")
        elif s["room_id"] == r["id"]:
            flash("That student is already in this room.", "error")
        elif r["occupied"] >= r["capacity"]:
            flash(f"Room {r['room_no']} is full.", "error")
        else:
            execute("UPDATE students SET room_id=?, allocated_on=date('now') WHERE id=?", (r["id"], s["id"]))
            flash(f"{s['full_name']} allocated to room {r['room_no']}.", "success")
            return redirect(url_for("admin_allocations"))
    students = query("SELECT s.id, s.full_name, s.student_id, s.room_id, r.room_no FROM students s "
                     "LEFT JOIN rooms r ON r.id=s.room_id ORDER BY (s.room_id IS NOT NULL), s.full_name")
    rooms = query(ROOMS_SQL + " WHERE r.status='Active' ORDER BY r.block, r.room_no")
    allocated = query("SELECT s.id, s.full_name, s.student_id, s.allocated_on, r.room_no, r.block FROM students s "
                      "JOIN rooms r ON r.id=s.room_id ORDER BY r.block, r.room_no, s.full_name")
    return render_template("admin/allocations.html", students=students, rooms=rooms, allocated=allocated)


@app.route("/admin/allocations/<int:sid>/vacate", methods=["POST"])
@login_required("admin")
def admin_vacate(sid):
    s = query("SELECT full_name FROM students WHERE id=?", (sid,), one=True) or abort(404)
    execute("UPDATE students SET room_id=NULL, allocated_on=NULL WHERE id=?", (sid,))
    flash(f"{s['full_name']} has been vacated from their room.", "success")
    return redirect(url_for("admin_allocations"))


# ---- fees ----

@app.route("/admin/fees", methods=["GET", "POST"])
@login_required("admin")
def admin_fees():
    if request.method == "POST":
        target, desc, due = clean("student_id", 10), clean("description", 100), clean("due_date", 10)
        errs = []
        try:
            amount = float(clean("amount", 12))
            if amount <= 0:
                raise ValueError
        except ValueError:
            amount = 0
            errs.append("Amount must be greater than zero.")
        if len(desc) < 3:
            errs.append("Add a description, e.g. 'Hostel fee - March 2026'.")
        if not parse_date(due):
            errs.append("Choose a valid due date.")
        if target != "all" and not (target.isdigit() and query("SELECT 1 FROM students WHERE id=?", (target,), one=True)):
            errs.append("Choose a student.")
        if errs:
            flash_all(errs)
        else:
            ids = [r["id"] for r in query("SELECT id FROM students WHERE room_id IS NOT NULL")] \
                if target == "all" else [int(target)]
            if not ids:
                flash("No students with allocated rooms to bill.", "error")
            else:
                db = get_db()
                db.executemany("INSERT INTO fees (student_id, description, amount, due_date) VALUES (?,?,?,?)",
                               [(i, desc, amount, due) for i in ids])
                db.commit()
                flash(f"Fee added for {len(ids)} student(s).", "success")
                return redirect(url_for("admin_fees"))
    flt = request.args.get("status", "")
    sql = ("SELECT f.*, " + FEE_STATUS + " AS status, s.full_name, s.student_id AS roll FROM fees f "
           "JOIN students s ON s.id=f.student_id")
    if flt in ("Paid", "Pending", "Overdue"):
        sql += " WHERE " + FEE_STATUS + "=?"
        fees = query(sql + " ORDER BY f.due_date DESC, f.id DESC", (flt,))
    else:
        fees = query(sql + " ORDER BY f.due_date DESC, f.id DESC")
    students = query("SELECT id, full_name, student_id FROM students ORDER BY full_name")
    totals = query("SELECT COALESCE(SUM(CASE WHEN paid_on IS NOT NULL THEN amount END),0) paid,"
                   " COALESCE(SUM(CASE WHEN paid_on IS NULL THEN amount END),0) due FROM fees", one=True)
    return render_template("admin/fees.html", fees=fees, students=students, totals=totals, flt=flt)


@app.route("/admin/fees/<int:fid>/pay", methods=["POST"])
@login_required("admin")
def admin_fee_pay(fid):
    method = clean("payment_method", 20)
    if method not in PAY_METHODS:
        method = "Cash"
    query("SELECT 1 FROM fees WHERE id=?", (fid,), one=True) or abort(404)
    execute("UPDATE fees SET paid_on=date('now'), payment_method=? WHERE id=?", (method, fid))
    flash("Payment recorded.", "success")
    return redirect(request.referrer or url_for("admin_fees"))


@app.route("/admin/fees/<int:fid>/delete", methods=["POST"])
@login_required("admin")
def admin_fee_delete(fid):
    execute("DELETE FROM fees WHERE id=?", (fid,))
    flash("Fee record deleted.", "success")
    return redirect(url_for("admin_fees"))


# ---- complaints ----

@app.route("/admin/complaints")
@login_required("admin")
def admin_complaints():
    flt = request.args.get("status", "")
    sql = ("SELECT c.*, s.full_name, s.student_id AS roll, r.room_no FROM complaints c "
           "JOIN students s ON s.id=c.student_id LEFT JOIN rooms r ON r.id=s.room_id")
    if flt in STATUSES:
        rows = query(sql + " WHERE c.status=? ORDER BY c.created_at DESC, c.id DESC", (flt,))
    else:
        rows = query(sql + " ORDER BY (c.status IN ('Resolved','Rejected')), c.created_at DESC, c.id DESC")
    return render_template("admin/complaints.html", complaints=rows, flt=flt)


@app.route("/admin/complaints/<int:cid>/update", methods=["POST"])
@login_required("admin")
def admin_complaint_update(cid):
    status, resp = clean("status", 20), clean("admin_response", 1000)
    if status not in STATUSES:
        flash("Choose a valid status.", "error")
    else:
        query("SELECT 1 FROM complaints WHERE id=?", (cid,), one=True) or abort(404)
        execute("UPDATE complaints SET status=?, admin_response=?, updated_at=datetime('now') WHERE id=?",
                (status, resp, cid))
        flash(f"Complaint #{cid} marked {status}.", "success")
    return redirect(url_for("admin_complaints", status=request.args.get("status", "")))


# ---- visitors ----

@app.route("/admin/visitors", methods=["GET", "POST"])
@login_required("admin")
def admin_visitors():
    if request.method == "POST":
        sid, name, phone = clean("student_id", 10), clean("visitor_name", 80), clean("visitor_phone", 15)
        rel, purpose = clean("relation", 20), clean("purpose", 200)
        errs = []
        if not (sid.isdigit() and query("SELECT 1 FROM students WHERE id=?", (sid,), one=True)):
            errs.append("Choose the student being visited.")
        if len(name) < 2:
            errs.append("Visitor name is required.")
        if not PHONE_RE.match(phone):
            errs.append("Visitor phone must be 10-13 digits.")
        if rel not in RELATIONS:
            errs.append("Choose the visitor's relation.")
        if len(purpose) < 3:
            errs.append("Add the purpose of the visit.")
        if errs:
            flash_all(errs)
        else:
            execute("INSERT INTO visitors (student_id, visitor_name, visitor_phone, relation, purpose)"
                    " VALUES (?,?,?,?,?)", (sid, name, phone, rel, purpose))
            flash(f"{name} checked in.", "success")
            return redirect(url_for("admin_visitors"))
    inside_only = request.args.get("inside") == "1"
    sql = ("SELECT v.*, s.full_name, s.student_id AS roll FROM visitors v JOIN students s ON s.id=v.student_id")
    if inside_only:
        sql += " WHERE v.time_out IS NULL"
    visitors = query(sql + " ORDER BY v.time_in DESC, v.id DESC LIMIT 200")
    students = query("SELECT id, full_name, student_id FROM students ORDER BY full_name")
    return render_template("admin/visitors.html", visitors=visitors, students=students, inside_only=inside_only)


@app.route("/admin/visitors/<int:vid>/checkout", methods=["POST"])
@login_required("admin")
def admin_visitor_checkout(vid):
    query("SELECT 1 FROM visitors WHERE id=?", (vid,), one=True) or abort(404)
    execute("UPDATE visitors SET time_out=datetime('now','localtime') WHERE id=? AND time_out IS NULL", (vid,))
    flash("Visitor checked out.", "success")
    return redirect(request.referrer or url_for("admin_visitors"))


# ---- announcements ----

@app.route("/admin/announcements", methods=["GET", "POST"])
@login_required("admin")
def admin_announcements():
    if request.method == "POST":
        title, body, pr = clean("title", 120), clean("body", 2000), clean("priority", 12)
        errs = []
        if len(title) < 3:
            errs.append("Title must be at least 3 characters.")
        if len(body) < 5:
            errs.append("Write the announcement text.")
        if pr not in PRIORITIES:
            errs.append("Choose a valid priority.")
        if errs:
            flash_all(errs)
        else:
            execute("INSERT INTO announcements (title, body, priority) VALUES (?,?,?)", (title, body, pr))
            flash("Announcement published.", "success")
            return redirect(url_for("admin_announcements"))
    rows = query("SELECT * FROM announcements ORDER BY created_at DESC, id DESC")
    return render_template("admin/announcements.html", notices=rows)


@app.route("/admin/announcements/<int:aid>/delete", methods=["POST"])
@login_required("admin")
def admin_announcement_delete(aid):
    execute("DELETE FROM announcements WHERE id=?", (aid,))
    flash("Announcement deleted.", "success")
    return redirect(url_for("admin_announcements"))


# --------------------------------------------------------------------------
# Student
# --------------------------------------------------------------------------

def current_student():
    s = query("SELECT s.*, r.room_no, r.block, r.floor, r.room_type, r.monthly_rent FROM students s "
              "LEFT JOIN rooms r ON r.id=s.room_id WHERE s.id=?", (session["uid"],), one=True)
    if not s:
        session.clear()
        abort(401)
    return s


@app.route("/student")
@login_required("student")
def student_dashboard():
    s = current_student()
    roommates = query("SELECT full_name, course FROM students WHERE room_id=? AND id!=?",
                      (s["room_id"], s["id"])) if s["room_id"] else []
    fees = query("SELECT f.*, " + FEE_STATUS + " AS status FROM fees f WHERE student_id=? "
                 "ORDER BY f.due_date DESC LIMIT 4", (s["id"],))
    due = query("SELECT COALESCE(SUM(amount),0) t FROM fees WHERE student_id=? AND paid_on IS NULL",
                (s["id"],), one=True)["t"]
    complaints = query("SELECT * FROM complaints WHERE student_id=? ORDER BY created_at DESC, id DESC LIMIT 3",
                       (s["id"],))
    notices = query("SELECT * FROM announcements ORDER BY created_at DESC, id DESC LIMIT 4")
    return render_template("student/dashboard.html", s=s, roommates=roommates, fees=fees, due=due,
                           complaints=complaints, notices=notices)


@app.route("/student/complaints", methods=["GET", "POST"])
@login_required("student")
def student_complaints():
    f = {}
    if request.method == "POST":
        f = {"category": clean("category", 30), "subject": clean("subject", 120),
             "description": clean("description", 2000)}
        errs = []
        if f["category"] not in CATEGORIES:
            errs.append("Choose a category.")
        if len(f["subject"]) < 5:
            errs.append("Subject must be at least 5 characters.")
        if len(f["description"]) < 15:
            errs.append("Describe the problem in at least 15 characters so we can help.")
        if errs:
            flash_all(errs)
        else:
            cid = execute("INSERT INTO complaints (student_id, category, subject, description) VALUES (?,?,?,?)",
                          (session["uid"], f["category"], f["subject"], f["description"]))
            flash(f"Complaint #{cid} submitted. You can track it below.", "success")
            return redirect(url_for("student_complaints"))
    rows = query("SELECT * FROM complaints WHERE student_id=? ORDER BY created_at DESC, id DESC", (session["uid"],))
    return render_template("student/complaints.html", complaints=rows, f=f)


@app.route("/student/fees")
@login_required("student")
def student_fees():
    fees = query("SELECT f.*, " + FEE_STATUS + " AS status FROM fees f WHERE student_id=? "
                 "ORDER BY f.due_date DESC", (session["uid"],))
    paid = sum(f["amount"] for f in fees if f["status"] == "Paid")
    due = sum(f["amount"] for f in fees if f["status"] != "Paid")
    return render_template("student/fees.html", fees=fees, paid=paid, due=due)


@app.route("/student/announcements")
@login_required("student")
def student_announcements():
    rows = query("SELECT * FROM announcements ORDER BY created_at DESC, id DESC")
    return render_template("student/announcements.html", notices=rows)


@app.route("/student/profile", methods=["GET", "POST"])
@login_required("student")
def student_profile():
    s = current_student()
    if request.method == "POST":
        phone, gname, gphone = clean("phone", 15), clean("guardian_name"), clean("guardian_phone", 15)
        errs = []
        if not PHONE_RE.match(phone):
            errs.append("Phone must be 10-13 digits.")
        if gphone and not PHONE_RE.match(gphone):
            errs.append("Guardian phone must be 10-13 digits.")
        newpw = request.form.get("new_password", "")
        if newpw:
            if not check_password_hash(s["password_hash"], request.form.get("current_password", "")):
                errs.append("Current password is incorrect.")
            errs += password_errors(newpw)
        if errs:
            flash_all(errs)
        else:
            execute("UPDATE students SET phone=?, guardian_name=?, guardian_phone=?, password_hash=? WHERE id=?",
                    (phone, gname, gphone, generate_password_hash(newpw) if newpw else s["password_hash"], s["id"]))
            flash("Profile updated.", "success")
            return redirect(url_for("student_profile"))
    return render_template("student/profile.html", s=s)


# --------------------------------------------------------------------------
# Errors & CLI
# --------------------------------------------------------------------------

@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(404)
@app.errorhandler(413)
def http_error(e):
    return render_template("error.html", e=e), e.code


if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
