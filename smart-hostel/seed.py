"""Sample data for demo purposes."""
from datetime import date, timedelta
from werkzeug.security import generate_password_hash

ADMIN_USER, ADMIN_PASS = "admin", "Admin@123"
STUDENT_PASS = "Student@123"


def seed_database(db):
    db.execute("INSERT INTO admins (username, full_name, password_hash) VALUES (?,?,?)",
               (ADMIN_USER, "Hostel Warden", generate_password_hash(ADMIN_PASS)))

    rooms = []
    for block, floors in (("A", 3), ("B", 2), ("C", 2)):
        for fl in range(floors):
            for n in range(1, 4):
                no = f"{block}{fl + 1}0{n}"
                rtype = ("Suite", "Deluxe", "Standard")[n - 1] if block == "A" else ("Standard", "Deluxe")[n % 2]
                cap = {"Suite": 1, "Deluxe": 2, "Standard": 3}[rtype]
                rent = {"Suite": 6500, "Deluxe": 4500, "Standard": 3200}[rtype]
                status = "Maintenance" if no == "C203" else "Active"
                rooms.append((no, block, fl + 1, rtype, cap, rent, status))
    db.executemany("INSERT INTO rooms (room_no, block, floor, room_type, capacity, monthly_rent, status)"
                   " VALUES (?,?,?,?,?,?,?)", rooms)

    pw = generate_password_hash(STUDENT_PASS)
    students = [
        ("HST001", "Arjun Kumar", "arjun@example.com", "9876543210", "B.Tech CSE", 2, "Ramesh Kumar", "9876500001", "A101"),
        ("HST002", "Priya Sharma", "priya@example.com", "9876543211", "B.Sc Physics", 1, "Anita Sharma", "9876500002", "B101"),
        ("HST003", "Rahul Verma", "rahul@example.com", "9876543212", "B.Tech ECE", 3, "Suresh Verma", "9876500003", "A102"),
        ("HST004", "Sneha Reddy", "sneha@example.com", "9876543213", "MBA", 1, "Lakshmi Reddy", "9876500004", "A102"),
        ("HST005", "Mohammed Faiz", "faiz@example.com", "9876543214", "B.Com", 2, "Imran Faiz", "9876500005", "A103"),
        ("HST006", "Divya Nair", "divya@example.com", "9876543215", "B.Tech IT", 4, "Gopal Nair", "9876500006", None),
        ("HST007", "Karthik Raj", "karthik@example.com", "9876543216", "M.Sc Maths", 2, "Raj Mohan", "9876500007", "A103"),
        ("HST008", "Ananya Iyer", "ananya@example.com", "9876543217", "BBA", 1, "Meera Iyer", "9876500008", None),
    ]
    today = date.today()
    for sid, name, email, phone, course, yr, g, gp, room in students:
        rid = None
        if room:
            rid = db.execute("SELECT id FROM rooms WHERE room_no=?", (room,)).fetchone()[0]
        db.execute("INSERT INTO students (student_id, full_name, email, phone, course, year, guardian_name,"
                   " guardian_phone, password_hash, room_id, allocated_on) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                   (sid, name, email, phone, course, yr, g, gp, pw, rid,
                    (today - timedelta(days=60)).isoformat() if rid else None))

    def sid(code):
        return db.execute("SELECT id FROM students WHERE student_id=?", (code,)).fetchone()[0]

    # fees: (student, description, amount, due offset days, paid?)
    fees = [("HST001", 6500, -45, "UPI"), ("HST001", 6500, -15, "UPI"), ("HST001", 6500, 15, None),
            ("HST002", 4500, -45, "Cash"), ("HST002", 4500, -15, None), ("HST003", 4500, -45, "Card"),
            ("HST003", 4500, -15, "Card"), ("HST004", 4500, -15, None), ("HST005", 3200, -45, "Cash"),
            ("HST005", 3200, 15, None), ("HST007", 3200, -15, "UPI")]
    for code, amt, off, method in fees:
        due = today + timedelta(days=off)
        db.execute("INSERT INTO fees (student_id, description, amount, due_date, paid_on, payment_method)"
                   " VALUES (?,?,?,?,?,?)",
                   (sid(code), f"Hostel fee - {due.strftime('%B %Y')}", amt, due.isoformat(),
                    (due - timedelta(days=2)).isoformat() if method else None, method))

    complaints = [
        ("HST001", "Electrical", "Ceiling fan making noise", "The fan in room A101 makes a loud rattling noise at night and wobbles at high speed.", "In Progress", "Electrician scheduled for tomorrow morning."),
        ("HST002", "Plumbing", "Tap leaking in bathroom", "The bathroom tap near the window has been dripping continuously for three days.", "Pending", None),
        ("HST003", "Internet", "Wi-Fi very slow on floor 1", "Speeds drop below 1 Mbps in the evening, making online classes impossible.", "Resolved", "Router replaced and bandwidth upgraded."),
        ("HST005", "Cleanliness", "Corridor not cleaned", "The corridor outside A103 has not been cleaned for the past two days.", "Pending", None),
    ]
    for code, cat, subj, desc, st, resp in complaints:
        db.execute("INSERT INTO complaints (student_id, category, subject, description, status, admin_response,"
                   " updated_at) VALUES (?,?,?,?,?,?,?)",
                   (sid(code), cat, subj, desc, st, resp, None if st == "Pending" else "2026-01-01 10:00:00"))

    visitors = [("HST001", "Ramesh Kumar", "9876500001", "Parent", "Weekend visit", False),
                ("HST002", "Anita Sharma", "9876500002", "Parent", "Bringing study material", True),
                ("HST004", "Kavya Reddy", "9812345678", "Sibling", "Birthday visit", True)]
    for code, name, ph, rel, purpose, inside in visitors:
        db.execute("INSERT INTO visitors (student_id, visitor_name, visitor_phone, relation, purpose, time_in, time_out)"
                   " VALUES (?,?,?,?,?, datetime('now','localtime','-3 hours'), "
                   + ("NULL" if inside else "datetime('now','localtime','-1 hours')") + ")",
                   (sid(code), name, ph, rel, purpose))

    notices = [("Mess timings revised", "Breakfast 7:30-9:00, lunch 12:30-2:00, dinner 7:30-9:30 starting Monday.", "Normal"),
               ("Water supply interruption", "Water will be unavailable in Block B on Saturday from 10 AM to 1 PM for tank cleaning.", "Important"),
               ("Fire safety drill", "A mandatory fire drill will be held on Friday at 6 PM. All residents must gather at the main ground.", "Urgent")]
    db.executemany("INSERT INTO announcements (title, body, priority) VALUES (?,?,?)", notices)
    db.commit()
