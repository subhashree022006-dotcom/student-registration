import csv
import io
import os
import re
import secrets
import sqlite3
import time
from functools import wraps

from flask import (Flask, Response, abort, flash, redirect, render_template,
                   request, session, url_for)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-me")
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
ADMIN_KEY = os.environ.get("ADMIN_KEY", "admin123")
DB = "students.db"

# Edit this list to your own colleges. "Other" is added automatically.
COLLEGES = [
    "Anna University",
    "SRM Institute of Science and Technology",
    "VIT Vellore",
    "SASTRA University",
    "PSG College of Technology",
]

attempts = {}


def rate_limited(key, limit=5, window=600):
    now = time.time()
    recent = [t for t in attempts.get(key, []) if now - t < window]
    recent.append(now)
    attempts[key] = recent
    return len(recent) > limit


def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL,
                college TEXT NOT NULL,
                branch TEXT NOT NULL,
                year INTEGER NOT NULL,
                consent INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cols = [r["name"] for r in db.execute("PRAGMA table_info(students)")]
        if "consent" not in cols:
            db.execute("ALTER TABLE students ADD COLUMN consent INTEGER DEFAULT 0")


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def check_csrf():
    sent = request.form.get("csrf_token", "").encode()
    expected = session.get("csrf", "").encode()
    if not expected or not secrets.compare_digest(sent, expected):
        abort(400)


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapped


def safe_cell(value):
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@app.route("/", methods=["GET", "POST"])
def register():
    data = {}
    if request.method == "POST":
        check_csrf()

        if request.form.get("website"):
            flash("Registration successful!", "ok")
            return redirect(url_for("register"))

        fields = ["name", "email", "phone", "college", "other_college", "branch", "year"]
        data = {k: request.form.get(k, "").strip() for k in fields}
        consent = request.form.get("consent") == "on"
        if consent:
            data["consent"] = "on"

        if rate_limited(request.remote_addr or "unknown"):
            flash("Too many attempts. Please try again in a few minutes.", "err")
            return render_template("form.html", data=data, colleges=COLLEGES), 429

        college = data["other_college"] if data["college"] == "Other" else data["college"]
        errors = []

        if not all([data["name"], data["email"], data["phone"], college, data["branch"], data["year"]]):
            errors.append("All fields are required.")
        if any(len(v) > 100 for v in data.values()):
            errors.append("Each field must be under 100 characters.")
        if data["email"] and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", data["email"]):
            errors.append("Enter a valid email address.")
        if data["phone"] and not re.match(r"^[6-9]\d{9}$", data["phone"]):
            errors.append("Enter a valid 10-digit mobile number.")
        if data["year"] and data["year"] not in {"1", "2", "3", "4"}:
            errors.append("Select a valid year.")
        if data["college"] and data["college"] != "Other" and data["college"] not in COLLEGES:
            errors.append("Select a valid college.")
        if not consent:
            errors.append("Please accept the consent checkbox.")

        if errors:
            for e in errors:
                flash(e, "err")
        else:
            try:
                with get_db() as db:
                    db.execute(
                        "INSERT INTO students (name, email, phone, college, branch, year, consent) VALUES (?,?,?,?,?,?,1)",
                        (data["name"], data["email"].lower(), data["phone"],
                         college, data["branch"], int(data["year"])),
                    )
                flash("Registration successful!", "ok")
                return redirect(url_for("register"))
            except sqlite3.IntegrityError:
                flash("This email is already registered.", "err")

    return render_template("form.html", data=data, colleges=COLLEGES)


@app.route("/admin", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        check_csrf()
        if rate_limited("login:" + (request.remote_addr or "unknown"), limit=10):
            flash("Too many attempts. Try again later.", "err")
        elif secrets.compare_digest(request.form.get("key", "").encode(), ADMIN_KEY.encode()):
            session["admin"] = True
            return redirect(url_for("students"))
        else:
            flash("Invalid admin key.", "err")
    return render_template("admin_login.html")


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    session.pop("admin", None)
    return redirect(url_for("admin_login"))


@app.route("/students")
@admin_required
def students():
    with get_db() as db:
        rows = db.execute("SELECT * FROM students ORDER BY created_at DESC").fetchall()
    return render_template("students.html", students=rows)


@app.route("/students.csv")
@admin_required
def students_csv():
    with get_db() as db:
        rows = db.execute("SELECT * FROM students ORDER BY created_at DESC").fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    cols = ["id", "name", "email", "phone", "college", "branch", "year", "created_at"]
    writer.writerow(cols)
    for r in rows:
        writer.writerow([safe_cell(r[c]) for c in cols])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=students.csv"},
    )


@app.route("/students/<int:sid>/delete", methods=["POST"])
@admin_required
def delete_student(sid):
    check_csrf()
    with get_db() as db:
        db.execute("DELETE FROM students WHERE id = ?", (sid,))
    flash("Entry deleted.", "ok")
    return redirect(url_for("students"))


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")