"""
HandoverHub - Internal Incident & Handover Tracking Tool
--------------------------------------------------------
A lightweight Flask + SQLite web app for:
- Logging incidents (severity/category/details)
- Recording shift handovers
- Filtering + dashboard counts
- CSV export
- Role-based access control (admin vs staff)
- Application-level audit logging (who did what, when)
"""

from __future__ import annotations

import csv
import io
import sqlite3
from datetime import datetime
from functools import wraps
from typing import Callable, Dict, List, Optional

from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


# -----------------------------
# App configuration
# -----------------------------
app = Flask(__name__)
app.secret_key = "handoverhub-secret-key"  # For a real app, load from env

DB_NAME = "handoverhub.db"

# Demo users (hashed passwords)
USERS = {
    "admin": {"password": generate_password_hash("admin123"), "role": "admin"},
    "staff": {"password": generate_password_hash("staff123"), "role": "staff"},
}


# -----------------------------
# Database helpers
# -----------------------------
def get_db_connection() -> sqlite3.Connection:
    """
    Open a SQLite connection and return rows as dict-like objects (sqlite3.Row).
    """
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """
    Initialise database schema (idempotent).
    This runs on startup; it creates tables if they don't exist.
    """
    conn = get_db_connection()
    cur = conn.cursor()

    # Incidents table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    # Handovers table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS handovers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            shift TEXT NOT NULL,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    # Audit log table (application-level logging)
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user TEXT NOT NULL,
            action TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
        """
    )

    conn.commit()
    conn.close()


def log_action(action: str) -> None:
    """
    Record a user action to the audit_log table.
    This is separate from Flask's HTTP access logs.
    """
    username = session.get("user")
    if not username:
        return

    conn = get_db_connection()
    conn.execute(
        "INSERT INTO audit_log (user, action, timestamp) VALUES (?, ?, ?)",
        (username, action, datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


# -----------------------------
# Auth / RBAC decorators
# -----------------------------
def login_required(fn: Callable) -> Callable:
    """
    Require a user session before allowing access to a route.
    """
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable) -> Callable:
    """
    Require admin role for sensitive actions (create/export).
    """
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("dashboard"))
        return fn(*args, **kwargs)

    return wrapper


# -----------------------------
# Authentication routes
# -----------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Simple demo login using in-memory user store.
    Stores username + role in Flask session.
    """
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        user = USERS.get(username)

        # Verify using password hash (not plain-text comparison)
        if user and check_password_hash(user["password"], password):
            session["user"] = username
            session["role"] = user["role"]

            log_action("Logged in")
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    """
    Clear the session and return to login.
    """
    # Log before clearing session (so we still know who logged out)
    log_action("Logged out")
    session.clear()

    flash("Logged out.", "success")
    return redirect(url_for("login"))


# -----------------------------
# Dashboard (view-only for staff)
# -----------------------------
@app.route("/")
@login_required
def dashboard():
    """
    Dashboard:
    - Shows incidents + handovers
    - Supports severity/category filtering
    - Shows severity counts
    - Shows audit log (admin only)
    """
    severity_filter = request.args.get("severity") or ""
    category_filter = request.args.get("category") or ""

    conn = get_db_connection()

    # Build filterable incident query safely (parameterised)
    query = "SELECT * FROM incidents WHERE 1=1"
    params: List[str] = []

    if severity_filter:
        query += " AND severity = ?"
        params.append(severity_filter)

    if category_filter:
        query += " AND category = ?"
        params.append(category_filter)

    query += " ORDER BY id DESC"
    incidents = conn.execute(query, params).fetchall()

    handovers = conn.execute(
        "SELECT * FROM handovers ORDER BY id DESC LIMIT 10"
    ).fetchall()

    # Severity counts for pills/badges
    counts_rows = conn.execute(
        """
        SELECT severity, COUNT(*) as count
        FROM incidents
        GROUP BY severity
        """
    ).fetchall()
    counts = {row["severity"]: row["count"] for row in counts_rows}

    # Category dropdown options
    categories_rows = conn.execute(
        "SELECT DISTINCT category FROM incidents ORDER BY category"
    ).fetchall()
    categories = [row["category"] for row in categories_rows]

    # Admin-only: show recent audit activity
    audit_logs = []
    if session.get("role") == "admin":
        audit_logs = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 5"
        ).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        incidents=incidents,
        handovers=handovers,
        severity_filter=severity_filter,
        category_filter=category_filter,
        counts=counts,
        categories=categories,
        audit_logs=audit_logs,
    )


# -----------------------------
# Incidents (admin-only)
# -----------------------------
@app.route("/incidents/new", methods=["GET", "POST"])
@admin_required
def new_incident():
    """
    Create a new incident (admin only).
    """
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        severity = request.form.get("severity", "").strip()
        category = request.form.get("category", "").strip()
        details = request.form.get("details", "").strip()

        if not title or not severity or not category or not details:
            return "All fields are required.", 400

        conn = get_db_connection()
        conn.execute(
            """
            INSERT INTO incidents (title, severity, category, details, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (title, severity, category, details, datetime.now().isoformat(timespec="seconds")),
        )
        conn.commit()
        conn.close()

        log_action("Created incident")
        flash("Incident saved successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("new_incident.html")


@app.route("/incidents/export")
@admin_required
def export_incidents():
    """
    Export all incidents to CSV (admin only).
    """
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, title, severity, category, details, created_at FROM incidents ORDER BY id DESC"
    ).fetchall()
    conn.close()

    log_action("Exported incidents CSV")

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Title", "Severity", "Category", "Details", "Created At"])

    for r in rows:
        writer.writerow([r["id"], r["title"], r["severity"], r["category"], r["details"], r["created_at"]])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=incidents.csv"},
    )


# -----------------------------
# Handovers (admin-only)
# -----------------------------
@app.route("/handovers/new", methods=["GET", "POST"])
@admin_required
def new_handover():
    """
    Create a new handover note (admin only).
    """
    if request.method == "POST":
        shift = request.form.get("shift", "").strip()
        note = request.form.get("note", "").strip()

        if not shift or not note:
            return "All fields are required.", 400

        conn = get_db_connection()
        conn.execute(
            "INSERT INTO handovers (shift, note, created_at) VALUES (?, ?, ?)",
            (shift, note, datetime.now().isoformat(timespec="seconds")),
        )
        conn.commit()
        conn.close()

        log_action("Created handover")
        flash("Handover note saved successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("new_handover.html")


# -----------------------------
# Entry point
# -----------------------------
if __name__ == "__main__":
    init_db()
    app.run(debug=True)
