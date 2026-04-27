from flask import Blueprint, render_template, redirect, session, request, flash
from app.models.database import get_db_connection

user_bp = Blueprint("user", __name__)


# =========================
# USER DASHBOARD
# =========================
@user_bp.route("/dashboard")
def dashboard():

    if not session.get("user_id"):
        return redirect("/login")

    if session.get("role") == "admin":
        return redirect("/admin/dashboard")

    return render_template("dashboard.html")


# =========================
# RUN AUDIT PAGE
# =========================
@user_bp.route("/audit")
def audit():

    if not session.get("user_id"):
        return redirect("/login")

    return render_template("audit.html")


# =========================
# AUDIT HISTORY
# =========================
@user_bp.route("/audit-history")
def audit_history():

    if not session.get("user_id"):
        return redirect("/login")

    conn = get_db_connection()

    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, region, result, created_at
        FROM audit_history
        WHERE user_id=?
        ORDER BY created_at DESC
        """,
        (session["user_id"],)
    )

    audits = cursor.fetchall()

    conn.close()

    return render_template(
        "audit_history.html",
        audits=audits
    )

# =========================
# AWS PERMISSIONS GUIDE
# =========================
@user_bp.route("/aws-permissions")
def aws_permissions():

    if not session.get("user_id"):
        return redirect("/login")

    return render_template("aws_permissions.html")


# =========================
# FEEDBACK PAGE
# =========================
@user_bp.route("/feedback", methods=["GET", "POST"])
def feedback():

    if not session.get("user_id"):
        return redirect("/login")

    if request.method == "GET":
        return render_template("feedback.html")

    message = request.form.get("message")

    if not message:
        flash("Feedback cannot be empty")
        return redirect("/feedback")

    conn = get_db_connection()

    conn.execute(
        """
        INSERT INTO feedback (user_id, message)
        VALUES (?, ?)
        """,
        (session["user_id"], message)
    )

    conn.commit()
    conn.close()

    flash("Feedback submitted successfully")

    return redirect("/dashboard")