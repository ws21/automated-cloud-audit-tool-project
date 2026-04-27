from flask import Blueprint, render_template, redirect, session, request, flash
from app.models.database import get_db_connection

admin_bp = Blueprint("admin", __name__)


# =========================
# ADMIN DASHBOARD
# =========================
@admin_bp.route("/admin/dashboard")
def admin_dashboard():

    if not session.get("user_id") or session.get("role") != "admin":
        return redirect("/login")

    conn = get_db_connection()

    total_users = conn.execute(
        "SELECT COUNT(*) as count FROM users"
    ).fetchone()["count"]

    total_audits = conn.execute(
        "SELECT COUNT(*) as count FROM audit_history"
    ).fetchone()["count"]

    total_feedback = conn.execute(
        "SELECT COUNT(*) as count FROM feedback"
    ).fetchone()["count"]

    conn.close()

    return render_template(
        "admin/admin_dashboard.html",
        total_users=total_users,
        total_audits=total_audits,
        total_feedback=total_feedback
    )


# =========================
# VIEW USERS
# =========================
@admin_bp.route("/admin/users")
def view_users():

    if not session.get("user_id") or session.get("role") != "admin":
        return redirect("/login")

    conn = get_db_connection()

    users = conn.execute(
        "SELECT id,email,role,created_at FROM users ORDER BY created_at DESC"
    ).fetchall()

    conn.close()

    return render_template(
        "admin/admin_users.html",
        users=users
    )


# =========================
# DELETE USER
# =========================
@admin_bp.route("/admin/delete-user/<int:user_id>", methods=["POST"])
def delete_user(user_id):

    if not session.get("user_id") or session.get("role") != "admin":
        return redirect("/login")

    # Prevent admin from deleting himself
    if user_id == session["user_id"]:
        flash("You cannot delete your own admin account.")
        return redirect("/admin/users")

    conn = get_db_connection()

    conn.execute(
        "DELETE FROM users WHERE id=?",
        (user_id,)
    )

    conn.commit()
    conn.close()

    flash("User deleted successfully")

    return redirect("/admin/users")


# =========================
# VIEW AUDITS
# =========================
@admin_bp.route("/admin/audits")
def view_audits():

    if not session.get("user_id") or session.get("role") != "admin":
        return redirect("/login")

    conn = get_db_connection()

    audits = conn.execute("""
        SELECT 
            audit_history.id,
            users.email,
            audit_history.region,
            audit_history.created_at
        FROM audit_history
        JOIN users
        ON audit_history.user_id = users.id
        ORDER BY audit_history.created_at DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin/admin_audits.html",
        audits=audits
    )


# =========================
# DELETE AUDIT
# =========================
@admin_bp.route("/admin/delete-audit/<int:audit_id>", methods=["POST"])
def delete_audit(audit_id):

    conn = get_db_connection()

    conn.execute(
        "DELETE FROM audit_history WHERE id=?",
        (audit_id,)
    )

    conn.commit()
    conn.close()

    flash("Audit deleted")

    return redirect("/admin/audits")


# =========================
# VIEW FEEDBACK
# =========================
@admin_bp.route("/admin/feedback")
def manage_feedback():

    if not session.get("user_id") or session.get("role") != "admin":
        return redirect("/login")

    conn = get_db_connection()

    feedbacks = conn.execute("""
        SELECT 
            feedback.id,
            users.email,
            feedback.message,
            feedback.reply,
            feedback.created_at
        FROM feedback
        JOIN users
        ON feedback.user_id = users.id
        ORDER BY feedback.created_at DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin/admin_feedback.html",
        feedbacks=feedbacks
    )


# =========================
# DELETE FEEDBACK
# =========================
@admin_bp.route("/admin/delete-feedback/<int:feedback_id>", methods=["POST"])
def delete_feedback(feedback_id):

    conn = get_db_connection()

    conn.execute(
        "DELETE FROM feedback WHERE id=?",
        (feedback_id,)
    )

    conn.commit()
    conn.close()

    flash("Feedback deleted")

    return redirect("/admin/feedback")


# =========================
# REPLY FEEDBACK
# =========================
@admin_bp.route("/admin/reply-feedback/<int:feedback_id>", methods=["POST"])
def reply_feedback(feedback_id):

    reply = request.form.get("reply")

    conn = get_db_connection()

    conn.execute(
        "UPDATE feedback SET reply=? WHERE id=?",
        (reply, feedback_id)
    )

    conn.commit()
    conn.close()

    flash("Reply sent successfully")

    return redirect("/admin/feedback")