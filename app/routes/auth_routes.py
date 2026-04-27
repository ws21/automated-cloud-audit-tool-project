from flask import Blueprint, render_template, request, redirect, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from app.models.database import get_db_connection
from app.utils.security import generate_totp_secret, verify_totp_code
from app.utils.emailer import send_email_otp
import pyotp
import qrcode
import io
import base64
import random
from sqlite3 import IntegrityError


auth_bp = Blueprint("auth", __name__)


# =========================
# LOGIN
# =========================
@auth_bp.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    email = request.form.get("email")
    password = request.form.get("password")

    conn = get_db_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE email=?",
        (email,)
    ).fetchone()

    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        flash("Invalid credentials")
        return redirect("/login")

    # store login session temporarily
    session["login_user_id"] = user["id"]

    return render_template("login_totp.html")


# =========================
# VERIFY LOGIN TOTP
# =========================
@auth_bp.route("/verify-login-totp", methods=["POST"])
def verify_login_totp():

    if "login_user_id" not in session:
        return redirect("/login")

    otp = request.form.get("otp")

    conn = get_db_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE id=?",
        (session["login_user_id"],)
    ).fetchone()

    conn.close()

    if not verify_totp_code(user["totp_secret"], otp):
        flash("Invalid OTP")
        return render_template("login_totp.html")

    # login success
    session["user_id"] = user["id"]
    session["email"] = user["email"]
    session["role"] = user["role"]

    session.pop("login_user_id")

    if user["role"] == "admin":
        return redirect("/admin/dashboard")

    return redirect("/dashboard")


# =========================
# SIGNUP
# =========================

@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "GET":
        return render_template("signup.html")

    email = request.form.get("email")
    password = request.form.get("password")

    password_hash = generate_password_hash(password)

    totp_secret = generate_totp_secret()

    conn = get_db_connection()

    try:
        cursor = conn.execute(
            """
            INSERT INTO users (email,password_hash,totp_secret,role)
            VALUES (?,?,?,?)
            """,
            (email, password_hash, totp_secret, "user")
        )

        conn.commit()
        user_id = cursor.lastrowid

    except IntegrityError:
        conn.close()
        flash("Email already exists")
        return redirect("/signup")

    except Exception as e:
        conn.close()
        print("SIGNUP ERROR:", e)   # see real error in terminal
        flash("Signup failed. Please try again.")
        return redirect("/signup")

    conn.close()

    # generate OTP
    otp = str(random.randint(100000, 999999))

    session["email_otp"] = otp
    session["temp_user_id"] = user_id

    send_email_otp(email, otp)

    return redirect("/enter-otp")

# =========================
# ENTER EMAIL OTP PAGE
# =========================
@auth_bp.route("/enter-otp")
def enter_otp():

    if "temp_user_id" not in session:
        return redirect("/login")

    return render_template("enter_otp.html")


# =========================
# VERIFY EMAIL OTP
# =========================
@auth_bp.route("/verify-email-otp", methods=["POST"])
def verify_email_otp():

    if "temp_user_id" not in session:
        return redirect("/login")

    entered_otp = request.form.get("otp")
    stored_otp = session.get("email_otp")

    if entered_otp != stored_otp:
        flash("Invalid OTP")
        return redirect("/enter-otp")

    flash("Email verified successfully")

    # IMPORTANT → go to TOTP setup
    return redirect("/setup-totp")


# =========================
# SETUP TOTP PAGE
# =========================
@auth_bp.route("/setup-totp", methods=["GET", "POST"])
def setup_totp():

    if "temp_user_id" not in session:
        return redirect("/login")

    conn = get_db_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE id=?",
        (session["temp_user_id"],)
    ).fetchone()

    if request.method == "POST":

        otp = request.form.get("otp")

        if not verify_totp_code(user["totp_secret"], otp):
            flash("Invalid OTP")
            return redirect("/setup-totp")

        conn.close()

        # clear signup session
        session.pop("temp_user_id")
        session.pop("email_otp")

        flash("Account created successfully. Please login.")

        return redirect("/login")

    conn.close()

    totp = pyotp.TOTP(user["totp_secret"])

    uri = totp.provisioning_uri(
        user["email"],
        issuer_name="Cloud Security Audit Tool"
    )

    img = qrcode.make(uri)

    buffer = io.BytesIO()

    img.save(buffer, format="PNG")

    qr_code = base64.b64encode(buffer.getvalue()).decode()

    return render_template("setup_totp.html", qr_code=qr_code)


# =========================
# LOGOUT
# =========================
@auth_bp.route("/logout")
def logout():

    session.clear()

    return redirect("/login")