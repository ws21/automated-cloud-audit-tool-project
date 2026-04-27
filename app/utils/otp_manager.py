import random
import time


OTP_EXPIRY_SECONDS = 300
MAX_ATTEMPTS = 5


def generate_otp():
    return str(random.randint(100000, 999999))


def create_otp_session(session, otp):

    session["email_otp"] = otp
    session["otp_expiry"] = time.time() + OTP_EXPIRY_SECONDS
    session["otp_attempts"] = 0


def verify_otp(session, user_input):

    if "email_otp" not in session:
        return False, "OTP session expired"

    if time.time() > session["otp_expiry"]:
        session.clear()
        return False, "OTP expired"

    if session["otp_attempts"] >= MAX_ATTEMPTS:
        session.clear()
        return False, "Too many attempts"

    if user_input != session["email_otp"]:
        session["otp_attempts"] += 1
        return False, "Invalid OTP"

    return True, "OTP verified"