import random,pyotp,qrcode,base64,io
from werkzeug.security import generate_password_hash, check_password_hash


# =========================
# PASSWORD FUNCTIONS
# =========================

def hash_password(password):
    return generate_password_hash(password)


def verify_password(password, password_hash):
    return check_password_hash(password_hash, password)


# =========================
# EMAIL OTP
# =========================

def generate_email_otp():
    return str(random.randint(100000, 999999))


# =========================
# TOTP GENERATION
# =========================

def generate_totp_secret():
    return pyotp.random_base32()


def generate_totp_uri(email, secret):

    totp = pyotp.TOTP(secret)

    uri = totp.provisioning_uri(
        name=email,
        issuer_name="Cloud Security Audit Tool"
    )

    return uri


# =========================
# QR CODE GENERATION
# =========================

def generate_qr_base64(uri):

    qr = qrcode.make(uri)

    buffer = io.BytesIO()

    qr.save(buffer, format="PNG")

    qr_base64 = base64.b64encode(buffer.getvalue()).decode()

    return qr_base64


# =========================
# VERIFY TOTP
# =========================

def verify_totp_code(secret, otp):

    totp = pyotp.TOTP(secret)

    return totp.verify(otp)