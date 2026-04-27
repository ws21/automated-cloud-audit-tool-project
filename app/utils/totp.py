import pyotp
import qrcode
import base64
from io import BytesIO


def generate_totp_secret():
    return pyotp.random_base32()


def generate_totp_uri(email, secret):
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name="Cloud Security Audit Tool")


def generate_qr_base64(uri):

    img = qrcode.make(uri)

    buffer = BytesIO()
    img.save(buffer, format="PNG")

    return base64.b64encode(buffer.getvalue()).decode()