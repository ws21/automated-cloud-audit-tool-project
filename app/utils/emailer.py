import smtplib
from email.message import EmailMessage
import os


EMAIL_ADDRESS = "youremailid"
EMAIL_PASSWORD = "yourpassword"


def send_email(receiver, subject, body, attachment_path=None):

    msg = EmailMessage()

    msg["Subject"] = subject
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = receiver

    msg.set_content(body)

    if attachment_path:

        with open(attachment_path, "rb") as f:
            file_data = f.read()
            file_name = os.path.basename(attachment_path)

        msg.add_attachment(
            file_data,
            maintype="application",
            subtype="pdf",
            filename=file_name
        )

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
        smtp.send_message(msg)


def send_email_otp(email, otp):

    subject = "Your Email Verification OTP"

    body = f"""
Your OTP for Cloud Security Audit Tool signup is:

{otp}

This code will expire soon.
"""

    send_email(email, subject, body)


def send_report_email(email, pdf_path):

    subject = "Your AWS Security Audit Report"

    body = """
Your AWS Security Audit Report is attached.

Thank you for using our Automated Cloud Security Audit Tool.
"""

    send_email(email, subject, body, pdf_path)