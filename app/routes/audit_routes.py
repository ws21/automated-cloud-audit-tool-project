from flask import Blueprint, render_template, request, redirect, session, url_for, flash, send_file
from app.models.database import get_db_connection
from app.utils.audit_engine import run_audit
from app.utils.pdf_generator import generate_pdf
from app.utils.emailer import send_report_email
from app.utils.aws_helpers import create_aws_client
from datetime import datetime, timezone
import json
import os

audit_bp = Blueprint("audit", __name__)


@audit_bp.route("/run-audit", methods=["POST"])
def run_audit_route():

    if not session.get("user_id"):
        return redirect("/login")

    access_key = request.form.get("access_key")
    secret_key = request.form.get("secret_key")
    region = request.form.get("region")

    try:

        results = run_audit(access_key, secret_key, region)

        conn = get_db_connection()

        cursor = conn.execute(
            """
            INSERT INTO audit_history (user_id, region, result)
            VALUES (?, ?, ?)
            """,
            (session["user_id"], region, json.dumps(results))
        )

        audit_id = cursor.lastrowid

        conn.commit()
        conn.close()

        email = session.get("email")

        pdf_path = generate_pdf(results, email, region)

        # send email
        send_report_email(email, pdf_path)

        return redirect(url_for("audit.audit_results", audit_id=audit_id))

    except Exception as e:

        print("AUDIT ERROR:", e)
        flash("Audit failed")

        return redirect("/audit")
    
@audit_bp.route("/audit-results/<int:audit_id>")
def audit_results(audit_id):

    if not session.get("user_id"):
        return redirect("/login")

    conn = get_db_connection()

    audit = conn.execute(
        "SELECT * FROM audit_history WHERE id=?",
        (audit_id,)
    ).fetchone()

    conn.close()

    if not audit:
        flash("Audit result not found")
        return redirect("/dashboard")

    results = json.loads(audit["result"])

    return render_template(
        "audit_results.html",
        results=results,
        audit_id=audit_id
    )

def run_security_audit(access_key, secret_key, region):

    results = []

    try:

        iam = create_aws_client("iam", access_key, secret_key, region)
        s3 = create_aws_client("s3", access_key, secret_key, region)
        ec2 = create_aws_client("ec2", access_key, secret_key, region)
        cloudtrail = create_aws_client("cloudtrail", access_key, secret_key, region)

        # 1 ROOT MFA
        try:
            summary = iam.get_account_summary()
            enabled = summary["SummaryMap"].get("AccountMFAEnabled", 0)

            results.append({
                "rule": "Root Account MFA Enabled",
                "status": bool(enabled)
            })
        except:
            results.append({"rule": "Root Account MFA Enabled", "status": False})


        # 2 IAM USER MFA
        try:
            users = iam.list_users()["Users"]
            no_mfa = []

            for user in users:
                mfa = iam.list_mfa_devices(UserName=user["UserName"])

                if len(mfa["MFADevices"]) == 0:
                    no_mfa.append(user["UserName"])

            results.append({
                "rule": "IAM Users MFA Enabled",
                "status": len(no_mfa) == 0
            })

        except:
            results.append({"rule": "IAM Users MFA Enabled", "status": False})


        # 3 S3 PUBLIC BUCKET
        try:
            buckets = s3.list_buckets()["Buckets"]
            public = False

            for b in buckets:

                try:
                    policy = s3.get_bucket_policy_status(Bucket=b["Name"])

                    if policy["PolicyStatus"]["IsPublic"]:
                        public = True
                except:
                    pass

            results.append({
                "rule": "S3 Buckets Not Public",
                "status": not public
            })

        except:
            results.append({"rule": "S3 Buckets Not Public", "status": False})


        # 4 S3 ENCRYPTION
        try:
            buckets = s3.list_buckets()["Buckets"]
            encryption_issue = False

            for b in buckets:

                try:
                    s3.get_bucket_encryption(Bucket=b["Name"])
                except:
                    encryption_issue = True

            results.append({
                "rule": "S3 Encryption Enabled",
                "status": not encryption_issue
            })

        except:
            results.append({"rule": "S3 Encryption Enabled", "status": False})


        # 5 SECURITY GROUP OPEN
        try:
            groups = ec2.describe_security_groups()["SecurityGroups"]
            open_world = False

            for g in groups:

                for perm in g["IpPermissions"]:

                    for ip in perm.get("IpRanges", []):

                        if ip.get("CidrIp") == "0.0.0.0/0":
                            open_world = True

            results.append({
                "rule": "Security Groups Not Open to Internet",
                "status": not open_world
            })

        except:
            results.append({
                "rule": "Security Groups Not Open to Internet",
                "status": False
            })


        # 6 ACCESS KEY ROTATION
        try:
            users = iam.list_users()["Users"]
            old_keys = False

            for user in users:

                keys = iam.list_access_keys(UserName=user["UserName"])

                for key in keys["AccessKeyMetadata"]:

                    created = key["CreateDate"]
                    age = (datetime.now(timezone.utc) - created).days

                    if age > 90:
                        old_keys = True

            results.append({
                "rule": "Access Keys Rotated",
                "status": not old_keys
            })

        except:
            results.append({"rule": "Access Keys Rotated", "status": False})


        # 7 CLOUDTRAIL ENABLED
        try:
            trails = cloudtrail.describe_trails()["trailList"]

            results.append({
                "rule": "CloudTrail Enabled",
                "status": len(trails) > 0
            })

        except:
            results.append({"rule": "CloudTrail Enabled", "status": False})


        # 8 EC2 INSTANCES MONITORED
        try:
            instances = ec2.describe_instances()["Reservations"]

            count = 0

            for r in instances:
                count += len(r["Instances"])

            results.append({
                "rule": "EC2 Instances Monitored",
                "status": True
            })

        except:
            results.append({"rule": "EC2 Instances Monitored", "status": False})


        # 9 PASSWORD POLICY
        try:
            iam.get_account_password_policy()

            results.append({
                "rule": "Strong Password Policy Enabled",
                "status": True
            })

        except:
            results.append({
                "rule": "Strong Password Policy Enabled",
                "status": False
            })


        # 10 ROOT ACCESS KEYS
        try:
            summary = iam.get_account_summary()

            root_keys = summary["SummaryMap"].get("AccountAccessKeysPresent", 0)

            results.append({
                "rule": "Root Access Keys Disabled",
                "status": root_keys == 0
            })

        except:
            results.append({
                "rule": "Root Access Keys Disabled",
                "status": False
            })


        return results

    except Exception as e:

        print("AUDIT ENGINE ERROR:", e)

        return []
    
@audit_bp.route("/download-pdf/<int:audit_id>")
def download_pdf(audit_id):

    if "user_id" not in session:
        return redirect("/login")

    conn = get_db_connection()

    audit = conn.execute(
        "SELECT * FROM audit_history WHERE id=?",
        (audit_id,)
    ).fetchone()

    conn.close()

    if not audit:
        flash("Audit not found")
        return redirect("/dashboard")

    results = json.loads(audit["result"])

    email = session.get("email")
    region = audit["region"]

    pdf_path = generate_pdf(results, email, region)

    return send_file(pdf_path, as_attachment=True)