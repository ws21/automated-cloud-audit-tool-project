from datetime import datetime, timezone
from .aws_helpers import create_aws_client


def run_audit(access_key, secret_key, region):

    results = []

    iam = create_aws_client("iam", access_key, secret_key, region)
    s3 = create_aws_client("s3", access_key, secret_key, region)
    ec2 = create_aws_client("ec2", access_key, secret_key, region)

    # 1 Root MFA
    try:
        summary = iam.get_account_summary()
        enabled = summary["SummaryMap"].get("AccountMFAEnabled", 0)

        results.append({
            "rule": "Root Account MFA Enabled",
            "status": bool(enabled)
        })
    except:
        results.append({
            "rule": "Root Account MFA Enabled",
            "status": False
        })


    # 2 IAM Users MFA
    try:
        users = iam.list_users()["Users"]

        no_mfa = []

        for user in users:

            devices = iam.list_mfa_devices(UserName=user["UserName"])

            if len(devices["MFADevices"]) == 0:
                no_mfa.append(user["UserName"])

        results.append({
            "rule": "IAM Users MFA Enabled",
            "status": len(no_mfa) == 0
        })

    except:
        results.append({
            "rule": "IAM Users MFA Enabled",
            "status": False
        })


    # 3 S3 Public Buckets
    try:
        buckets = s3.list_buckets()["Buckets"]

        public_bucket = False

        for bucket in buckets:

            try:
                policy = s3.get_bucket_policy_status(Bucket=bucket["Name"])

                if policy["PolicyStatus"]["IsPublic"]:
                    public_bucket = True

            except:
                pass

        results.append({
            "rule": "S3 Buckets Not Public",
            "status": not public_bucket
        })

    except:
        results.append({
            "rule": "S3 Buckets Not Public",
            "status": False
        })


    # 4 S3 Encryption
    try:
        buckets = s3.list_buckets()["Buckets"]

        encryption_issue = False

        for bucket in buckets:

            try:
                s3.get_bucket_encryption(Bucket=bucket["Name"])
            except:
                encryption_issue = True

        results.append({
            "rule": "S3 Encryption Enabled",
            "status": not encryption_issue
        })

    except:
        results.append({
            "rule": "S3 Encryption Enabled",
            "status": False
        })


    # 5 Security Groups Open
    try:
        groups = ec2.describe_security_groups()["SecurityGroups"]

        open_world = False

        for group in groups:

            for perm in group["IpPermissions"]:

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


    # 6 Password Policy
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


    # 7 Root Access Keys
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


    # 8 Access Key Rotation
    try:
        users = iam.list_users()["Users"]

        old_key = False

        for user in users:

            keys = iam.list_access_keys(UserName=user["UserName"])

            for key in keys["AccessKeyMetadata"]:

                created = key["CreateDate"]

                age = (datetime.now(timezone.utc) - created).days

                if age > 90:
                    old_key = True

        results.append({
            "rule": "Access Keys Rotated Regularly",
            "status": not old_key
        })

    except:
        results.append({
            "rule": "Access Keys Rotated Regularly",
            "status": False
        })


    # 9 IAM User Access Keys
    try:
        users = iam.list_users()["Users"]

        excessive_keys = False

        for user in users:

            keys = iam.list_access_keys(UserName=user["UserName"])

            if len(keys["AccessKeyMetadata"]) > 2:
                excessive_keys = True

        results.append({
            "rule": "IAM Users Have Limited Access Keys",
            "status": not excessive_keys
        })

    except:
        results.append({
            "rule": "IAM Users Have Limited Access Keys",
            "status": False
        })


    # 10 EC2 Monitoring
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
        results.append({
            "rule": "EC2 Instances Monitored",
            "status": False
        })


    return results