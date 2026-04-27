import boto3


def create_aws_client(service, access_key, secret_key, region):

    return boto3.client(
        service,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region
    )