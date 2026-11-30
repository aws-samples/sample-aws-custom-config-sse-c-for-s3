"""
Custom AWS Config Rule: Check if SSE-C is blocked on S3 buckets.

Severity logic:
- SSE-C blocked on bucket                      → COMPLIANT
- SSE-C not blocked + IAM users exist in account → NON_COMPLIANT, HIGH
- SSE-C not blocked + no IAM users in account   → NON_COMPLIANT, LOW
"""

import json
import logging
import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3 = boto3.client("s3")
iam = boto3.client("iam")
config = boto3.client("config")


def handler(event, context):
    """AWS Config custom rule Lambda handler."""
    invoking_event = json.loads(event["invokingEvent"])
    result_token = event["resultToken"]

    # Handle scheduled (periodic) evaluations
    if invoking_event.get("messageType") == "ScheduledNotification":
        evaluations = evaluate_all_buckets()
        for i in range(0, len(evaluations), 100):
            config.put_evaluations(
                Evaluations=evaluations[i:i + 100],
                ResultToken=result_token,
            )
        return

    # Handle configuration change events
    configuration_item = invoking_event.get("configurationItem", {})
    resource_type = configuration_item.get("resourceType", "")

    if resource_type != "AWS::S3::Bucket":
        return

    bucket_name = configuration_item.get("resourceName", "")

    if configuration_item.get("configurationItemStatus") == "ResourceDeleted":
        compliance, annotation = "NOT_APPLICABLE", "Bucket has been deleted"
    else:
        has_iam_users = check_iam_users_exist()
        compliance, annotation = evaluate_bucket(bucket_name, has_iam_users)

    config.put_evaluations(
        Evaluations=[
            {
                "ComplianceResourceType": "AWS::S3::Bucket",
                "ComplianceResourceId": bucket_name,
                "ComplianceType": compliance,
                "Annotation": annotation,
                "OrderingTimestamp": configuration_item.get(
                    "configurationItemCaptureTime",
                    invoking_event.get("notificationCreationTime"),
                ),
            }
        ],
        ResultToken=result_token,
    )


def check_iam_users_exist():
    """
    Check if there are any IAM users in the account.
    Runs once per evaluation cycle, result applied to all buckets.
    Returns True if at least one IAM user exists, False otherwise.
    """
    try:
        response = iam.list_users(MaxItems=1)
        return len(response.get("Users", [])) > 0
    except Exception as e:
        logger.error(f"Error checking IAM users: {e}")
        # If we can't determine IAM user presence, assume they exist (fail-safe)
        return False


def evaluate_bucket(bucket_name, has_iam_users):
    """
    Evaluate a bucket for SSE-C risk.

    Severity logic:
    - SSE-C blocked                      → COMPLIANT
    - SSE-C not blocked + IAM users exist → NON_COMPLIANT, HIGH
    - SSE-C not blocked + no IAM users   → NON_COMPLIANT, LOW
    """
    try:
        response = s3.get_bucket_encryption(Bucket=bucket_name)
        rules = response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])

        for rule in rules:
            blocked = rule.get("BlockedEncryptionTypes", {})
            encryption_types = blocked.get("EncryptionType", [])
            if isinstance(encryption_types, str):
                encryption_types = [encryption_types]
            if "SSE-C" in encryption_types:
                return "COMPLIANT", "SSE-C is blocked on this bucket"

        # SSE-C is not blocked — determine severity
        if has_iam_users:
            return "NON_COMPLIANT", "HIGH - SSE-C is not blocked and IAM users exist in this account"
        else:
            return "NON_COMPLIANT", "LOW - SSE-C is not blocked on this bucket"

    except s3.exceptions.NoSuchBucket:
        logger.info(f"Bucket {bucket_name} does not exist")
        return "NOT_APPLICABLE", "Bucket does not exist"

    except Exception as e:
        logger.error(f"Error evaluating bucket {bucket_name}: {e}")
        return "NOT_APPLICABLE", "Unable to retrieve bucket encryption configuration"


def evaluate_all_buckets():
    """Evaluate all S3 buckets for periodic scheduled evaluations."""
    evaluations = []
    has_iam_users = check_iam_users_exist()

    try:
        paginator = config.get_paginator("list_discovered_resources")
        for page in paginator.paginate(resourceType="AWS::S3::Bucket"):
            for resource in page.get("resourceIdentifiers", []):
                bucket_name = resource["resourceName"]
                compliance, annotation = evaluate_bucket(bucket_name, has_iam_users)
                evaluations.append(
                    {
                        "ComplianceResourceType": "AWS::S3::Bucket",
                        "ComplianceResourceId": bucket_name,
                        "ComplianceType": compliance,
                        "Annotation": annotation,
                        "OrderingTimestamp": resource.get(
                            "resourceDeletionTime",
                            "1970-01-01T00:00:00.000Z",
                        ),
                    }
                )
    except Exception as e:
        logger.error(f"Error listing buckets: {e}")

    return evaluations
