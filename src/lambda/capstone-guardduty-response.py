import json
import os
import boto3
from datetime import datetime, timezone

ec2 = boto3.client("ec2")
s3 = boto3.client("s3")
sns = boto3.client("sns")

EVIDENCE_BUCKET = os.environ["EVIDENCE_BUCKET"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
ISOLATION_SECURITY_GROUP_ID = os.environ["ISOLATION_SECURITY_GROUP_ID"]


def lambda_handler(event, context):
    detail = event.get("detail", event)

    # GuardDuty EventBridge finding
    if "resource" in detail:
        finding = detail
        severity = float(detail.get("severity", 0))
        threshold = 7
        finding_id = detail.get("id", "unknown")
        resource = detail.get("resource", {})
        instance_id = (
            resource.get("instanceDetails", {}).get("instanceId")
        )
        instance_ids = [instance_id] if instance_id else []

    # Security Hub EventBridge finding
    else:
        findings = detail.get("findings", [])
        finding = findings[0] if findings else detail
        severity = float(finding.get("Severity", {}).get("Normalized", 0))
        threshold = 7.0
        finding_id = finding.get("Id", "unknown")
        instance_ids = [
            r.get("Id", "").split("/")[-1]
            for r in finding.get("Resources", [])
            if r.get("Type") == "AwsEc2Instance"
        ]

    result = {
        "finding_id": finding_id,
        "severity": severity,
        "processed_at": datetime.now(timezone.utc).isoformat(),
        "isolation_status": "not_required"
    }

    if severity >= threshold and instance_ids:
        for instance_id in instance_ids:
            ec2.describe_instances(InstanceIds=[instance_id])
            ec2.modify_instance_attribute(
                InstanceId=instance_id,
                Groups=[ISOLATION_SECURITY_GROUP_ID]
            )
            ec2.create_tags(
                Resources=[instance_id],
                Tags=[
                    {"Key": "SecurityStatus", "Value": "Isolated"},
                    {"Key": "IsolationReason", "Value": "HighSeverityFinding"}
                ]
            )

        result["isolation_status"] = "isolated"
        result["instances"] = instance_ids

    key = (
        "guardduty-findings/"
        + datetime.now(timezone.utc).strftime("%Y/%m/%d/")
        + context.aws_request_id + ".json"
    )

    s3.put_object(
        Bucket=EVIDENCE_BUCKET,
        Key=key,
        Body=json.dumps({"finding": finding, "response": result}).encode(),
        ContentType="application/json"
    )

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject="GuardDuty security response",
        Message=json.dumps(result, indent=2)
    )

    result["evidence_key"] = key
    return result
