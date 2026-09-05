import project
import boto3
import uuid
from datetime import datetime, timezone

#Retrieve dynamodb table#
dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table("cloud-security-scout-findings") 

#Retrieve SNS topic#
sns = boto3.client("sns") 
topic_arn = "arn:aws:sns:us-east-2:523109312572:cloud-security-scout-alerts"



#Scan and send alerts#
def lambda_handler(event, context):
    report = project.main()
    scan_id = datetime.now(timezone.utc).isoformat()
    # Log each finding and store it in DynamoDB
    for finding in report:
        print(finding)
        table.put_item(
            Item={
                "scan_id": scan_id,
                "finding_id": str(uuid.uuid4()),
                "finding": finding
            }
        )
    # Send the report through SNS
    sns.publish(
        TopicArn=topic_arn,
        Subject="Cloud Security Scout Alert",
        Message="\n".join(report)
    )

    return report
