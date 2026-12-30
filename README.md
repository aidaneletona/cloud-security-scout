AWS Cloud Security Scout

Overview

An automated AWS security auditing tool written in Python that scans cloud infrastructure for security misconfigurations, reports findings, and sends security notifications.

Security Problem

AWS resources can be misconfigured without the user being aware of it. Manually checking every resource for security issues can be time-consuming.

This project automates these security checks and notifies the user when misconfigurations are detected.

Technologies Used

* Python
* Boto3
* AWS Lambda
* Amazon EventBridge
* Amazon DynamoDB
* Amazon SNS
* Amazon CloudWatch
* AWS IAM

Architecture

[Insert architecture diagram]

How It Works

1. Amazon EventBridge triggers the Lambda function every day at 15:00 UTC.
2. The Lambda function uses Boto3 to retrieve information about existing AWS resources.
3. The Python script checks the configuration of each resource for security misconfigurations.
4. Detected findings are assigned a severity level and recorded in a report.
5. Each finding is logged in CloudWatch and stored in DynamoDB.
6. Amazon SNS sends security notifications to the subscribed email address.

Security Checks

AWS Resource	Security Checks
S3 Buckets	Public bucket policies, public ACLs, Block Public Access, and versioning
EC2 Security Groups	Unrestricted inbound access on ports other than HTTP and HTTPS
IAM Users	Missing MFA
EBS Volumes	Unencrypted volumes
EBS Snapshots	Publicly shared snapshots
RDS Instances	Missing encryption, public accessibility, and disabled deletion protection

Findings Storage

Security findings are stored in a DynamoDB table.

Each finding contains:

* scan_id: A timestamp identifying the scan.
* finding_id: A randomly generated UUID identifying an individual finding.
* finding: A description of the detected security issue.

Findings from the same scan share the same scan ID but have different finding IDs. This allows findings to be grouped by scan without overwriting each other.

Least Privilege

The Lambda function uses an IAM execution role to interact with AWS services.

The role requires permissions to retrieve AWS resource configurations, store findings in DynamoDB, publish SNS notifications, and write CloudWatch logs.

The project focuses on detecting and reporting security issues rather than automatically modifying AWS infrastructure.

Security Testing

Intentionally misconfigured AWS resources were created to test the detection capabilities of the Python script.

Findings were verified through:

* CloudWatch logs
* DynamoDB records
* SNS email notifications

See Testing Evidence.

How to Run the Project

The Python script can be executed locally with configured AWS credentials or deployed to AWS Lambda.

Once deployed, EventBridge automatically triggers the Lambda function according to its configured schedule. The function can also be triggered manually for testing.

Limitations

* Currently supports AWS only.
* Detects a limited set of security misconfigurations.
* Does not automatically remediate detected security issues.

Future Improvements

* Expand security checks to additional AWS services.
* Add support for scanning multiple AWS regions.
* Implement automated remediation for selected security findings.
* Create a dashboard for viewing historical findings.
