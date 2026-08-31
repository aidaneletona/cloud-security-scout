import boto3
from botocore.exceptions import ClientError 
import json
# Initialize a boto3 client for S3
s3 = boto3.client('s3')
# Initialize a boto3 client for EC2
ec2 = boto3.client('ec2')

def main():
    #Initialize a list to store the scan report
    report = []
    # Retrieve the list of existing buckets
    s3_response = s3.list_buckets()
    # call functions to check for public access and security group settings
    check_bucket_policy(report, s3_response)
    check_bucket_acl(report, s3_response)
    check_public_access_block(report, s3_response)
    check_bucket_versioning(report, s3_response)
    # Retrieve the list of existing security groups
    ec2_response = ec2.describe_security_groups()
    # call function to check for security group settings
    check_security_group(report, ec2_response)
    # Generate the scan report
    produce_scan_report(report)

# Check if any bucket has a public bucket policy or public access
def check_bucket_policy(report, response):
    if isinstance(report, list) and isinstance(response, dict): 
        if 'Buckets' in response:
            for i in response['Buckets']:
                try:
                    policy_status_result = s3.get_bucket_policy_status(Bucket=i['Name'])
                    if policy_status_result['PolicyStatus']['IsPublic']:
                        message = f"Severity: CRITICAL | Bucket {i['Name']} has a public bucket policy. Please review the bucket policy settings."
                        report.append(message)
                except ClientError as e:
                    print(f'No bucket policy found for bucket {i["Name"]}')
    else: 
        raise TypeError("Invalid input types for report or response. Expected a list and a dictionary respectively.")
# Check if any bucket has public access through ACLs
def check_bucket_acl(report, response):
    if isinstance(report, list) and isinstance(response, dict):
        if 'Buckets' in response:
            for i in response['Buckets']:
                try:
                    acl_result = s3.get_bucket_acl(Bucket=i['Name'])
                    for grant in acl_result['Grants']:
                        if 'URI' in grant['Grantee']:
                            if grant['Grantee']['Type'] == 'Group' and grant['Grantee']['URI'] == 'http://acs.amazonaws.com/groups/global/AllUsers':
                                message = f"Severity: CRITICAL | Bucket {i['Name']} has public access through ACLs. Please review the bucket ACL settings."
                                report.append(message)
                except ClientError as e:
                    print(f'No bucket ACL found for bucket {i["Name"]}')
    else:
        raise TypeError("Invalid input types for report or response. Expected a list and a dictionary respectively.")
# Check if any bucket has public access through public access block settings
def check_public_access_block(report, response):
    if isinstance(report, list) and isinstance(response, dict):
        if 'Buckets' in response:
            for i in response['Buckets']:
                try:
                    public_access_block_result = s3.get_public_access_block(Bucket=i['Name'])
                    for j in public_access_block_result["PublicAccessBlockConfiguration"]:
                        if public_access_block_result["PublicAccessBlockConfiguration"][j] == False:
                            message = f"Severity: MEDIUM |{j} is set to False for bucket {i['Name']}. Please review the public access block settings."
                            report.append(message)
                except ClientError as e:
                    print(f'No public access block settings found for bucket {i["Name"]}')
    else:
        raise TypeError("Invalid input types for report or response. Expected a list and a dictionary respectively.")
# Check if any bucket has versioning not enabled
def check_bucket_versioning(report, response):
    if isinstance(report, list) and isinstance(response, dict):
        if 'Buckets' in response:
            for i in response['Buckets']:
                try:
                    versioning_result = s3.get_bucket_versioning(Bucket=i['Name'])
                    if 'Status' not in versioning_result or versioning_result['Status'] == 'Suspended':
                        message = f"Severity: MEDIUM | Bucket {i['Name']} does not have versioning enabled. Please review the bucket versioning settings."
                        report.append(message)
                except ClientError as e:
                    print(f'No versioning settings found for bucket {i["Name"]}')
    else:
        raise TypeError("Invalid input types for report or response. Expected a list and a dictionary respectively.")

# Detect if the security group allows unrestricted access to ports other than 80 and 443
##THIS NEEDS FIXING##
def check_security_group(report, response):
    if isinstance(report, list) and isinstance(response, dict):
        if 'SecurityGroups' in response:
            for i in response['SecurityGroups']:
                if 'IpPermissions' in i:
                    for permission in i['IpPermissions']:
                        if 'FromPort' in permission:
                            if permission['FromPort'] not in [80, 443]:
                                for IPRange in permission['IpRanges']:
                                    if IPRange['CidrIp'] == '0.0.0.0/0':
                                        message = f"Severity: HIGH | Security group {i['GroupName']} allows unrestricted access to ports other than 80 and 443. Please review the security group setttings."
                                        report.append(message)
    else:
        raise TypeError("Invalid input types for report or response. Expected a list and a dictionary respectively.")
# Produce a readable scan report
def produce_scan_report(report):
    if isinstance(report, list):
        with open("scan_report.txt", "w") as f:
            for line in report:
                f.write(line + "\n")
    else:
        raise TypeError("Invalid input type for report. Expected a list.")
if __name__ == "__main__":
    main()