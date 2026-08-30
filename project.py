import boto3
from botocore.exceptions import ClientError 
import json

#Initialize a list to store the scan report
report = []
# Retrieve the list of existing buckets
s3 = boto3.client('s3')
response = s3.list_buckets()
# Check if any bucket has a public bucket policy or public access
for i in response['Buckets']:
    try:
        policy_status_result = s3.get_bucket_policy_status(Bucket=i['Name'])
        if policy_status_result['PolicyStatus']['IsPublic']:
            message = f"Severity: CRITICAL | Bucket {i['Name']} has a public bucket policy. Please review the bucket policy settings."
            report.append(message)
    except ClientError as e:
        print(f'No bucket policy found for bucket {i["Name"]}')
# Check if any bucket has public access through ACLs
for i in response['Buckets']:
    acl_result = s3.get_bucket_acl(Bucket=i['Name'])
    for grant in acl_result['Grants']:
        if 'URI' in grant['Grantee']:
            if grant['Grantee']['Type'] == 'Group' and grant['Grantee']['URI'] == 'http://acs.amazonaws.com/groups/global/AllUsers':
                message = f"Severity: CRITICAL | Bucket {i['Name']} has public access through ACLs. Please review the bucket ACL settings."
                report.append(message)
# Check if any bucket has public access through public access block settings
for i in response['Buckets']:
    public_access_block_result = s3.get_public_access_block(Bucket=i['Name'])
    for j in public_access_block_result["PublicAccessBlockConfiguration"]:
        if j == False:
            message = f"Severity: MEDIUM |{j} is set to False for bucket {i['Name']}. Please review the public access block settings."
            report.append(message)
# Check if any bucket has versioning enabled
for i in response['Buckets']:
    versioning_result = s3.get_bucket_versioning(Bucket=i['Name'])
    if 'Status' not in versioning_result or versioning_result['Status'] == 'Suspended':
        message = f"Severity: MEDIUM | Bucket {i['Name']} does not have versioning enabled. Please review the bucket versioning settings."
        report.append(message)
# Retrieve the list of existing security groups
ec2 = boto3.client('ec2')
response = ec2.describe_security_groups()
IpPermissions = response['SecurityGroups'][0]['IpPermissions']

# Detect if the security group allows unrestricted access to ports other than 80 and 443
for i in response['SecurityGroups']:
    if 'FromPort' in i['IpPermissions'][0]:
        if i['IpPermissions'][0]['FromPort'] not in [80, 443] and i['IpPermissions'][0]['IpRanges'][0]['CidrIp'] == '0.0.0.0/0':
            message = f"Severity: HIGH | Security group {i['GroupName']} allows unrestricted access to ports other than 80 and 443. Please review the security group setttings."
            report.append(message)
# Produce a readable scan report
with open("scan_report.txt", "w") as f:
    for line in report:
        f.write(line + "\n")