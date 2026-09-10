import boto3
from botocore.exceptions import ClientError 
import json
from datetime import datetime, timezone
# Initialize a boto3 client for S3
s3 = boto3.client('s3')

# Initialize a boto3 client for EC2
ec2 = boto3.client('ec2')

# Initialize a boto3 client for IAM
iam = boto3.client('iam')

rds = boto3.client("rds") 

# Initialize a boto3 client for CloudTrail
cloudtrail = boto3.client('cloudtrail')




def main():
    #Initialize a list to store the scan report
    report = []

    # Retrieve the list of existing buckets
    s3_response = s3.list_buckets()

    # call functions to check buckets for public access 
    check_bucket_policy_status(report, s3_response)
    check_bucket_acl(report, s3_response)
    check_public_access_block(report, s3_response)
    check_bucket_versioning(report, s3_response)

    # Retrieve the list of existing security groups
    ec2_response = ec2.describe_security_groups()
    # call function to check for security group settings
    check_security_group(report, ec2_response)

    # Retrieve the list of existing IAM users
    iam_response = iam.list_users()
    # Call function to check for IAM user MFA settings
    check_iam_mfa(report, iam_response)

    # Retrieve the list of existing EBS volumes
    volumes_response = ec2.describe_volumes()
    # Call function to check for unencrypted EBS volumes
    check_unencrypted_volumes(report, volumes_response)

    # Retrieve the list of existing EBS snapshots
    snapshot_response = ec2.describe_snapshots(OwnerIds=['self'])
    # Call function to check for public EBS snapshots
    check_public_snapshots(report, snapshot_response)

    # Retrieve the list of existing IAM users 
    iam_response = iam.list_users()
    # Call function to check for old IAM access keys
    check_old_iam_keys(report, iam_response)

    # Retrieve the list of existing CloudTrail trails
    cloudtrail_response = cloudtrail.describe_trails()
    # Call function to check if CloudTrail is enabled and logging
    check_cloudtrail_enabled(report, cloudtrail_response)

    # Retrieve the list of existing RDS instances
    rds_response = rds.describe_db_instances()
    # Call function to check for RDS instances with public accessibility
    check_rds_encryption(report, rds_response)

    report.sort(key=get_priority)

    return report

# Function to determine the priority of a message based on its severity
def get_priority(message):
    if message.startswith("Severity: CRITICAL"):
        return 0
    elif message.startswith("Severity: HIGH"):
        return 1
    elif message.startswith("Severity: MEDIUM"):
        return 2
    elif message.startswith("Severity: LOW"):
        return 3 
    else:
        return 4 

# Check if any bucket has a public bucket policy or public access  
def check_bucket_policy_status(report, response):

    try:
        for i in response['Buckets']:

            try:
                policy_status_result = s3.get_bucket_policy_status(Bucket=i['Name'])

                if policy_status_result['PolicyStatus']['IsPublic']:

                    message = f"Severity: CRITICAL | Bucket {i['Name']} has a public bucket policy. Please review the bucket policy settings."

                    report.append(message)

            except ClientError as e:
            
                if e.response["Error"]["Code"] != "NoSuchBucketPolicy":

                    print(f"AWS error checking bucket {i['Name']}: {e}")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

# Check if any bucket has public access through ACLs
def check_bucket_acl(report, response):

    try:

        for i in response['Buckets']:

            try:
                acl_result = s3.get_bucket_acl(Bucket=i['Name'])

                for grant in acl_result['Grants']:

                    if 'URI' in grant['Grantee']:

                        if grant['Grantee']['Type'] == 'Group' and grant['Grantee']['URI'] == 'http://acs.amazonaws.com/groups/global/AllUsers':

                            message = f"Severity: CRITICAL | Bucket {i['Name']} has public access through ACLs. Please review the bucket ACL settings."

                            report.append(message)
            except ClientError as e:
                print(f"AWS error checking bucket {i['Name']}: {e}")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

# Check if any bucket has public access through public access block settings
def check_public_access_block(report, response):

    try:
        for i in response['Buckets']:

            try:
                public_access_block_result = s3.get_public_access_block(Bucket=i['Name'])

                for j in public_access_block_result["PublicAccessBlockConfiguration"]:

                    if public_access_block_result["PublicAccessBlockConfiguration"][j] == False:

                        message = f"Severity: MEDIUM |{j} is set to False for bucket {i['Name']}. Please review the public access block settings."

                        report.append(message)

            except ClientError as e:
              print(f"AWS error checking bucket {i['Name']}: {e}")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

# Check if any bucket has versioning not enabled
def check_bucket_versioning(report, response):

    try:
        for bucket in response["Buckets"]:

            try:

                versioning_result = s3.get_bucket_versioning(Bucket=bucket["Name"])

                # Status can be missing when versioning was never enabled
                if versioning_result.get("Status") != "Enabled":

                    message = f"Severity: MEDIUM | Bucket {bucket['Name']} does not have versioning enabled. Please review the bucket versioning settings."

                    report.append(message)
            except ClientError as e:
                print(f"AWS error checking bucket {bucket['Name']}: {e}")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

# Detect if the security group allows unrestricted access to ports other than 80 and 443
def check_security_group(report, response):

    try:
        for group in response["SecurityGroups"]:

            for permission in group["IpPermissions"]:

                if "FromPort" in permission:

                    if permission["FromPort"] not in [80, 443]:

                        for ip_range in permission.get("IpRanges", []):

                            if ip_range["CidrIp"] == "0.0.0.0/0":

                                message = f"Severity: HIGH | Security group {group['GroupName']} allows unrestricted access to ports other than 80 and 443. Please review the security group settings."

                                report.append(message)

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid security group response.")

# Check if any IAM user does not have MFA enabled
def check_iam_mfa(report, response):
    try:

        for user in response['Users']:

            try:

                mfa_devices = iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]

                if len(mfa_devices) == 0:

                    report.append(f"Severity: HIGH | IAM user {user['UserName']} does not have MFA enabled.")
            except ClientError as e:
                print(f"AWS error checking IAM user {user['UserName']}: {e}")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid users response.")

def check_unencrypted_volumes(report, response):
    try:
        for volume in response['Volumes']:
            if not volume['Encrypted']:
                report.append(f"Severity: HIGH | EBS volume {volume['VolumeId']} is unencrypted.")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid volumes response.")

#Public EPS Snapshots

def check_public_snapshots(report, response):

    try:

        for snapshot in response['Snapshots']:

            try:

                snapshot_attribute = ec2.describe_snapshot_attribute(SnapshotId=snapshot['SnapshotId'], Attribute='createVolumePermission')

                if any(permission.get('Group') == 'all' for permission in snapshot_attribute['CreateVolumePermissions']):

                    report.append(f"Severity: HIGH | Snapshot {snapshot['SnapshotId']} is public.")

            except ClientError as e:

                print(f"AWS error checking snapshot {snapshot['SnapshotId']}: {e}")

    except AttributeError:

        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):

        raise TypeError("Invalid snapshot response.")

# Check for old IAM access keys
def check_old_iam_keys(report, response):

    try:

        for user in response['Users']:

            try:

                access_keys = iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']

                for key in access_keys:

                    if (datetime.now(timezone.utc) - key['CreateDate']).days > 90:

                        report.append(f"Severity: HIGH | IAM user {user['UserName']} has an old access key {key['AccessKeyId']}.")

            except ClientError as e:

                print(f"AWS error checking IAM access keys for {user['UserName']}: {e}")

    except AttributeError:

        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):

        raise TypeError("Invalid users response.")

# Check if CloudTrail is enabled and logging

def check_cloudtrail_enabled(report, response):

    try:

        for trail in response['trailList']:

            try:

                status = cloudtrail.get_trail_status(Name=trail['Name'])

                if not status['IsLogging']:

                    report.append(f"Severity: HIGH | CloudTrail {trail['Name']} is not logging.")

            except ClientError as e:

                print(f"AWS error checking CloudTrail {trail['Name']}: {e}")

    except AttributeError:

        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):

        raise TypeError("Invalid CloudTrail response.")

# Check if any RDS database does not have encryption at rest enabled

def check_rds_encryption(report, response):

    try:

        for db in response["DBInstances"]:

                if db["StorageEncrypted"] == False:

                    message = f"Severity: HIGH | RDS database {db['DBInstanceIdentifier']} does not have encryption at rest enabled. Please review the RDS encryption settings."

                    report.append(message)

    except AttributeError:

        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):

        raise TypeError("Invalid RDS response.")

    # Check if any RDS database does not have deletion protection enabled

def check_rds_deletion_protection(report, response):
    try:
        for db in response["DBInstances"]:
            if db["DeletionProtection"] == False:
                message = f"Severity: MEDIUM | RDS database {db['DBInstanceIdentifier']} does not have deletion protection enabled. Please review the RDS deletion protection settings."
                report.append(message)

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid RDS response.")


# Check if any RDS database is publicly accessible
def check_public_rds(report, response):
    try:
        for db in response["DBInstances"]:
            if db["PubliclyAccessible"] == True:
                message = f"Severity: HIGH | RDS database {db['DBInstanceIdentifier']} is publicly accessible. Please review the RDS public access settings."
                report.append(message)

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid RDS response.")


if __name__ == "__main__":
    main()