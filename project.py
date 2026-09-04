import boto3
from botocore.exceptions import ClientError 
# Initialize a boto3 client for S3
s3 = boto3.client('s3')
# Initialize a boto3 client for EC2
ec2 = boto3.client('ec2')
# Initialize a boto3 client for IAM
iam = boto3.client('iam')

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

    # return the report
    return report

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
                pass

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

# Check if any bucket has public access through ACLs
def check_bucket_acl(report, response):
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
                pass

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
                pass

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

# Check if any bucket has versioning not enabled
def check_bucket_versioning(report, response):

    try:
        for bucket in response["Buckets"]:

            versioning_result = s3.get_bucket_versioning(Bucket=bucket["Name"])

            # Status can be missing when versioning was never enabled
            if versioning_result.get("Status") != "Enabled":

                message = f"Severity: MEDIUM | Bucket {bucket['Name']} does not have versioning enabled. Please review the bucket versioning settings."

                report.append(message)

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid bucket response.")

    except ClientError:
        pass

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

            mfa_devices = iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]

            if len(mfa_devices) == 0:

                report.append(f"HIGH: IAM user {user['UserName']} does not have MFA enabled.")

    except AttributeError:
        raise TypeError("Invalid report. Expected a list.")

    except (KeyError, TypeError):
        raise TypeError("Invalid users response.")
        
    except ClientError as e:
        print(f"AWS error: {e}")

if __name__ == "__main__":
    main()