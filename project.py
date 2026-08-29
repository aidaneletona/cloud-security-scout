import boto3
from botocore.exceptions import ClientError 
from pprint import pprint
import json
# Retrieve the list of existing buckets
s3 = boto3.client('s3')
response = s3.list_buckets()
# Output the bucket names
print('Existing buckets:')
for bucket in response['Buckets']:
    print(f'  {bucket["Name"]}')


# Retrieve the list of existing security groups
ec2 = boto3.client('ec2')
response = ec2.describe_security_groups()
IpPermissions = response['SecurityGroups'][0]['IpPermissions']

# Detect if the security group allows unrestricted access to ports other than 80 and 443
for i in response['SecurityGroups']:
    if 'FromPort' in i['IpPermissions'][0]:
        if i['IpPermissions'][0]['FromPort'] not in [80, 443] and i['IpPermissions'][0]['IpRanges'][0]['CidrIp'] == '0.0.0.0/0':
            print(f'Security group {i["GroupName"]} allows unrestricted access to ports other than 80 and 443. Please review the security group setttings.')
'''
try:
    print('Existing security groups:')
    for sg in response['SecurityGroups']:
        pprint(f'  {sg["GroupName"]}')
except ClientError as e:
    print(e)

    if response[s][]
'''
