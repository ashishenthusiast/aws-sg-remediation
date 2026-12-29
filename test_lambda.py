import boto3
from moto import mock_aws
from lambda_function import remediate

@mock_aws
def test_removes_public_ssh_but_keeps_https():
    ec2 = boto3.client("ec2", region_name="ap-south-1")
    sg = ec2.create_security_group(GroupName="test-open", Description="test")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}]} for p in (22, 443)])

    assert sg in remediate(ec2)

    rules = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    assert [r["FromPort"] for r in rules] == [443]
