"""Removes SSH/RDP access open to the whole internet from security groups."""
PORTS = (22, 3389)

def risky(rule):
    if rule["IpProtocol"] == "-1":
        return True
    return rule["IpProtocol"] == "tcp" and any(
        rule["FromPort"] <= p <= rule["ToPort"] for p in PORTS)

def public_part(rule):
    part = {k: rule[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in rule}
    v4 = [r for r in rule.get("IpRanges", []) if r["CidrIp"] == "0.0.0.0/0"]
    v6 = [r for r in rule.get("Ipv6Ranges", []) if r["CidrIpv6"] == "::/0"]
    if v4: part["IpRanges"] = v4
    if v6: part["Ipv6Ranges"] = v6
    return part if v4 or v6 else None

def remediate(ec2):
    fixed = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            bad = [p for r in sg["IpPermissions"] if risky(r) and (p := public_part(r))]
            if bad:
                ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=bad)
                print("Revoked public access on", sg["GroupId"])
                fixed.append(sg["GroupId"])
    return fixed

def lambda_handler(event, context):
    import boto3
    return {"fixed": remediate(boto3.client("ec2"))}
