# AWS Security Group Remediation

## Problem
A security group that allows SSH or RDP from anywhere lets anyone on the internet attempt to log in.

## Solution
A Python function, written for AWS Lambda, that finds and removes this public access.

## How it works
1. Lists the security groups in a region
2. Finds rules covering port 22, port 3389 or all traffic
3. Picks only public sources (0.0.0.0/0 and ::/0)
4. Revokes them and leaves other rules unchanged

## Tools
Python, boto3, pytest, moto, GitHub Actions

## Run the test
```
pip install "moto[ec2]==5.1.0" boto3 pytest
pytest -v
```

## What the test proves
Public SSH is removed and public HTTPS stays.

## Limitations
- Not yet deployed to a real AWS account
- The test covers IPv4 SSH and HTTPS only
- No approval step or exception list
- Narrower but still wide ranges, such as 0.0.0.0/1, are not detected

## Next improvements
Deploy it, add alerts, allow approved exceptions and test more cases.

_Starter code written with AI assistance._
