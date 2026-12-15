IAM Escape Room - six broken AWS IAM levels with exploits, Terraform fixes and a scanner | Terraform, AWS IAM, Python, boto3, moto

- Built six misconfigured IAM levels in Terraform (NotAction grants, PutUserPolicy, CreatePolicyVersion, open role trust, AddUserToGroup, CreateAccessKey) and a boto3 privilege-escalation exploit for each; 6 of 6 escaped before the fix and 6 of 6 stopped after it.
- Wrote a least-privilege policy scanner with four rules that reported 6 findings in the broken account and 0 after the Terraform fixes; 8 offline tests.
- Automated the whole cycle (build, scan, exploit, fix, re-check) in one command against a local IAM stand-in with enforcement on: 30 of 30 checks on Linux (21.7 s) and Windows (25.2 s), run in GitHub Actions on every push.
- Cut the Windows run from 506 s to 25 s by tracing the delay to IPv6-first resolution of localhost and pointing the clients at 127.0.0.1.

Skills: AWS IAM, least privilege, privilege escalation, Terraform, Python, boto3, policy analysis, moto, GitHub Actions
