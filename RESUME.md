IAM Escape Room - six broken AWS IAM levels with exploits, Terraform fixes and a scanner | Terraform, AWS IAM, Python, boto3, moto

- Built six misconfigured IAM levels in Terraform (NotAction grants, PutUserPolicy, CreatePolicyVersion, open role trust, AddUserToGroup, CreateAccessKey) and a boto3 exploit for each; 6 of 6 escaped before the fix and 6 of 6 stopped after it.
- Wrote a policy scanner with four rules that found 6 findings in the broken account and 0 after the fixes; 8 offline tests.
- Automated the whole cycle (build, scan, exploit, fix, re-check) in one command against a local IAM stand-in with enforcement: 30 of 30 checks in 21.7 s.

Skills: AWS IAM, least privilege, privilege escalation, Terraform, Python, boto3, policy analysis, moto
