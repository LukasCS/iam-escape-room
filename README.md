# IAM Escape Room

Six AWS IAM levels, each built broken on purpose with Terraform. For every level there is
a way out (an exploit that reaches a flag it should not reach), a fix in the same Terraform,
and a scanner rule that finds the mistake before anyone uses it.

**Stand-in:** everything here ran against [moto](https://github.com/getmoto/moto) 5.2.7 in
server mode with IAM enforcement turned on, not against real AWS. LocalStack 4.0 community
was tried first and does not enforce IAM (a user with no policy could still list S3), so
it could not show an exploit or a fix. The Terraform and Python code are the code that would
run against real AWS; only the endpoint changes.

**See it:** https://lukascs.github.io/iam-escape-room/ (a replay of a real run, step by step; the same page is `docs/index.html`).

## The six levels

| Level | Mistake | Way out | Fix | Scanner rule |
|---|---|---|---|---|
| 1 Not What It Says | `Allow` with `NotAction: iam:*` on `*` | read the flag bucket directly | grant `s3:ListBucket` on the one bucket | IAM001 Allow with NotAction |
| 2 Self Service | `iam:PutUserPolicy` on `*` | write an inline policy onto yourself | limit it to `user/interns/*` | IAM002 escalation action on `*` |
| 3 Version Control | `iam:CreatePolicyVersion` on `*` | add a default version of your own attached policy | keep only `ListPolicyVersions` | IAM002 |
| 4 Open Door | role trust policy with `Principal: {"AWS": "*"}` | assume the role that reads the flag | trust one named admin role | IAM003 trust anyone, no condition |
| 5 Group Hug | `iam:AddUserToGroup` on `*` | join the group that reads the flag | keep only `ListGroups` | IAM002 |
| 6 Spare Key | `iam:CreateAccessKey` on `*` | make a key for a keyless bot and act as it | limit it to `user/${aws:username}` | IAM002, and IAM004 for the key left behind |

The fix also removes what an attacker left: Terraform owns each player's full policy list
(`aws_iam_user_policies_exclusive`), and `python -m escaperoom cleanup` deletes access keys
on users tagged as keyless.

## Run it

```
pip install -r requirements.txt     # boto3, moto[server], pytest
python tools/see_it_run.py          # needs Terraform >= 1.5; exit code 0 means every check passed
```

It starts moto on port 5055, turns IAM enforcement on, checks that a user with no policy is
refused, builds the broken room with Terraform, scans it, runs all six exploits, applies the
fixes, scans again and runs all six exploits again. `--record docs/run.json` saves the run
for the replay page.

The pieces on their own (with `AWS_ENDPOINT_URL` pointing at the account):

```
PYTHONPATH=src python -m escaperoom scan
PYTHONPATH=src python -m escaperoom exploit all
PYTHONPATH=src python -m escaperoom cleanup
terraform -chdir=infra apply -var 'fixed=["l1","l2","l3","l4","l5","l6"]'
```

## Measured

`python tools/prove.py` on 2026-12-15, on two machines:

| | Linux container, 4 CPUs | Windows 11 laptop, Intel Core Ultra 9 275HX |
|---|---:|---:|
| Checks passed | 30 of 30 | 30 of 30 |
| Broken room: levels escaped, scanner findings | 6 of 6, 6 | 6 of 6, 6 |
| Fixed room: exploits stopped, scanner findings | 6 of 6, 0 | 6 of 6, 0 |
| `terraform apply` of the broken room | 8.6 s | 7.1 s |
| `terraform apply` of the fixes | 8.8 s | 7.0 s |
| Whole run | 21.7 s | 25.2 s |
| Versions | Python 3.13.18, Terraform 1.9.8, AWS provider 5.80.0 | Python 3.13.15, Terraform 1.17.3, AWS provider 5.100.0 |

Both with boto3 1.45.0 and moto 5.2.7. The offline scanner tests, `PYTHONPATH=src python -m pytest -q`, give
8 passed on both.

The first Windows run took 506.5 s, with 36.7 s for the second apply: every client called
`http://localhost:5055`, Windows tried the IPv6 address `::1` first, where moto does not listen, and waited
before falling back to IPv4 on each new connection. The endpoint is now `http://127.0.0.1:5055`.

## What moto does and does not check

Moto enforces identity policies of users, groups and assumed roles, with Allow, Deny and
NotAction. It does not evaluate conditions in identity policies or bucket policies, and it
matches resources for S3, STS AssumeRole and IAM role actions only. The levels were built
so that each mistake is a real one in AWS and is also enforced by moto. On real AWS, the
level 4 fix would also be checked against the account root as a principal, which moto does
not model the same way.

## Not run yet

- Against real AWS: not run yet. Nothing was created in any AWS account.
- On macOS: not run yet.

## Data

The flags are invented strings made from a seed (`var.flag_seed`). No personal data is used.
