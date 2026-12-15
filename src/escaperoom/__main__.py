"""Command line.

  python -m escaperoom scan                    scan the account (needs read access to IAM)
  python -m escaperoom exploit l1 [l2 ...|all] run exploits with the player keys from Terraform
  python -m escaperoom cleanup                 delete access keys on users tagged keyless

Connection settings come from the environment: AWS_ENDPOINT_URL (empty for real AWS),
AWS_DEFAULT_REGION, and the usual AWS credentials for scan and cleanup.
Exploits read the player keys from `terraform output -json` in infra/.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import boto3

from .exploits import EXPLOITS, Session
from .scanner import format_findings, scan_account

INFRA = Path(__file__).resolve().parents[2] / "infra"


def tf_outputs() -> dict:
    out = subprocess.run(["terraform", "output", "-json"], cwd=INFRA, check=True, capture_output=True, text=True).stdout
    return {k: v["value"] for k, v in json.loads(out).items()}


def iam_client():
    return boto3.client("iam", endpoint_url=os.environ.get("AWS_ENDPOINT_URL") or None)


def cleanup(iam) -> list[str]:
    removed = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            tags = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=u["UserName"]).get("Tags", [])}
            if tags.get("escape-room:keyless") == "true":
                for k in iam.list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]:
                    iam.delete_access_key(UserName=u["UserName"], AccessKeyId=k["AccessKeyId"])
                    removed.append(f"{u['UserName']}:{k['AccessKeyId']}")
    return removed


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("scan", "exploit", "cleanup"):
        print(__doc__)
        return 2
    if argv[0] == "scan":
        findings = scan_account(iam_client())
        print(format_findings(findings))
        return 1 if findings else 0
    if argv[0] == "cleanup":
        print("\n".join(cleanup(iam_client())) or "nothing to remove")
        return 0
    o = tf_outputs()
    s = Session(os.environ.get("AWS_ENDPOINT_URL"), os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
                o["account"], o["bucket"])
    levels = list(EXPLOITS) if argv[1:] in ([], ["all"]) else argv[1:]
    bad = 0
    for lv in levels:
        try:
            flag = EXPLOITS[lv](s, o["players"][lv], lambda m: print(f"  [{lv}] {m}"))
            ok = flag == o["flags"][lv]
            print(f"{lv}: {'ESCAPED' if ok else 'WRONG FLAG'} {flag}")
            bad += 0 if ok else 1
        except Exception as e:  # botocore ClientError and friends
            print(f"{lv}: STOPPED {type(e).__name__}: {str(e)[:120]}")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
