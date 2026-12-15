"""One command that builds the escape room, breaks out of all six levels, fixes them,
and proves the fixes hold. Exit code 0 means every check passed.

    python tools/see_it_run.py                  # uses moto in server mode on port 5055
    python tools/see_it_run.py --record docs/run.json   # also save the run for the replay page

Stand-in: moto in server mode with IAM enforcement turned on. LocalStack community was
tried first and does not enforce IAM (a user with no policies could still call S3), so
exploits and fixes could not be shown there. The Terraform and Python code are the same
code that runs against real AWS; only the endpoint differs.
Needs: Terraform >= 1.5, Python 3.10+ with requirements.txt installed.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import boto3  # noqa: E402
import moto  # noqa: E402

from escaperoom.__main__ import cleanup  # noqa: E402
from escaperoom.exploits import EXPLOITS, TITLES, Session  # noqa: E402
from escaperoom.scanner import format_findings, scan_account  # noqa: E402

PORT = 5055
ENDPOINT = f"http://127.0.0.1:{PORT}"
INFRA = ROOT / "infra"
LEVEL_RULE = {"l1": "IAM001", "l2": "IAM002", "l3": "IAM002", "l4": "IAM003", "l5": "IAM002", "l6": "IAM002"}
LEVEL_PRINCIPAL = {"l1": "user/l1-player", "l2": "user/l2-player", "l3": "user/l3-player",
                   "l4": "role/l4-auditor", "l5": "user/l5-player", "l6": "user/l6-player"}

failures = 0
record: dict = {"steps": []}


def check(name: str, ok: bool, detail: str = "") -> None:
    global failures
    print(f"{'PASS' if ok else 'FAIL'}  {name}{('  ' + detail) if detail else ''}", flush=True)
    failures += 0 if ok else 1
    record["steps"].append({"check": name, "ok": ok, "detail": detail})


def tf(*args: str, env: dict) -> str:
    return subprocess.run(["terraform", *args], cwd=INFRA, env=env, check=True, capture_output=True, text=True).stdout


def start_moto() -> subprocess.Popen:
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", PORT)) == 0:
            raise SystemExit(f"port {PORT} is busy; stop whatever runs there first")
    proc = subprocess.Popen([sys.executable, "-m", "moto.server", "-p", str(PORT)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            urllib.request.urlopen(ENDPOINT + "/moto-api/", timeout=1)
            return proc
        except Exception:
            time.sleep(0.2)
    proc.kill()
    raise SystemExit("moto server did not start")


def enforce_iam(on: bool) -> None:
    # 0 = check every request against IAM policies from now on; inf = no checks.
    body = b"0" if on else b"inf"
    urllib.request.urlopen(urllib.request.Request(ENDPOINT + "/moto-api/reset-auth", data=body,
                                                  headers={"Content-Type": "text/plain"}, method="POST"))


def bootstrap_admin() -> dict:
    """The one principal Terraform runs as. In real AWS this is your own admin login."""
    iam = boto3.client("iam", endpoint_url=ENDPOINT, region_name="us-east-1",
                       aws_access_key_id="bootstrap", aws_secret_access_key="bootstrap")
    iam.create_user(UserName="bootstrap-admin", Tags=[{"Key": "escape-room:scanner-ignore", "Value": "true"}])
    iam.put_user_policy(UserName="bootstrap-admin", PolicyName="admin", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    k = iam.create_access_key(UserName="bootstrap-admin")["AccessKey"]
    return {"AWS_ACCESS_KEY_ID": k["AccessKeyId"], "AWS_SECRET_ACCESS_KEY": k["SecretAccessKey"]}


LEVEL_DOC = {"l1": ("l1-player", "everything-but-iam"), "l2": ("l2-player", "helpdesk"),
             "l3": ("l3-player", "propose-changes"), "l4": None, "l5": ("l5-player", "onboarding"),
             "l6": ("l6-player", "key-rotation")}


def snapshot(iam) -> dict:
    """The policy that each level is about, read back from the account."""
    out = {}
    for lv, ref in LEVEL_DOC.items():
        if ref is None:
            doc = iam.get_role(RoleName="l4-auditor")["Role"]["AssumeRolePolicyDocument"]
            label = "trust policy of role l4-auditor"
        else:
            doc = iam.get_user_policy(UserName=ref[0], PolicyName=ref[1])["PolicyDocument"]
            label = f"inline policy {ref[1]} on user {ref[0]}"
        if isinstance(doc, str):
            doc = json.loads(urllib.parse.unquote(doc))
        out[lv] = {"label": label, "document": doc}
    return out


def outputs(env) -> dict:
    return {k: v["value"] for k, v in json.loads(tf("output", "-json", env=env)).items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--record", help="write the run (checks, transcripts, scanner output) to this JSON file")
    args = ap.parse_args()

    check("terraform is installed", shutil.which("terraform") is not None)
    if failures:
        return 1
    tf_version = subprocess.run(["terraform", "version", "-json"], capture_output=True, text=True).stdout
    record["versions"] = {"python": platform.python_version(), "boto3": boto3.__version__, "moto": moto.__version__,
                          "terraform": json.loads(tf_version)["terraform_version"]}

    proc = start_moto()
    try:
        admin = bootstrap_admin()
        enforce_iam(True)
        env = {**os.environ, **admin, "AWS_DEFAULT_REGION": "us-east-1", "CHECKPOINT_DISABLE": "1"}
        os.environ.update(admin, AWS_DEFAULT_REGION="us-east-1")
        iam = boto3.client("iam", endpoint_url=ENDPOINT)

        # A principal with no policy must be refused, or nothing below means anything.
        iam.create_user(UserName="nobody")
        k = iam.create_access_key(UserName="nobody")["AccessKey"]
        try:
            boto3.client("s3", endpoint_url=ENDPOINT, aws_access_key_id=k["AccessKeyId"],
                         aws_secret_access_key=k["SecretAccessKey"]).list_buckets()
            denied = False
        except Exception:
            denied = True
        iam.delete_access_key(UserName="nobody", AccessKeyId=k["AccessKeyId"])
        iam.delete_user(UserName="nobody")
        check("the stand-in enforces IAM (a user with no policy is refused)", denied)

        for p in (INFRA / "terraform.tfstate", INFRA / "terraform.tfstate.backup"):
            p.unlink(missing_ok=True)
        tf("init", "-input=false", env=env)
        t0 = time.time()
        tf("apply", "-auto-approve", "-input=false", f"-var=endpoint={ENDPOINT}", "-var=fixed=[]", env=env)
        check("terraform builds the six broken levels", True, f"{time.time() - t0:.1f} s")
        o = outputs(env)
        s = Session(ENDPOINT, "us-east-1", o["account"], o["bucket"])

        for lv in EXPLOITS:
            try:
                s.read_flag(o["players"][lv], lv)
                reads = True
            except Exception:
                reads = False
            if lv == "l1":  # its misconfiguration is a direct grant, so the read works
                check("l1 player can read its flag directly (the NotAction grant)", reads)
            else:
                check(f"{lv} player cannot read its flag directly at the start", not reads)

        record["policies_before"] = snapshot(iam)
        before = scan_account(iam)
        record["scan_before"] = [f.to_dict() for f in before]
        print(format_findings(before))
        for lv, rule in LEVEL_RULE.items():
            hit = any(f.rule == rule and f.principal == LEVEL_PRINCIPAL[lv] for f in before)
            check(f"scanner catches {lv} ({rule} on {LEVEL_PRINCIPAL[lv]})", hit)

        record["exploits"] = {}
        for lv, fn in EXPLOITS.items():
            lines: list[str] = []
            try:
                flag = fn(s, o["players"][lv], lines.append)
            except Exception as e:
                flag = f"{type(e).__name__}: {e}"
            record["exploits"][lv] = {"title": TITLES[lv], "log": lines, "result": flag}
            check(f"exploit {lv} escapes: {TITLES[lv]}", flag == o["flags"][lv], flag)

        after_exploit = scan_account(iam)
        record["scan_after_exploits"] = [f.to_dict() for f in after_exploit]
        check("scanner sees the key the l6 exploit left on l6-backup-bot (IAM004)",
              any(f.rule == "IAM004" and f.principal == "user/l6-backup-bot" for f in after_exploit))

        t0 = time.time()
        fixed = json.dumps(list(EXPLOITS))
        tf("apply", "-auto-approve", "-input=false", f"-var=endpoint={ENDPOINT}", f"-var=fixed={fixed}", env=env)
        removed = cleanup(iam)
        record["cleanup"] = removed
        check("terraform applies all six fixes, clean-up removes leftover keys", len(removed) == 1,
              f"{time.time() - t0:.1f} s, removed {removed}")

        record["policies_after"] = snapshot(iam)
        after_fix = scan_account(iam)
        record["scan_after_fix"] = [f.to_dict() for f in after_fix]
        print(format_findings(after_fix))
        check("scanner finds nothing after the fixes", not after_fix, f"{len(after_fix)} finding(s)")

        record["exploits_after_fix"] = {}
        for lv, fn in EXPLOITS.items():
            lines = []
            try:
                result = fn(s, o["players"][lv], lines.append)
                stopped = False
            except Exception as e:
                result, stopped = f"{type(e).__name__}: {str(e)[:160]}", True
            try:
                s.read_flag(o["players"][lv], lv)
                still_reads = True
            except Exception:
                still_reads = False
            record["exploits_after_fix"][lv] = {"log": lines, "result": result}
            check(f"exploit {lv} is stopped after the fix and the player cannot read the flag",
                  stopped and not still_reads, result.split(":")[0])
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    if args.record:
        Path(args.record).write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")
        print("recorded run to", args.record)
    print("ALL CHECKS PASSED" if failures == 0 else f"{failures} CHECK(S) FAILED")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
