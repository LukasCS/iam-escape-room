"""IAM misconfiguration scanner.

Reads every user, group and role in an account (inline policies, attached managed
policies at their default version, trust policies, tags, access keys) and reports
findings. The rules are plain functions over policy documents, so they can also scan
a JSON file without an account (`scan_document`).

Rules
  IAM001  An Allow statement uses NotAction (allows everything not listed).
  IAM002  A privilege-escalation IAM action is allowed on every resource ("*").
  IAM003  A role trust policy lets any principal ("*") assume the role.
  IAM004  A user tagged escape-room:keyless=true has an access key.
"""
from __future__ import annotations

import fnmatch
import json
import urllib.parse
from dataclasses import asdict, dataclass

# Actions that let a principal give itself (or a principal it controls) more access.
ESCALATION_ACTIONS = [
    "iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:PutGroupPolicy", "iam:AttachGroupPolicy",
    "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:AddUserToGroup", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy", "iam:PassRole",
]

IGNORE_TAG = "escape-room:scanner-ignore"  # set on the bootstrap admin only


@dataclass(frozen=True)
class Finding:
    rule: str
    principal: str  # user/NAME, group/NAME, role/NAME or the file name
    policy: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def _list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _statements(doc) -> list[dict]:
    if isinstance(doc, str):
        doc = json.loads(urllib.parse.unquote(doc))
    return _list(doc.get("Statement"))


def _matches(pattern: str, action: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def scan_document(doc, principal: str = "-", policy: str = "-") -> list[Finding]:
    """Rules IAM001 and IAM002 on one permissions policy."""
    out = []
    for i, st in enumerate(_statements(doc)):
        if st.get("Effect") != "Allow":
            continue
        if "NotAction" in st:
            out.append(Finding("IAM001", principal, policy,
                               f"statement {i} allows every action except {_list(st['NotAction'])} "
                               f"on {_list(st.get('Resource'))}"))
            continue
        resources = _list(st.get("Resource"))
        if "*" not in resources:
            continue
        hits = sorted({a for a in ESCALATION_ACTIONS for p in _list(st.get("Action")) if _matches(p, a)})
        if hits:
            out.append(Finding("IAM002", principal, policy,
                               f"statement {i} allows {', '.join(hits)} on Resource \"*\""))
    return out


def scan_trust(doc, role: str) -> list[Finding]:
    """Rule IAM003 on one role trust policy."""
    out = []
    for i, st in enumerate(_statements(doc)):
        if st.get("Effect") != "Allow":
            continue
        p = st.get("Principal")
        aws = _list(p.get("AWS")) if isinstance(p, dict) else _list(p)
        if "*" in aws and not st.get("Condition"):
            out.append(Finding("IAM003", f"role/{role}", "trust policy",
                               f"statement {i} lets any principal call {_list(st.get('Action'))} with no condition"))
    return out


def scan_account(iam) -> list[Finding]:
    """Scan a live account. `iam` is a boto3 IAM client with read access."""
    findings: list[Finding] = []

    def managed(arn: str):
        pol = iam.get_policy(PolicyArn=arn)["Policy"]
        return iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"]["Document"]

    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            tags = {t["Key"]: t["Value"] for t in iam.list_user_tags(UserName=name).get("Tags", [])}
            if tags.get(IGNORE_TAG) == "true":
                continue
            who = f"user/{name}"
            for pn in iam.list_user_policies(UserName=name)["PolicyNames"]:
                doc = iam.get_user_policy(UserName=name, PolicyName=pn)["PolicyDocument"]
                findings += scan_document(doc, who, pn)
            for ap in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
                findings += scan_document(managed(ap["PolicyArn"]), who, ap["PolicyName"])
            if tags.get("escape-room:keyless") == "true":
                keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
                if keys:
                    findings.append(Finding("IAM004", who, "-",
                                            f"{len(keys)} access key(s) on a user that must have none: "
                                            + ", ".join(k["AccessKeyId"] for k in keys)))

    for page in iam.get_paginator("list_groups").paginate():
        for g in page["Groups"]:
            name, who = g["GroupName"], f"group/{g['GroupName']}"
            for pn in iam.list_group_policies(GroupName=name)["PolicyNames"]:
                findings += scan_document(iam.get_group_policy(GroupName=name, PolicyName=pn)["PolicyDocument"], who, pn)
            for ap in iam.list_attached_group_policies(GroupName=name)["AttachedPolicies"]:
                findings += scan_document(managed(ap["PolicyArn"]), who, ap["PolicyName"])

    for page in iam.get_paginator("list_roles").paginate():
        for r in page["Roles"]:
            name, who = r["RoleName"], f"role/{r['RoleName']}"
            findings += scan_trust(r["AssumeRolePolicyDocument"], name)
            for pn in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                findings += scan_document(iam.get_role_policy(RoleName=name, PolicyName=pn)["PolicyDocument"], who, pn)
            for ap in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
                findings += scan_document(managed(ap["PolicyArn"]), who, ap["PolicyName"])

    return sorted(findings, key=lambda f: (f.principal, f.rule))


def format_findings(findings: list[Finding]) -> str:
    if not findings:
        return "no findings"
    return "\n".join(f"{f.rule}  {f.principal:<22} {f.policy:<20} {f.detail}" for f in findings)
