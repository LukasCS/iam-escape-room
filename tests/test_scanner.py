import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from escaperoom.scanner import scan_document, scan_trust  # noqa: E402


def doc(*st):
    return {"Version": "2012-10-17", "Statement": list(st)}


def rules(findings):
    return [f.rule for f in findings]


def test_notaction_allow_is_flagged():
    assert rules(scan_document(doc({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))) == ["IAM001"]


def test_notaction_deny_is_fine():
    assert scan_document(doc({"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"})) == []


def test_escalation_action_on_star():
    f = scan_document(doc({"Effect": "Allow", "Action": ["iam:PutUserPolicy", "iam:ListUsers"], "Resource": "*"}))
    assert rules(f) == ["IAM002"] and "iam:PutUserPolicy" in f[0].detail and "ListUsers" not in f[0].detail


def test_wildcards_expand():
    f = scan_document(doc({"Effect": "Allow", "Action": "iam:Create*", "Resource": "*"}))
    assert "iam:CreateAccessKey" in f[0].detail and "iam:CreatePolicyVersion" in f[0].detail
    assert rules(scan_document(doc({"Effect": "Allow", "Action": "*", "Resource": "*"}))) == ["IAM002"]


def test_scoped_resource_is_fine():
    assert scan_document(doc({"Effect": "Allow", "Action": "iam:PutUserPolicy",
                              "Resource": "arn:aws:iam::123456789012:user/interns/*"})) == []


def test_string_and_url_encoded_documents():
    d = json.dumps(doc({"Effect": "Allow", "Action": "iam:AddUserToGroup", "Resource": "*"}))
    from urllib.parse import quote
    assert rules(scan_document(d)) == ["IAM002"] and rules(scan_document(quote(d))) == ["IAM002"]


def test_trust_star():
    t = doc({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})
    assert rules(scan_trust(t, "r")) == ["IAM003"]
    t2 = doc({"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"})
    assert rules(scan_trust(t2, "r")) == ["IAM003"]


def test_trust_star_with_condition_or_specific_principal_is_fine():
    t = doc({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole",
             "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}})
    assert scan_trust(t, "r") == []
    t2 = doc({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:user/a"}, "Action": "sts:AssumeRole"})
    assert scan_trust(t2, "r") == []
    t3 = doc({"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"})
    assert scan_trust(t3, "r") == []
