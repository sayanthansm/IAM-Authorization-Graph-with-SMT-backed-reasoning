
from iamgraph.policy_engine import evaluate_policy


PUBLIC_BUCKET = "arn:aws:s3:::company-public/file.txt"
SECRET_BUCKET = "arn:aws:s3:::company-secrets/passwords.txt"

ALLOW_READ = {
    "Effect": "Allow",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::company-public/*"
}

DENY_READ = {
    "Effect": "Deny",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::company-public/*"
}


def test_matching_allow():
    statements = [ALLOW_READ]

    result = evaluate_policy(
        statements,
        "s3:GetObject",
        PUBLIC_BUCKET
    )

    assert result == "Allow"


def test_matching_explicit_deny():
    statements = [DENY_READ]

    result = evaluate_policy(
        statements,
        "s3:GetObject",
        PUBLIC_BUCKET
    )

    assert result == "Deny"


def test_deny_overrides_allow():
    statements = [ALLOW_READ, DENY_READ]

    result = evaluate_policy(
        statements,
        "s3:GetObject",
        PUBLIC_BUCKET
    )

    assert result == "Deny"


def test_implicit_deny_when_no_action_matches():
    statements = [ALLOW_READ]

    result = evaluate_policy(
        statements,
        "s3:PutObject",
        PUBLIC_BUCKET
    )

    assert result == "Implicit Deny"


def test_implicit_deny_when_resource_does_not_match():
    statements = [ALLOW_READ]

    result = evaluate_policy(
        statements,
        "s3:GetObject",
        SECRET_BUCKET
    )

    assert result == "Implicit Deny"


def test_action_wildcard():
    statements = [{
        "Effect": "Allow",
        "Action": "s3:*",
        "Resource": "arn:aws:s3:::company-public/*"
    }]

    result = evaluate_policy(
        statements,
        "s3:GetObject",
        PUBLIC_BUCKET
    )

    assert result == "Allow"


def test_resource_wildcard():
    statements = [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "*"
    }]

    result = evaluate_policy(
        statements,
        "s3:GetObject",
        SECRET_BUCKET
    )

    assert result == "Allow"
