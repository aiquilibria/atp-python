"""
Synthesize the AWS CDK app (deploy/aws/app.py) and check its template.

Skipped unless the CDK libraries are importable, for example:

    uv run --with-requirements deploy/aws/requirements.txt --extra dev pytest tests/deploy

Synthesis is local: the stack is environment-agnostic, so it performs no AWS lookups,
and the container image asset is staged, not built.
"""

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

cdk = pytest.importorskip("aws_cdk")
assertions = pytest.importorskip("aws_cdk.assertions")

DEPLOY = Path(__file__).resolve().parents[2] / "deploy" / "aws"


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Any:
    spec = importlib.util.spec_from_file_location("atp_cdk_app", DEPLOY / "app.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    context = json.loads((DEPLOY / "cdk.json").read_text())["context"]
    app = cdk.App(context=context, outdir=str(tmp_path_factory.mktemp("cdk.out")))
    stack = module.ConstructStack(app, "AtpConstruct")
    return assertions.Template.from_stack(stack)


def _resources(template: Any, kind: str) -> dict[str, Any]:
    return template.find_resources(kind)


def _one(template: Any, kind: str) -> tuple[str, dict[str, Any]]:
    found = _resources(template, kind)
    assert len(found) == 1, found
    logical_id, resource = next(iter(found.items()))
    return logical_id, resource["Properties"]


def _function_policy(template: Any) -> list[dict[str, Any]]:
    role_id, _ = next(
        (k, v)
        for k, v in _resources(template, "AWS::IAM::Role").items()
        if "lambda.amazonaws.com" in json.dumps(v["Properties"]["AssumeRolePolicyDocument"])
    )
    policies = [
        p["Properties"]["PolicyDocument"]["Statement"]
        for p in _resources(template, "AWS::IAM::Policy").values()
        if {"Ref": role_id} in p["Properties"]["Roles"]
    ]
    assert len(policies) == 1
    return policies[0]


def _statement(statements: list[dict[str, Any]], action: str) -> dict[str, Any]:
    matching = [
        s
        for s in statements
        if action in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])
    ]
    assert len(matching) == 1, (action, matching)
    return matching[0]


def test_kms_key_is_ml_dsa_65_for_signing(template: Any) -> None:
    _, key = _one(template, "AWS::KMS::Key")
    assert key["KeySpec"] == "ML_DSA_65"
    assert key["KeyUsage"] == "SIGN_VERIFY"
    assert key["EnableKeyRotation"] is False


def test_proof_bucket_has_object_lock_in_compliance_mode(template: Any) -> None:
    _, bucket = _one(template, "AWS::S3::Bucket")
    assert bucket["ObjectLockEnabled"] is True
    assert bucket["VersioningConfiguration"] == {"Status": "Enabled"}
    lock = bucket["ObjectLockConfiguration"]
    assert lock["ObjectLockEnabled"] == "Enabled"
    assert lock["Rule"]["DefaultRetention"]["Mode"] == "COMPLIANCE"
    public = bucket["PublicAccessBlockConfiguration"]
    assert all(public[k] for k in public)


def test_state_table_key_schema_and_ttl(template: Any) -> None:
    _, table = _one(template, "AWS::DynamoDB::Table")
    # The conditional writes of DynamoKeyValueStore address items by "pk" alone.
    assert table["KeySchema"] == [{"AttributeName": "pk", "KeyType": "HASH"}]
    assert table["AttributeDefinitions"] == [{"AttributeName": "pk", "AttributeType": "S"}]
    assert table["TimeToLiveSpecification"] == {"AttributeName": "expires_at", "Enabled": True}


def test_function_policy_is_least_privilege(template: Any) -> None:
    statements = _function_policy(template)
    key_id, _ = _one(template, "AWS::KMS::Key")
    table_id, _ = _one(template, "AWS::DynamoDB::Table")
    bucket_id, _ = _one(template, "AWS::S3::Bucket")

    for s in statements:
        assert s["Effect"] == "Allow"
        actions = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        assert all("*" not in a for a in actions), s
        assert s["Resource"] != "*", s

    kms = _statement(statements, "kms:Sign")
    assert sorted(kms["Action"]) == ["kms:GetPublicKey", "kms:Sign"]
    assert kms["Resource"] == {"Fn::GetAtt": [key_id, "Arn"]}

    dynamo = _statement(statements, "dynamodb:PutItem")
    assert sorted(dynamo["Action"]) == ["dynamodb:GetItem", "dynamodb:PutItem"]
    assert dynamo["Resource"] == {"Fn::GetAtt": [table_id, "Arn"]}

    objects = _statement(statements, "s3:PutObject")
    assert sorted(objects["Action"]) == [
        "s3:GetObject",
        "s3:GetObjectVersion",  # a Proof is read by the version recorded for it
        "s3:PutObject",
        "s3:PutObjectRetention",
    ]
    assert objects["Resource"] == {
        "Fn::Join": ["", [{"Fn::GetAtt": [bucket_id, "Arn"]}, "/proofs/*"]]
    }
    # Proof existence and expiry are read from DynamoDB (ObjectProofStore's index).
    assert not any("s3:ListBucket" in json.dumps(s["Action"]) for s in statements)

    parameters = _statement(statements, "ssm:GetParameter")
    assert json.dumps(parameters["Resource"]).endswith(':parameter/atp/construct/*"]]}')

    pass_role = _statement(statements, "iam:PassRole")
    assert pass_role["Condition"] == {
        "StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}
    }

    granted = {
        a
        for s in statements
        for a in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])
    }
    assert granted == {
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:PutObject",
        "s3:PutObjectRetention",
        "kms:Sign",
        "kms:GetPublicKey",
        "ssm:GetParameter",
        "scheduler:CreateSchedule",
        "scheduler:UpdateSchedule",
        "scheduler:DeleteSchedule",
        "iam:PassRole",
        "lambda:GetFunctionUrlConfig",
    }


def test_function_url_and_image(template: Any) -> None:
    _, url = _one(template, "AWS::Lambda::Url")
    # Every served call is a signed request whose chain the runtime verifies (§7.5, §9.4).
    assert url["AuthType"] == "NONE"
    _, function = _one(template, "AWS::Lambda::Function")
    assert function["PackageType"] == "Image"
    assert function["Architectures"] == ["arm64"]
    env = function["Environment"]["Variables"]
    assert env["ATP_EXCHANGE_URL"].startswith("https://")
    assert "ATP_API_KEY" not in env  # the key is read from Parameter Store
    assert env["ATP_API_KEY_PARAMETER"] == "/atp/construct/exchange-api-key"
    assert env["ATP_PARAMETER_PREFIX"] == "/atp/construct/"
    assert env["ATP_KID"] == "kms-1"
    assert "secretsmanager" not in json.dumps(template.to_json()).lower()


def test_the_function_url_streams_responses(template: Any) -> None:
    _, url = _one(template, "AWS::Lambda::Url")
    assert url["InvokeMode"] == "RESPONSE_STREAM"
    _, function = _one(template, "AWS::Lambda::Function")
    assert function["Timeout"] == 900


def test_routes_context_refuses_local_servers() -> None:
    spec = importlib.util.spec_from_file_location("atp_cdk_app_routes", DEPLOY / "app.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    proxied = {"cmd": "/crm", "mcp": {"url": "https://crm.example/mcp"}}
    assert module.routes_context(json.dumps([proxied])) == [proxied]
    for local in (
        {"cmd": "/shell", "local": "shell", "cwd": "/tmp"},
        {"cmd": "/git", "stdio": {"command": "git-mcp", "cwd": "/tmp"}},
    ):
        with pytest.raises(ValueError, match="local server"):
            module.routes_context([proxied, local])
