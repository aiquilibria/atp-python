"""
Synthesize the stack of hosted Constructs (deploy/aws/hosted.py) and check its template.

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
CERTIFICATE = (
    "arn:aws:acm:eu-central-1:123456789012:certificate/0f1e2d3c-4b5a-6978-8091-a2b3c4d5e6f7"
)
REGISTRAR = "arn:aws:iam::210987654321:role/exchange-hosting"
PQ_POLICY = "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"
CONTEXT = {
    "organization": "acme",
    "certificateArn": CERTIFICATE,
    "exchangeUrl": "https://exchange.aiquilibria.com",
    "registrarArn": REGISTRAR,
    "proofTtlSeconds": 3600,
    "constructs": [
        {"id": "gateway", "name": "Acme gateway", "challengeProbability": 0.1},
        {
            "id": "crm-eu",
            "routes": [
                {"cmd": "/crm/read", "proxy": {"url": "https://crm.test/", "secret": "crm"}}
            ],
        },
    ],
}


def _module() -> Any:
    spec = importlib.util.spec_from_file_location("atp_cdk_hosted", DEPLOY / "hosted.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def hosted() -> Any:
    return _module()


@pytest.fixture(scope="module")
def template(hosted: Any, tmp_path_factory: pytest.TempPathFactory) -> Any:
    app = cdk.App(outdir=str(tmp_path_factory.mktemp("cdk.out")))
    # -c passes the value as its JSON text
    config = hosted.HostedConfig.from_context(json.dumps(CONTEXT))
    stack = hosted.HostedConstructsStack(app, "AtpHosted", config=config)
    return assertions.Template.from_stack(stack)


def _resources(template: Any, kind: str) -> dict[str, Any]:
    return {k: v["Properties"] for k, v in template.find_resources(kind).items()}


def _one(template: Any, kind: str) -> tuple[str, dict[str, Any]]:
    found = _resources(template, kind)
    assert len(found) == 1, found
    return next(iter(found.items()))


def _actions(statement: dict[str, Any]) -> list[str]:
    action = statement["Action"]
    return action if isinstance(action, list) else [action]


def _logical(template: Any, kind: str, prefix: str) -> str:
    found = [k for k in _resources(template, kind) if k.startswith(prefix)]
    assert len(found) == 1, (kind, prefix, found)
    return found[0]


def _role_policy(template: Any, role_id: str) -> list[dict[str, Any]]:
    policies = [
        p["PolicyDocument"]["Statement"]
        for p in _resources(template, "AWS::IAM::Policy").values()
        if {"Ref": role_id} in p["Roles"]
    ]
    assert len(policies) == 1
    return policies[0]


def test_custom_domain_terminates_tls_with_the_pq_policy(template: Any) -> None:
    _, domain = _one(template, "AWS::ApiGateway::DomainName")
    assert domain["DomainName"] == "acme.aiquilibria.net"
    assert domain["SecurityPolicy"] == PQ_POLICY
    assert domain["EndpointAccessMode"] == "STRICT"
    assert domain["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    assert domain["RegionalCertificateArn"] == CERTIFICATE
    _, mapping = _one(template, "AWS::ApiGateway::BasePathMapping")
    assert "BasePath" not in mapping  # the root: /<construct-id>/… reaches the API


def test_pq_policy_is_in_the_api_gateway_model() -> None:
    botocore = pytest.importorskip("botocore.session")
    model = botocore.get_session().get_service_model("apigateway")
    assert PQ_POLICY in model.shape_for("SecurityPolicy").enum
    assert "STRICT" in model.shape_for("EndpointAccessMode").enum


def test_default_endpoint_is_disabled(template: Any) -> None:
    _, api = _one(template, "AWS::ApiGateway::RestApi")
    assert api["DisableExecuteApiEndpoint"] is True
    assert api["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    assert api["SecurityPolicy"] == PQ_POLICY
    assert api["BinaryMediaTypes"] == ["*/*"]
    outputs = json.dumps(template.to_json().get("Outputs", {}))
    assert "execute-api" not in outputs and "amazonaws.com" not in outputs


def test_routes_by_construct_id_to_its_function(template: Any) -> None:
    resources = _resources(template, "AWS::ApiGateway::Resource")
    paths = sorted(r["PathPart"] for r in resources.values())
    assert paths == ["crm-eu", "gateway", "{proxy+}", "{proxy+}"]
    methods = _resources(template, "AWS::ApiGateway::Method")
    assert len(methods) == 4
    for method in methods.values():
        assert method["HttpMethod"] == "ANY"
        assert method["AuthorizationType"] == "NONE"  # signed requests (§7.5)
        assert method["Integration"]["Type"] == "AWS_PROXY"
    for cid, prefix in (("gateway", "GatewayRuntime"), ("crm-eu", "CrmEuRuntime")):
        function_id = _logical(template, "AWS::Lambda::Function", prefix)
        targets = {
            json.dumps(m["Integration"]["Uri"])
            for m in methods.values()
            if function_id in json.dumps(m["Integration"]["Uri"])
        }
        assert len(targets) == 1  # both /<id> and /<id>/{proxy+}
        resource_ids = {
            json.dumps(m["ResourceId"])
            for m in methods.values()
            if function_id in json.dumps(m["Integration"]["Uri"])
        }
        assert len(resource_ids) == 2, (cid, resource_ids)


def test_functions(template: Any) -> None:
    functions = _resources(template, "AWS::Lambda::Function")
    assert {f["FunctionName"] for f in functions.values()} == {"atp-gateway", "atp-crm-eu"}
    for f in functions.values():
        assert f["PackageType"] == "Image"
        assert f["Architectures"] == ["arm64"]
        env = f["Environment"]["Variables"]
        cid = f["FunctionName"].removeprefix("atp-")
        assert env["ATP_CONSTRUCT_URL"] == f"https://acme.aiquilibria.net/{cid}"
        assert env["ATP_PATH_PREFIX"] == f"/{cid}"
        assert env["ATP_TABLE_PREFIX"] == f"{cid}#"
        assert env["ATP_API_KEY_SECRET"] == f"atp/exchange/{cid}/api-key"
        assert env["ATP_SECRET_PREFIX"] == f"atp/construct/{cid}/"
        assert env["ATP_SCHEDULER_GROUP"] == f"atp-{cid}"
        assert env["ATP_PROOF_TTL_SECONDS"] == "3600"
        assert "ATP_API_KEY" not in env
    gateway = next(f for f in functions.values() if f["FunctionName"] == "atp-gateway")
    assert gateway["Environment"]["Variables"]["ATP_CONSTRUCT_NAME"] == "Acme gateway"
    crm = next(f for f in functions.values() if f["FunctionName"] == "atp-crm-eu")
    assert json.loads(crm["Environment"]["Variables"]["ATP_ROUTES"])[0]["cmd"] == "/crm/read"


def test_nothing_is_always_on(template: Any) -> None:
    kinds = set(template.to_json()["Resources"][k]["Type"] for k in template.to_json()["Resources"])
    assert not {k for k in kinds if k.startswith(("AWS::ElasticLoadBalancing", "AWS::ECS::"))}
    assert not {k for k in kinds if k.startswith(("AWS::EC2::", "AWS::RDS::"))}
    _, table = _one(template, "AWS::DynamoDB::Table")
    assert table["BillingMode"] == "PAY_PER_REQUEST"


@pytest.mark.parametrize("prefix", ["Gateway", "CrmEu"])
def test_key_policy_lets_only_the_runtime_role_sign(template: Any, prefix: str) -> None:
    key = _resources(template, "AWS::KMS::Key")[f"{prefix}Key"]
    assert key["KeySpec"] == "ML_DSA_65"
    assert key["KeyUsage"] == "SIGN_VERIFY"
    assert key["EnableKeyRotation"] is False
    role = {"Fn::GetAtt": [_logical(template, "AWS::IAM::Role", f"{prefix}Role"), "Arn"]}
    statements = {s["Sid"]: s for s in key["KeyPolicy"]["Statement"]}
    assert set(statements) == {"AccountAdministers", "RuntimeSigns", "OnlyRuntimeSigns"}

    admin = statements["AccountAdministers"]
    assert admin["Effect"] == "Allow"
    assert all("*" not in a for a in _actions(admin))
    assert "kms:Sign" not in _actions(admin) and "kms:CreateGrant" not in _actions(admin)

    signs = statements["RuntimeSigns"]
    assert signs["Effect"] == "Allow" and signs["Principal"] == {"AWS": role}
    assert sorted(_actions(signs)) == ["kms:GetPublicKey", "kms:Sign"]

    deny = statements["OnlyRuntimeSigns"]
    assert deny["Effect"] == "Deny" and deny["Principal"] == {"AWS": "*"}
    assert _actions(deny) == ["kms:Sign"]
    assert deny["Condition"] == {"ArnNotEquals": {"aws:PrincipalArn": role}}

    allowed_sign = [
        s
        for s in key["KeyPolicy"]["Statement"]
        if s["Effect"] == "Allow" and ({"kms:Sign", "kms:*"} & set(_actions(s)))
    ]
    assert allowed_sign == [signs]


def test_proof_buckets_have_object_lock_in_compliance_mode(template: Any) -> None:
    buckets = _resources(template, "AWS::S3::Bucket")
    assert len(buckets) == 2  # one per Construct
    for bucket in buckets.values():
        assert bucket["ObjectLockEnabled"] is True
        assert bucket["VersioningConfiguration"] == {"Status": "Enabled"}
        lock = bucket["ObjectLockConfiguration"]
        assert lock["ObjectLockEnabled"] == "Enabled"
        assert lock["Rule"]["DefaultRetention"]["Mode"] == "COMPLIANCE"
        public = bucket["PublicAccessBlockConfiguration"]
        assert all(public[k] for k in public)


@pytest.mark.parametrize(("cid", "prefix"), [("gateway", "Gateway"), ("crm-eu", "CrmEu")])
def test_runtime_role_is_least_privilege(template: Any, cid: str, prefix: str) -> None:
    role_id = _logical(template, "AWS::IAM::Role", f"{prefix}Role")
    statements = _role_policy(template, role_id)
    key = {"Fn::GetAtt": [f"{prefix}Key", "Arn"]}
    bucket_id = _logical(template, "AWS::S3::Bucket", f"{prefix}Proofs")
    table_id, _ = _one(template, "AWS::DynamoDB::Table")
    scheduler_role = _logical(template, "AWS::IAM::Role", f"{prefix}SchedulerRole")

    by_action: dict[str, dict[str, Any]] = {}
    for s in statements:
        assert s["Effect"] == "Allow"
        assert s["Resource"] != "*", s
        for a in _actions(s):
            assert "*" not in a, s
            assert a not in by_action, a
            by_action[a] = s
    assert set(by_action) == {
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "s3:GetObject",
        "s3:PutObject",
        "s3:PutObjectRetention",
        "s3:ListBucket",
        "kms:Sign",
        "kms:GetPublicKey",
        "secretsmanager:GetSecretValue",
        "scheduler:CreateSchedule",
        "scheduler:UpdateSchedule",
        "scheduler:DeleteSchedule",
        "iam:PassRole",
    }
    dynamo = by_action["dynamodb:PutItem"]
    assert dynamo["Resource"] == {"Fn::GetAtt": [table_id, "Arn"]}
    assert dynamo["Condition"] == {
        "ForAllValues:StringLike": {"dynamodb:LeadingKeys": [f"{cid}#*"]}
    }
    assert by_action["kms:Sign"]["Resource"] == key
    assert by_action["s3:PutObject"]["Resource"] == {
        "Fn::Join": ["", [{"Fn::GetAtt": [bucket_id, "Arn"]}, "/proofs/*"]]
    }
    assert by_action["s3:ListBucket"]["Resource"] == {"Fn::GetAtt": [bucket_id, "Arn"]}
    secrets = json.dumps(by_action["secretsmanager:GetSecretValue"]["Resource"])
    assert f":secret:atp/construct/{cid}/*" in secrets
    assert f"{prefix}ExchangeApiKey" in secrets
    schedules = json.dumps(by_action["scheduler:CreateSchedule"]["Resource"])
    assert f":schedule/atp-{cid}/*" in schedules
    pass_role = by_action["iam:PassRole"]
    assert pass_role["Resource"] == {"Fn::GetAtt": [scheduler_role, "Arn"]}
    assert pass_role["Condition"] == {
        "StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}
    }

    # The scheduler role invokes only this function, for this schedule group only.
    trust = _resources(template, "AWS::IAM::Role")[scheduler_role]["AssumeRolePolicyDocument"]
    condition = trust["Statement"][0]["Condition"]
    assert condition["ArnEquals"] == {
        "aws:SourceArn": {"Fn::GetAtt": [f"{prefix}Schedules", "Arn"]}
    }
    invoke = _role_policy(template, scheduler_role)
    assert len(invoke) == 1 and invoke[0]["Action"] == "lambda:InvokeFunction"
    assert f":function:atp-{cid}" in json.dumps(invoke[0]["Resource"])


def test_invokers(template: Any) -> None:
    permissions = list(_resources(template, "AWS::Lambda::Permission").values())
    gateway = [p for p in permissions if p["Principal"] == "apigateway.amazonaws.com"]
    assert len(gateway) == 4  # /<id> and /<id>/{proxy+} of each Construct
    for p in gateway:
        assert "/test-invoke-stage/" not in json.dumps(p["SourceArn"])
    registrar = [p for p in permissions if p["Principal"] == REGISTRAR]
    assert len(registrar) == 2
    assert len(permissions) == 6


def test_outputs(template: Any) -> None:
    outputs = template.to_json()["Outputs"]
    domain_id, _ = _one(template, "AWS::ApiGateway::DomainName")
    assert outputs["Hostname"]["Value"] == "acme.aiquilibria.net"
    assert outputs["RegionalDomainName"]["Value"] == {
        "Fn::GetAtt": [domain_id, "RegionalDomainName"]
    }
    assert outputs["RegionalHostedZoneId"]["Value"] == {
        "Fn::GetAtt": [domain_id, "RegionalHostedZoneId"]
    }
    for cid, prefix in (("gateway", "Gateway"), ("crm-eu", "CrmEu")):
        function_id = _logical(template, "AWS::Lambda::Function", f"{prefix}Runtime")
        assert outputs[f"{prefix}FunctionArn"]["Value"] == {"Fn::GetAtt": [function_id, "Arn"]}
        assert outputs[f"{prefix}KeyArn"]["Value"] == {"Fn::GetAtt": [f"{prefix}Key", "Arn"]}
        assert outputs[f"{prefix}Url"]["Value"] == f"https://acme.aiquilibria.net/{cid}"
        assert outputs[f"{prefix}ApiKeySecret"]["Value"] == f"atp/exchange/{cid}/api-key"
    # Public keys are read with kms:GetPublicKey, never output.
    values = json.dumps([o["Value"] for o in outputs.values()])
    assert "PublicKey" not in values and len(outputs) == 4 + 4 * 2


def test_parent_domain_is_a_parameter(hosted: Any) -> None:
    config = hosted.HostedConfig.from_context({**CONTEXT, "parentDomain": "Example.org."})
    assert config.hostname == "acme.example.org"
    assert hosted.HostedConfig.from_context(CONTEXT).hostname == "acme.aiquilibria.net"


@pytest.mark.parametrize(
    "change",
    [
        {"organization": "Acme"},
        {"organization": "-acme"},
        {"parentDomain": "localhost"},
        {"certificateArn": "arn:aws:iam::123456789012:role/x"},
        {"exchangeUrl": "http://exchange.test"},
        {"registrarArn": "exchange"},
        {"constructs": []},
        {"constructs": [{"id": "Gateway"}]},
        {"constructs": [{"id": "a#b"}]},
        {"constructs": [{"id": "a"}, {"id": "a"}]},
        {"constructs": [{"id": "a-1"}, {"id": "a1"}]},  # both output as A1…
    ],
)
def test_config_is_validated(hosted: Any, change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        hosted.HostedConfig.from_context({**CONTEXT, **change})


def test_app_synthesizes_the_self_deploy_stack_without_hosted_context() -> None:
    spec = importlib.util.spec_from_file_location("atp_cdk_app", DEPLOY / "app.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert hasattr(module, "ConstructStack")


@pytest.mark.parametrize("prefix", ["Gateway", "CrmEu"])
def test_runtime_role_is_under_the_guardrail_path(template: Any, prefix: str) -> None:
    # The Exchange's guardrail SCP lets only arn:aws:iam::*:role/atp-construct-runtime/* sign.
    role = _resources(template, "AWS::IAM::Role")[
        _logical(template, "AWS::IAM::Role", f"{prefix}Role")
    ]
    assert role["Path"] == "/atp-construct-runtime/"
