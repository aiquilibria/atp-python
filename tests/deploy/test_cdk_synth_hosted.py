"""
Synthesize the release-time templates of hosted Constructs (deploy/aws/hosted.py,
template contract v4) and check them.

Skipped unless the CDK libraries are importable, for example:

    uv run --with-requirements deploy/aws/requirements.txt --extra dev pytest tests/deploy

Synthesis is local and needs no AWS account: every input is a template parameter.
"""

import hashlib
import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

cdk = pytest.importorskip("aws_cdk")

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy" / "aws"
PQ_POLICY = "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"
VERSION = "0.3.0"
IMAGE = "210987654321.dkr.ecr.eu-central-1.amazonaws.com/atp-construct-runtime@sha256:" + "ab" * 32
USER = "0f8e3c1a-5b2d-4e6f-9a7b-1c2d3e4f5a6b"


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def hosted() -> Any:
    return _load("hosted", DEPLOY / "hosted.py")


@pytest.fixture(scope="module")
def templates(hosted: Any, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return hosted.synthesize(VERSION, IMAGE, str(tmp_path_factory.mktemp("cdk.out")))


@pytest.fixture(scope="module")
def org(templates: dict[str, Any]) -> dict[str, Any]:
    return templates["atp-org.template.json"]


@pytest.fixture(scope="module")
def user(templates: dict[str, Any]) -> dict[str, Any]:
    return templates["atp-user.template.json"]


@pytest.fixture(scope="module")
def construct(templates: dict[str, Any]) -> dict[str, Any]:
    return templates["atp-construct.template.json"]


def _of(template: dict[str, Any], kind: str) -> dict[str, dict[str, Any]]:
    return {
        k: r.get("Properties", {}) for k, r in template["Resources"].items() if r["Type"] == kind
    }


def _one(template: dict[str, Any], kind: str) -> tuple[str, dict[str, Any]]:
    found = _of(template, kind)
    assert len(found) == 1, (kind, found)
    return next(iter(found.items()))


def _actions(statement: dict[str, Any]) -> list[str]:
    action = statement["Action"]
    return action if isinstance(action, list) else [action]


def _policy(template: dict[str, Any], role: str) -> list[dict[str, Any]]:
    policies = [
        p for p in _of(template, "AWS::IAM::Policy").values() if p["Roles"] == [{"Ref": role}]
    ]
    assert len(policies) == 1
    return policies[0]["PolicyDocument"]["Statement"]


# ---------------------------------------------------------------------------
# Deployable through the CloudFormation API alone
# ---------------------------------------------------------------------------


def test_templates_need_neither_cdk_assets_nor_a_bootstrap_stack(
    hosted: Any, templates: dict[str, Any]
) -> None:
    assert set(templates) == {
        "atp-org.template.json",
        "atp-user.template.json",
        "atp-construct.template.json",
    }
    for template in templates.values():
        assert hosted.deployment_problems(template) == []
        text = json.dumps(template)
        assert "BootstrapVersion" not in text and "AssetParameters" not in text
        assert "cdk-" not in text and "Metadata" not in text
        # The one rule: lenient access needs its certificate (organization template).
        assert set(template.get("Rules", {})) <= {"LenientNeedsCertificate"}
        assert not any(
            p.get("Type", "").startswith("AWS::SSM") for p in template["Parameters"].values()
        )
        assert "template contract v4" in template["Description"]
        assert f"atp-python {VERSION}" in template["Description"]
        assert template["Outputs"]["TemplateVersion"]["Value"] == VERSION


def test_deployment_problems_detects_a_cdk_asset_stack(hosted: Any, tmp_path: Path) -> None:
    app_module = _load("atp_cdk_app", DEPLOY / "app.py")  # self-deploy: an image asset
    context = json.loads((DEPLOY / "cdk.json").read_text())["context"]
    app = cdk.App(context=context, outdir=str(tmp_path))
    stack = app_module.ConstructStack(app, "AtpConstruct")
    template = app.synth().get_stack_by_name(stack.stack_name).template
    assert hosted.deployment_problems(template)


def test_parameters(org: dict[str, Any], user: dict[str, Any], construct: dict[str, Any]) -> None:
    # Proof retention is a deployment-time setting: the Exchange passes it to every stack.
    assert set(org["Parameters"]) == {
        "OrganizationSlug",
        "ParentDomain",
        "CertificateArn",
        "ExchangeUrl",
        "ProofRetentionDays",
        "LenientAccess",
        "LenientCertificateArn",
    }
    assert org["Parameters"]["ParentDomain"]["Default"] == "aiquilibria.net"
    assert set(user["Parameters"]) == {"UserId", "OrganizationSlug", "ReassignedRoleArns"}
    assert user["Parameters"]["ReassignedRoleArns"]["Default"] == ""
    assert set(construct["Parameters"]) == {
        "ConstructId",
        "UserId",
        "UserKeyArn",
        "ConstructName",
        "ImageUri",
        "Hostname",
        "StateTableName",
        "ProofBucketName",
        "ExchangeUrl",
        "ChallengeProbability",
        "MemorySize",
        "Routes",
        "ProofTtlSeconds",
        "RegistrarArn",
        "LenientHostname",
    }
    assert construct["Parameters"]["ImageUri"]["Default"] == IMAGE


def test_proof_retention_parameters(org: dict[str, Any], construct: dict[str, Any]) -> None:
    days = org["Parameters"]["ProofRetentionDays"]
    assert days["Type"] == "Number"
    assert (days["Default"], days["MinValue"], days["MaxValue"]) == (31, 2, 3650)
    ttl = construct["Parameters"]["ProofTtlSeconds"]
    assert ttl["Type"] == "Number"
    assert ttl["Default"] == 2592000 == (31 - 1) * 86400  # the default retention allows it
    assert ttl["MinValue"] == 86400
    assert ttl["MaxValue"] == (3650 - 1) * 86400


@pytest.mark.parametrize(
    ("which", "name", "good", "bad"),
    [
        ("org", "OrganizationSlug", ["acme", "a1-b"], ["Acme", "-acme", "a.b", ""]),
        ("org", "ParentDomain", ["aiquilibria.net", "x.example.org"], ["localhost", "Example.org"]),
        (
            "org",
            "CertificateArn",
            ["arn:aws:acm:eu-central-1:123456789012:certificate/0f1e-2d3c"],
            ["arn:aws:iam::123456789012:role/x"],
        ),
        ("org", "ExchangeUrl", ["https://exchange.aiquilibria.com"], ["http://exchange.test"]),
        ("construct", "ConstructId", ["gateway", "crm-eu", "a" * 40], ["Gateway", "a#b", "a" * 41]),
        ("user", "UserId", [USER], [USER.upper(), USER[:-1], "../" + USER, "shared-gateway", ""]),
        ("construct", "UserId", [USER], [USER.upper(), USER + "/x", ""]),
        (
            "construct",
            "UserKeyArn",
            ["arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"],
            ["alias/atp", "arn:aws:kms:eu-central-1:123456789012:alias/atp", ""],
        ),
        (
            "user",
            "ReassignedRoleArns",
            [
                "",
                f"arn:aws:iam::123456789012:role/atp-construct-runtime/{USER}/r-1",
                f"arn:aws:iam::123456789012:role/atp-construct-runtime/{USER}/r-1,"
                f"arn:aws:iam::123456789012:role/atp-construct-runtime/{USER}/r-2",
            ],
            ["arn:aws:iam::123456789012:role/admin", "x"],
        ),
        (
            "construct",
            "ImageUri",
            [IMAGE],
            [IMAGE.split("@")[0] + ":latest", "docker.io/x@sha256:" + "a" * 64],
        ),
        ("construct", "ChallengeProbability", ["0", "0.1", "1"], ["1.5", "-0.1", "x"]),
        (
            "construct",
            "RegistrarArn",
            ["", "arn:aws:iam::210987654321:role/exchange-hosting"],
            ["exchange"],
        ),
    ],
)
def test_parameter_patterns(
    templates: dict[str, Any], which: str, name: str, good: list[str], bad: list[str]
) -> None:
    template = templates[f"atp-{which}.template.json"]
    pattern = re.compile(template["Parameters"][name]["AllowedPattern"])
    assert all(pattern.match(v) for v in good), good
    assert not any(pattern.match(v) for v in bad), bad


def test_image_uri_without_a_release_image_is_required(hosted: Any, tmp_path: Path) -> None:
    templates = hosted.synthesize(VERSION, None, str(tmp_path))
    assert "Default" not in templates["atp-construct.template.json"]["Parameters"]["ImageUri"]
    with pytest.raises(ValueError, match="digest"):
        hosted.synthesize(VERSION, IMAGE.split("@")[0] + ":latest", str(tmp_path / "x"))


# ---------------------------------------------------------------------------
# The organization template
# ---------------------------------------------------------------------------


def test_custom_domain_terminates_tls_with_the_pq_policy(org: dict[str, Any]) -> None:
    domain = _of(org, "AWS::ApiGateway::DomainName")["Domain"]
    assert "Condition" not in org["Resources"]["Domain"]
    assert domain["DomainName"] == {"Fn::Sub": "${OrganizationSlug}.${ParentDomain}"}
    assert domain["SecurityPolicy"] == PQ_POLICY
    assert domain["EndpointAccessMode"] == "STRICT"
    assert domain["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    assert domain["RegionalCertificateArn"] == {"Ref": "CertificateArn"}


def test_pq_policy_is_in_the_api_gateway_model() -> None:
    botocore = pytest.importorskip("botocore.session")
    model = botocore.get_session().get_service_model("apigateway")
    assert PQ_POLICY in model.shape_for("SecurityPolicy").enum
    assert "STRICT" in model.shape_for("EndpointAccessMode").enum


def test_lenient_domain_only_with_lenient_access(org: dict[str, Any]) -> None:
    """LenientAccess "true": <slug>.compat.<parent>, the same policy, its own certificate."""
    access = org["Parameters"]["LenientAccess"]
    assert (access["Default"], access["AllowedValues"]) == ("false", ["true", "false"])
    certificate = org["Parameters"]["LenientCertificateArn"]
    assert certificate["Default"] == ""
    pattern = certificate["AllowedPattern"]
    assert re.match(pattern, "") and not re.match(pattern, "arn:aws:iam::1:role/x")
    assert re.match(pattern, "arn:aws:acm:eu-central-1:123456789012:certificate/ab-12")
    assert org["Conditions"]["LenientOn"] == {"Fn::Equals": [{"Ref": "LenientAccess"}, "true"]}
    rule = org["Rules"]["LenientNeedsCertificate"]
    assert rule["RuleCondition"] == {"Fn::Equals": [{"Ref": "LenientAccess"}, "true"]}
    assert rule["Assertions"][0]["Assert"] == {
        "Fn::Not": [{"Fn::Equals": [{"Ref": "LenientCertificateArn"}, ""]}]
    }

    resource = org["Resources"]["LenientDomain"]
    assert resource["Condition"] == "LenientOn"
    domain = resource["Properties"]
    assert domain["DomainName"] == {"Fn::Sub": "${OrganizationSlug}.compat.${ParentDomain}"}
    assert domain["SecurityPolicy"] == PQ_POLICY
    assert domain["EndpointAccessMode"] == "STRICT"
    assert domain["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    assert domain["RegionalCertificateArn"] == {"Ref": "LenientCertificateArn"}

    outputs = org["Outputs"]
    assert outputs["LenientHostname"]["Value"] == {
        "Fn::If": ["LenientOn", {"Fn::Sub": "${OrganizationSlug}.compat.${ParentDomain}"}, ""]
    }
    assert "Condition" not in outputs["LenientHostname"]  # empty when off
    for name, attribute in (
        ("LenientRegionalDomainName", "RegionalDomainName"),
        ("LenientRegionalHostedZoneId", "RegionalHostedZoneId"),
    ):
        assert outputs[name]["Condition"] == "LenientOn"  # absent when off
        assert outputs[name]["Value"] == {"Fn::GetAtt": ["LenientDomain", attribute]}
    # Off: only the strict domain is deployed (every other resource is unconditional).
    conditional = {k for k, r in org["Resources"].items() if "Condition" in r}
    assert conditional == {"LenientDomain"}


def test_construct_on_the_lenient_address(construct: dict[str, Any]) -> None:
    parameter = construct["Parameters"]["LenientHostname"]
    assert parameter["Default"] == ""
    assert re.match(parameter["AllowedPattern"], "")
    assert re.match(parameter["AllowedPattern"], "acme.compat.aiquilibria.net")
    assert not re.match(parameter["AllowedPattern"], "https://acme.compat.aiquilibria.net")
    assert construct["Conditions"]["HasLenient"] == {
        "Fn::Not": [{"Fn::Equals": [{"Ref": "LenientHostname"}, ""]}]
    }
    resource = construct["Resources"]["LenientMapping"]
    assert resource["Condition"] == "HasLenient" and resource["DependsOn"] == ["Stage"]
    assert resource["Properties"] == {
        "DomainName": {"Ref": "LenientHostname"},
        "BasePath": {"Ref": "ConstructId"},
        "RestApiId": {"Ref": "Api"},
        "Stage": "live",
    }
    _, function = _one(construct, "AWS::Lambda::Function")
    env = function["Environment"]["Variables"]
    assert env["ATP_CONSTRUCT_LENIENT_HOSTS"] == {"Ref": "LenientHostname"}  # empty when off
    assert construct["Outputs"]["LenientUrl"]["Value"] == {
        "Fn::If": ["HasLenient", {"Fn::Sub": "https://${LenientHostname}/${ConstructId}"}, ""]
    }
    # The API Gateway invoke permission covers both mappings (same stage).
    permission = construct["Resources"]["ApiInvokes"]["Properties"]
    assert "/live/*/*" in json.dumps(permission["SourceArn"])


def test_lenient_access_on_and_off_changes_no_other_resource(templates: dict[str, Any]) -> None:
    """LenientAccess and LenientHostname are deploy-time parameters: turning them on or
    off adds or removes only the lenient domain and each Construct's lenient mapping."""
    org, construct = templates["atp-org.template.json"], templates["atp-construct.template.json"]
    conditional = {k: r["Condition"] for k, r in org["Resources"].items() if "Condition" in r}
    assert conditional == {"LenientDomain": "LenientOn"}
    conditional = {k: r["Condition"] for k, r in construct["Resources"].items() if "Condition" in r}
    assert conditional == {"RegistrarInvokes": "HasRegistrar", "LenientMapping": "HasLenient"}


def test_shared_bucket_has_object_lock_and_grants_nothing(org: dict[str, Any]) -> None:
    _, bucket = _one(org, "AWS::S3::Bucket")
    assert bucket["ObjectLockEnabled"] is True
    assert bucket["VersioningConfiguration"] == {"Status": "Enabled"}
    lock = bucket["ObjectLockConfiguration"]
    assert lock["ObjectLockEnabled"] == "Enabled"
    # ProofRetentionDays in COMPLIANCE mode, for the default retention and the lifecycle.
    assert lock["Rule"]["DefaultRetention"] == {
        "Mode": "COMPLIANCE",
        "Days": {"Ref": "ProofRetentionDays"},
    }
    assert all(bucket["PublicAccessBlockConfiguration"].values())
    (rule,) = bucket["LifecycleConfiguration"]["Rules"]
    assert rule["Prefix"] == "proofs/"
    assert rule["ExpirationInDays"] == {"Ref": "ProofRetentionDays"}
    assert org["Resources"]["Proofs"]["DeletionPolicy"] == "Retain"
    # The bucket policy only refuses plain HTTP.
    _, policy = _one(org, "AWS::S3::BucketPolicy")
    assert [s["Effect"] for s in policy["PolicyDocument"]["Statement"]] == ["Deny"]


def test_shared_table(org: dict[str, Any]) -> None:
    _, table = _one(org, "AWS::DynamoDB::Table")
    assert table["BillingMode"] == "PAY_PER_REQUEST"
    assert table["KeySchema"] == [{"AttributeName": "pk", "KeyType": "HASH"}]
    assert table["TimeToLiveSpecification"] == {"AttributeName": "expires_at", "Enabled": True}
    assert org["Resources"]["State"]["DeletionPolicy"] == "Retain"


def test_organization_outputs(org: dict[str, Any]) -> None:
    outputs = org["Outputs"]
    assert set(outputs) == {
        "TemplateVersion",
        "OrganizationSlug",
        "Hostname",
        "RegionalDomainName",
        "RegionalHostedZoneId",
        "StateTableName",
        "StateTableArn",
        "ProofBucketName",
        "ProofBucketArn",
        "ExchangeUrl",
        "LenientHostname",
        "LenientRegionalDomainName",
        "LenientRegionalHostedZoneId",
    }
    assert outputs["RegionalDomainName"]["Value"] == {
        "Fn::GetAtt": ["Domain", "RegionalDomainName"]
    }
    assert outputs["ProofBucketName"]["Value"] == {"Ref": "Proofs"}
    assert outputs["StateTableName"]["Value"] == {"Ref": "State"}
    assert all("Export" not in o for o in outputs.values())  # passed as parameters


def test_nothing_is_always_on(templates: dict[str, Any]) -> None:
    for template in templates.values():
        kinds = {r["Type"] for r in template["Resources"].values()}
        assert not {k for k in kinds if k.startswith(("AWS::ElasticLoadBalancing", "AWS::ECS::"))}
        assert not {k for k in kinds if k.startswith(("AWS::EC2::", "AWS::RDS::"))}


# ---------------------------------------------------------------------------
# The Construct template
# ---------------------------------------------------------------------------


def test_rest_api_is_reached_only_through_the_custom_domain(construct: dict[str, Any]) -> None:
    _, api = _one(construct, "AWS::ApiGateway::RestApi")
    assert api["DisableExecuteApiEndpoint"] is True
    assert api["EndpointConfiguration"] == {"Types": ["REGIONAL"]}
    assert api["SecurityPolicy"] == PQ_POLICY
    assert api["EndpointAccessMode"] == "STRICT"
    assert api["BinaryMediaTypes"] == ["*/*"]
    mapping = _of(construct, "AWS::ApiGateway::BasePathMapping")["Mapping"]
    assert "Condition" not in construct["Resources"]["Mapping"]
    assert mapping == {
        "DomainName": {"Ref": "Hostname"},
        "BasePath": {"Ref": "ConstructId"},
        "RestApiId": {"Ref": "Api"},
        "Stage": "live",
    }
    assert "Stage" in construct["Resources"]["Mapping"]["DependsOn"]
    outputs = json.dumps(construct["Outputs"])
    assert "execute-api" not in outputs and "amazonaws.com" not in outputs


def test_every_path_reaches_the_function(construct: dict[str, Any]) -> None:
    (proxy,) = _of(construct, "AWS::ApiGateway::Resource").values()
    assert proxy["PathPart"] == "{proxy+}"
    methods = _of(construct, "AWS::ApiGateway::Method")
    assert {json.dumps(m["ResourceId"]) for m in methods.values()} == {
        json.dumps({"Fn::GetAtt": ["Api", "RootResourceId"]}),
        json.dumps({"Ref": "ProxyResource"}),
    }
    for method in methods.values():
        assert method["HttpMethod"] == "ANY"
        assert method["AuthorizationType"] == "NONE"  # signed requests (§7.5)
        assert method["Integration"]["Type"] == "AWS_PROXY"
        assert '"Runtime", "Arn"' in json.dumps(method["Integration"]["Uri"])
        # Response streaming (spec v0.3 §7.8): InvokeWithResponseStream's URI.
        assert method["Integration"]["ResponseTransferMode"] == "STREAM"
        uri = json.dumps(method["Integration"]["Uri"])
        assert "lambda:path/2021-11-15/functions/${Function}/response-streaming-invocations" in uri
    (deployment,) = [k for k in construct["Resources"] if k.startswith("Deployment")]
    assert set(construct["Resources"][deployment]["DependsOn"]) == {"RootMethod", "ProxyMethod"}
    invokes = _of(construct, "AWS::Lambda::Permission")["ApiInvokes"]
    assert invokes["Principal"] == "apigateway.amazonaws.com"
    assert "/live/*/*" in json.dumps(invokes["SourceArn"])


def test_each_release_redeploys_the_stage(
    hosted: Any, construct: dict[str, Any], tmp_path: Path
) -> None:
    other = hosted.synthesize("0.3.1", IMAGE, str(tmp_path))["atp-construct.template.json"]
    first = [k for k in construct["Resources"] if k.startswith("Deployment")]
    second = [k for k in other["Resources"] if k.startswith("Deployment")]
    assert first != second
    assert other["Resources"]["Stage"]["Properties"]["DeploymentId"] == {"Ref": second[0]}
    # Every other logical id is stable across releases: an upgrade replaces nothing else.
    assert set(construct["Resources"]) - set(first) == set(other["Resources"]) - set(second)


def test_function(construct: dict[str, Any]) -> None:
    _, function = _one(construct, "AWS::Lambda::Function")
    assert function["PackageType"] == "Image"
    assert function["Code"] == {"ImageUri": {"Ref": "ImageUri"}}
    assert function["Architectures"] == ["arm64"]
    assert function["FunctionName"] == {"Fn::Sub": "atp-${ConstructId}"}
    assert function["Role"] == {"Fn::GetAtt": ["RuntimeRole", "Arn"]}
    assert construct["Resources"]["Runtime"]["DependsOn"] == ["RuntimePolicy"]
    assert function["LoggingConfig"]["LogGroup"] == {"Ref": "Logs"}
    env = function["Environment"]["Variables"]
    assert env["ATP_CONSTRUCT_URL"] == {"Fn::Sub": "https://${Hostname}/${ConstructId}"}
    assert env["ATP_PATH_PREFIX"] == {"Fn::Sub": "/${ConstructId}"}
    assert env["ATP_TABLE"] == {"Ref": "StateTableName"}
    assert env["ATP_TABLE_PREFIX"] == {"Fn::Sub": "${ConstructId}#"}
    assert env["ATP_BUCKET"] == {"Ref": "ProofBucketName"}
    assert env["ATP_PROOF_PREFIX"] == {"Fn::Sub": "proofs/${ConstructId}/"}
    assert env["ATP_API_KEY_PARAMETER"] == {"Fn::Sub": "/atp/${UserId}/exchange-api-key"}
    assert env["ATP_PARAMETER_PREFIX"] == {"Fn::Sub": "/atp/${UserId}/${ConstructId}/"}
    assert env["ATP_KMS_KEY_ID"] == {"Ref": "UserKeyArn"}
    assert env["ATP_PROOF_TTL_SECONDS"] == {"Ref": "ProofTtlSeconds"}
    assert env["ATP_SCHEDULER_GROUP"] == {"Fn::Sub": "atp-${ConstructId}"}
    assert env["ATP_ROUTES"] == {"Ref": "Routes"}
    assert env["ATP_CONSTRUCT_NAME"] == {
        "Fn::If": ["HasName", {"Ref": "ConstructName"}, {"Ref": "ConstructId"}]
    }
    assert "ATP_KID" not in env  # derived from the key, so a key change needs no kid
    assert "ATP_API_KEY" not in env
    _, logs = _one(construct, "AWS::Logs::LogGroup")
    assert logs["LogGroupName"] == {"Fn::Sub": "/aws/lambda/atp-${ConstructId}"}


def test_user_key_policy_lets_only_the_members_runtime_roles_sign(user: dict[str, Any]) -> None:
    _, key = _one(user, "AWS::KMS::Key")
    assert key["KeySpec"] == "ML_DSA_65"
    assert key["KeyUsage"] == "SIGN_VERIFY"
    assert key["EnableKeyRotation"] is False
    # Deleting the user stack schedules deletion in the shortest window; a replacement
    # keeps the old key.
    assert key["PendingWindowInDays"] == 7
    assert user["Resources"]["Key"]["DeletionPolicy"] == "Delete"
    assert user["Resources"]["Key"]["UpdateReplacePolicy"] == "Retain"
    root = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}
    statements = key["KeyPolicy"]["Statement"]
    assert len(statements) == 3
    admin, owner, reassigned = statements

    assert admin["Sid"] == "AccountAdministers" and admin["Effect"] == "Allow"
    assert admin["Principal"] == {"AWS": root}
    assert all("*" not in a for a in _actions(admin))
    for action in ("kms:Sign", "kms:GetPublicKey", "kms:CreateGrant"):
        assert action not in _actions(admin)

    # Only roles under /atp-construct-runtime/<UserId>/: one member's Construct cannot
    # sign as another's, and the policy holds before any such role exists.
    assert owner["Sid"] == "OwnerRuntimesSign" and owner["Effect"] == "Allow"
    assert owner["Principal"] == {"AWS": root}
    assert sorted(_actions(owner)) == ["kms:GetPublicKey", "kms:Sign"]
    assert owner["Condition"] == {
        "ArnLike": {
            "aws:PrincipalArn": {
                "Fn::Sub": (
                    "arn:${AWS::Partition}:iam::${AWS::AccountId}"
                    ":role/atp-construct-runtime/${UserId}/*"
                )
            }
        }
    }

    # During a reassignment only: the named runtime roles, or nothing.
    condition, statement, otherwise = reassigned["Fn::If"]
    assert condition == "HasReassigned" and otherwise == {"Ref": "AWS::NoValue"}
    assert statement["Principal"] == {"AWS": {"Fn::Split": [",", {"Ref": "ReassignedRoleArns"}]}}
    assert sorted(_actions(statement)) == ["kms:GetPublicKey", "kms:Sign"]
    assert user["Conditions"]["HasReassigned"] == {
        "Fn::Not": [{"Fn::Equals": [{"Ref": "ReassignedRoleArns"}, ""]}]
    }
    # No statement other than these two lets anyone sign.
    signers = [s for s in statements if "kms:Sign" in json.dumps(s)]
    assert signers == [owner, reassigned]
    _, alias = _one(user, "AWS::KMS::Alias")
    assert alias["AliasName"] == {"Fn::Sub": "alias/atp/${OrganizationSlug}/${UserId}"}


def test_user_template_holds_no_secret(user: dict[str, Any]) -> None:
    # The Exchange writes the API key parameter (a SecureString, which CloudFormation
    # cannot create); the template only names it.
    kinds = {r["Type"] for r in user["Resources"].values()}
    assert kinds == {"AWS::KMS::Key", "AWS::KMS::Alias"}
    outputs = user["Outputs"]
    assert set(outputs) == {
        "TemplateVersion",
        "UserId",
        "KeyArn",
        "RuntimeRolePath",
        "ApiKeyParameterName",
    }
    assert outputs["KeyArn"]["Value"] == {"Fn::GetAtt": ["Key", "Arn"]}
    assert outputs["RuntimeRolePath"]["Value"] == {"Fn::Sub": "/atp-construct-runtime/${UserId}/"}
    assert outputs["ApiKeyParameterName"]["Value"] == {"Fn::Sub": "/atp/${UserId}/exchange-api-key"}
    assert all("Export" not in o for o in outputs.values())


def test_no_secrets_manager_and_no_construct_key(templates: dict[str, Any]) -> None:
    for template in templates.values():
        assert "secretsmanager" not in json.dumps(template).lower()
        kinds = [r["Type"] for r in template["Resources"].values()]
        assert not any(k.startswith("AWS::SecretsManager::") for k in kinds)
        assert "AWS::SSM::Parameter" not in kinds
    construct = templates["atp-construct.template.json"]
    assert not any(r["Type"].startswith("AWS::KMS::") for r in construct["Resources"].values())


def test_runtime_role_is_under_the_members_path(construct: dict[str, Any]) -> None:
    # The Exchange's guardrail SCP lets only arn:aws:iam::*:role/atp-construct-runtime/*
    # sign; the member's key, only roles under /atp-construct-runtime/<UserId>/.
    role = _of(construct, "AWS::IAM::Role")["RuntimeRole"]
    assert role["Path"] == {"Fn::Sub": "/atp-construct-runtime/${UserId}/"}
    assert "RoleName" not in role


def test_runtime_role_is_least_privilege(construct: dict[str, Any]) -> None:
    by_action: dict[str, dict[str, Any]] = {}
    for s in _policy(construct, "RuntimeRole"):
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
        "kms:Sign",
        "kms:GetPublicKey",
        "ssm:GetParameter",
        "scheduler:CreateSchedule",
        "scheduler:UpdateSchedule",
        "scheduler:DeleteSchedule",
        "iam:PassRole",
    }
    dynamo = by_action["dynamodb:PutItem"]
    assert dynamo["Resource"] == {
        "Fn::Sub": (
            "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}"
            ":table/${StateTableName}"
        )
    }
    assert dynamo["Condition"] == {
        "ForAllValues:StringLike": {"dynamodb:LeadingKeys": [{"Fn::Sub": "${ConstructId}#*"}]}
    }
    # Objects under its prefix only; no s3:ListBucket (Proof existence is in the table).
    for action in ("s3:GetObject", "s3:PutObject", "s3:PutObjectRetention"):
        assert by_action[action]["Resource"] == {
            "Fn::Sub": "arn:${AWS::Partition}:s3:::${ProofBucketName}/proofs/${ConstructId}/*"
        }
    assert by_action["kms:Sign"]["Resource"] == {"Ref": "UserKeyArn"}
    # Its member's API key and the credentials under its id only; no GetParametersByPath (which
    # is authorized on the path asked for) and no KMS permission for the AWS managed
    # key aws/ssm (it decrypts for the account's principals through SSM).
    parameter = "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter"
    assert by_action["ssm:GetParameter"]["Resource"] == [
        {"Fn::Sub": parameter + "/atp/${UserId}/exchange-api-key"},
        {"Fn::Sub": parameter + "/atp/${UserId}/${ConstructId}/*"},
    ]
    assert "kms:Decrypt" not in by_action
    schedules = json.dumps(by_action["scheduler:CreateSchedule"]["Resource"])
    assert ":schedule/atp-${ConstructId}/*" in schedules
    pass_role = by_action["iam:PassRole"]
    assert pass_role["Resource"] == {"Fn::GetAtt": ["SchedulerRole", "Arn"]}
    assert pass_role["Condition"] == {
        "StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}
    }


def test_no_list_bucket_anywhere(templates: dict[str, Any]) -> None:
    for template in templates.values():
        assert "s3:ListBucket" not in json.dumps(template)
        policies = json.dumps(list(_of(template, "AWS::IAM::Policy").values()))
        assert '"s3:*"' not in policies


def test_scheduler_role_invokes_only_this_function(construct: dict[str, Any]) -> None:
    trust = _of(construct, "AWS::IAM::Role")["SchedulerRole"]["AssumeRolePolicyDocument"]
    condition = trust["Statement"][0]["Condition"]
    assert condition["ArnEquals"] == {"aws:SourceArn": {"Fn::GetAtt": ["Schedules", "Arn"]}}
    (invoke,) = _policy(construct, "SchedulerRole")
    assert invoke["Action"] == "lambda:InvokeFunction"
    assert ":function:atp-${ConstructId}" in json.dumps(invoke["Resource"])
    _, group = _one(construct, "AWS::Scheduler::ScheduleGroup")
    assert group["Name"] == {"Fn::Sub": "atp-${ConstructId}"}


def test_registrar_may_invoke_when_set(construct: dict[str, Any]) -> None:
    registrar = construct["Resources"]["RegistrarInvokes"]
    assert registrar["Condition"] == "HasRegistrar"
    assert registrar["Properties"]["Principal"] == {"Ref": "RegistrarArn"}
    assert construct["Conditions"]["HasRegistrar"] == {
        "Fn::Not": [{"Fn::Equals": [{"Ref": "RegistrarArn"}, ""]}]
    }


def test_construct_outputs(construct: dict[str, Any]) -> None:
    outputs = construct["Outputs"]
    assert set(outputs) == {
        "TemplateVersion",
        "ConstructId",
        "Url",
        "FunctionName",
        "FunctionArn",
        "ParameterPathPrefix",
        "RuntimeRoleArn",
        "RestApiId",
        "ScheduleGroupName",
        "LenientUrl",
    }
    assert outputs["Url"]["Value"] == {"Fn::Sub": "https://${Hostname}/${ConstructId}"}
    assert outputs["FunctionArn"]["Value"] == {"Fn::GetAtt": ["Runtime", "Arn"]}
    assert outputs["ParameterPathPrefix"]["Value"] == {"Fn::Sub": "/atp/${UserId}/${ConstructId}/"}
    # Public keys are read with kms:GetPublicKey, never output.
    assert "PublicKey" not in json.dumps([o["Value"] for o in outputs.values()])


# ---------------------------------------------------------------------------
# The release script and the self-deploy stack
# ---------------------------------------------------------------------------


def test_release_script_writes_templates_and_manifest(tmp_path: Path) -> None:
    script = _load("release_templates", ROOT / "scripts" / "release_templates.py")
    target = script.release(VERSION, IMAGE, tmp_path)
    assert target == tmp_path / VERSION
    assert sorted(p.name for p in target.iterdir()) == [
        "atp-construct.template.json",
        "atp-org.template.json",
        "atp-user.template.json",
        "manifest.json",
    ]
    manifest = json.loads((target / "manifest.json").read_text())
    assert manifest["template_contract"] == "4"
    assert manifest["templates"] == {
        "organization": "atp-org.template.json",
        "user": "atp-user.template.json",
        "construct": "atp-construct.template.json",
    }
    assert set(manifest["sha256"]) == set(manifest["templates"].values())
    assert manifest["image_uri"] == IMAGE
    assert manifest["image_digest"] == "sha256:" + "ab" * 32
    for name, digest in manifest["sha256"].items():
        assert hashlib.sha256((target / name).read_bytes()).hexdigest() == digest
    construct = json.loads((target / "atp-construct.template.json").read_text())
    assert construct["Parameters"]["ImageUri"]["Default"] == IMAGE
    with pytest.raises(ValueError):
        script.release("latest", IMAGE, tmp_path)


def test_app_synthesizes_the_self_deploy_stack() -> None:
    module = _load("atp_cdk_app", DEPLOY / "app.py")
    assert hasattr(module, "ConstructStack")


def test_the_function_streams_for_up_to_fifteen_minutes(construct: dict[str, Any]) -> None:
    function = construct["Resources"]["Runtime"]["Properties"]
    assert function["Timeout"] == 900
    lease = int(function["Environment"]["Variables"]["ATP_STREAM_LEASE_SECONDS"])
    assert 0 < lease < function["Timeout"]
