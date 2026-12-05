"""
AWS CDK stack for hosted Constructs: one stack per organization account, N Constructs
behind one hostname, everything pay-per-use (no load balancer, no container service).

Clients reach ``https://<organization>.<parentDomain>/<construct-id>/…`` through the
Exchange's TLS passthrough (routed by SNI, never decrypted) to this account's API
Gateway REST API, where TLS terminates on a REGIONAL custom domain with a hybrid
post-quantum security policy (X25519MLKEM768, spec §7.7). A Lambda proxy integration
routes ``/<construct-id>`` and everything below it to that Construct's function.

Shared by the Constructs of the organization:

- The REST API (its default ``execute-api`` endpoint disabled, so callers cannot
  bypass the custom domain) and the custom domain with a root base path mapping.
- DynamoDB table (partition key ``pk``, TTL ``expires_at``); each Construct keeps
  its items under ``<construct-id>#`` and IAM confines it there
  (``dynamodb:LeadingKeys``).

Per Construct ``<id>``:

- KMS key ``ML_DSA_65`` (``SIGN_VERIFY``) whose key policy lets only the Construct's
  runtime role sign (the account administers the key but cannot sign with it).
- Runtime role (least privilege) and the Lambda function ``atp-<id>`` (container
  image of this repository, ``Dockerfile``, arm64).
- S3 bucket with Object Lock in ``COMPLIANCE`` mode for its Proofs. A bucket per
  Construct, not a prefix in a shared bucket: a missing Proof must read as
  ``NoSuchKey``, which needs ``s3:ListBucket`` on the bucket, and that permission
  cannot be confined to a prefix for ``GetObject``.
- Secrets Manager: the Exchange API key at ``atp/exchange/<id>/api-key`` and the
  credentials of proxied services under ``atp/construct/<id>/``.
- EventBridge Scheduler: the schedule group ``atp-<id>`` and a role that may invoke
  only this function, for schedules from that group only.

Configure with the context value ``atp:hosted`` (an object in ``cdk.json``, or its
JSON with ``-c``); see ``HOSTED.md`` for the parameters, outputs, and the
registration contract. The stack is environment-agnostic: synthesis performs no
lookups against AWS.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aws_cdk as cdk
from aws_cdk import Duration, RemovalPolicy, Stack
from aws_cdk import aws_apigateway as apigw
from aws_cdk import aws_certificatemanager as acm
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ecr_assets as ecr_assets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_scheduler as scheduler
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

REPO_ROOT = str(Path(__file__).resolve().parents[2])

# Hybrid ML-KEM (X25519MLKEM768) on TLS 1.3, TLS 1.2 with forward-secret suites only.
# Emitted as "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09" (botocore apigateway model).
SECURITY_POLICY = apigw.SecurityPolicy.TLS13_1_2_PFS_PQ_2025_09
SECURITY_POLICY_NAME = "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"
STAGE = "live"
KID = "kms-1"
DEFAULT_PARENT_DOMAIN = "aiquilibria.net"
DEFAULT_PROOF_TTL = 7776000  # 90 days

DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
CONSTRUCT_ID = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")
CERTIFICATE_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:certificate/[A-Za-z0-9-]+$")

# The account administers each key but cannot sign with it (nor grant signing).
KEY_ADMIN_ACTIONS = [
    "kms:CancelKeyDeletion",
    "kms:CreateAlias",
    "kms:DeleteAlias",
    "kms:DescribeKey",
    "kms:DisableKey",
    "kms:EnableKey",
    "kms:GetKeyPolicy",
    "kms:GetPublicKey",
    "kms:ListAliases",
    "kms:ListGrants",
    "kms:ListKeyPolicies",
    "kms:ListResourceTags",
    "kms:PutKeyPolicy",
    "kms:RetireGrant",
    "kms:RevokeGrant",
    "kms:ScheduleKeyDeletion",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:UpdateAlias",
    "kms:UpdateKeyDescription",
    "kms:Verify",
]


# IAM path of Construct runtime roles; the Exchange's guardrail SCP matches
# arn:aws:iam::*:role/atp-construct-runtime/* (aqlbr HOSTED_RUNTIME_ROLE_PATTERN).
RUNTIME_ROLE_PATH = "/atp-construct-runtime/"


@dataclass(frozen=True)
class HostedConstruct:
    """One Construct of the organization."""

    id: str
    name: str
    routes: list[Any] = field(default_factory=list)
    challenge_probability: float = 0.0
    memory_size: int = 512

    @property
    def logical(self) -> str:
        """The id in CloudFormation logical ids and output names (``gateway-eu`` → ``GatewayEu``)."""
        return "".join(part[:1].upper() + part[1:] for part in self.id.split("-"))


@dataclass(frozen=True)
class HostedConfig:
    """The ``atp:hosted`` context value."""

    organization: str
    certificate_arn: str
    exchange_url: str
    constructs: list[HostedConstruct]
    parent_domain: str = DEFAULT_PARENT_DOMAIN
    proof_ttl_seconds: int = DEFAULT_PROOF_TTL
    registrar_arn: str | None = None

    @property
    def hostname(self) -> str:
        return f"{self.organization}.{self.parent_domain}"

    @classmethod
    def from_context(cls, value: object) -> "HostedConfig":
        raw = json.loads(value) if isinstance(value, str) else value
        if not isinstance(raw, dict):
            raise ValueError("The context value atp:hosted is an object (or its JSON)")
        organization = str(raw.get("organization", ""))
        if not DNS_LABEL.match(organization):
            raise ValueError(f"organization {organization!r} is not a DNS label")
        parent = str(raw.get("parentDomain") or DEFAULT_PARENT_DOMAIN).lower().rstrip(".")
        if not all(DNS_LABEL.match(label) for label in parent.split(".")) or "." not in parent:
            raise ValueError(f"parentDomain {parent!r} is not a domain name")
        certificate = str(raw.get("certificateArn", ""))
        if not CERTIFICATE_ARN.match(certificate):
            raise ValueError("certificateArn is the ARN of an ACM certificate")
        exchange_url = str(raw.get("exchangeUrl", ""))
        if not exchange_url.startswith("https://"):
            raise ValueError("exchangeUrl is an https URL")
        registrar = raw.get("registrarArn")
        if registrar is not None and not re.match(r"^arn:aws[a-z-]*:iam::\d{12}:", str(registrar)):
            raise ValueError("registrarArn is the ARN of an IAM principal")
        entries = raw.get("constructs")
        if not isinstance(entries, list) or not entries:
            raise ValueError("constructs lists at least one Construct")
        constructs = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("each Construct is an object")
            cid = str(entry.get("id", ""))
            if not CONSTRUCT_ID.match(cid):
                raise ValueError(f"Construct id {cid!r}: 1-40 of a-z, 0-9, and inner hyphens")
            routes = entry.get("routes", [])
            routes = json.loads(routes) if isinstance(routes, str) else routes
            if not isinstance(routes, list):
                raise ValueError(f"routes of {cid} is a list")
            constructs.append(
                HostedConstruct(
                    id=cid,
                    name=str(entry.get("name") or cid),
                    routes=routes,
                    challenge_probability=float(entry.get("challengeProbability", 0)),
                    memory_size=int(entry.get("memorySize", 512)),
                )
            )
        ids = [c.id for c in constructs]
        if len(set(ids)) != len(ids):
            raise ValueError("Construct ids are distinct")
        logical = [c.logical for c in constructs]
        if len(set(logical)) != len(logical):
            raise ValueError(f"Construct ids map to the same output names: {logical}")
        return cls(
            organization=organization,
            certificate_arn=certificate,
            exchange_url=exchange_url,
            constructs=constructs,
            parent_domain=parent,
            proof_ttl_seconds=int(raw.get("proofTtlSeconds", DEFAULT_PROOF_TTL)),
            registrar_arn=str(registrar) if registrar is not None else None,
        )


def api_key_secret(cid: str) -> str:
    return f"atp/exchange/{cid}/api-key"


def secret_prefix(cid: str) -> str:
    return f"atp/construct/{cid}/"


def schedule_group(cid: str) -> str:
    return f"atp-{cid}"


def function_name(cid: str) -> str:
    return f"atp-{cid}"


class HostedConstructsStack(Stack):
    """The Constructs of one organization, in its account (see the module docstring)."""

    def __init__(
        self, scope: Construct, construct_id: str, *, config: HostedConfig, **kwargs: Any
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config

        table = dynamodb.Table(
            self,
            "State",
            partition_key=dynamodb.Attribute(name="pk", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="expires_at",
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True
            ),
            removal_policy=RemovalPolicy.RETAIN,
        )

        api = apigw.RestApi(
            self,
            "Api",
            rest_api_name=f"atp-{config.organization}",
            description=f"ATP Constructs of {config.organization}",
            endpoint_types=[apigw.EndpointType.REGIONAL],
            # Only the custom domain serves the API: its TLS is post-quantum.
            disable_execute_api_endpoint=True,
            # Bodies reach the function as their exact bytes (base64), which a
            # digest-bound signed request needs (§7.5).
            binary_media_types=["*/*"],
            cloud_watch_role=False,
            deploy_options=apigw.StageOptions(stage_name=STAGE),
        )
        api.node.try_remove_child("Endpoint")  # the execute-api URL, disabled above
        rest_api = api.node.default_child
        assert isinstance(rest_api, apigw.CfnRestApi)
        rest_api.security_policy = SECURITY_POLICY_NAME
        rest_api.endpoint_access_mode = "STRICT"

        domain = apigw.DomainName(
            self,
            "Domain",
            domain_name=config.hostname,
            certificate=acm.Certificate.from_certificate_arn(
                self, "Certificate", config.certificate_arn
            ),
            endpoint_type=apigw.EndpointType.REGIONAL,
            security_policy=SECURITY_POLICY,
            # SNI and Host must name this domain (the passthrough keeps both).
            endpoint_access_mode=apigw.EndpointAccessMode.STRICT,
        )
        apigw.BasePathMapping(
            self, "Mapping", domain_name=domain, rest_api=api, stage=api.deployment_stage
        )

        cdk.CfnOutput(self, "Hostname", value=config.hostname)
        cdk.CfnOutput(
            self,
            "RegionalDomainName",
            value=domain.domain_name_alias_domain_name,
            description="Upstream of the TLS passthrough (API Gateway regional domain)",
        )
        cdk.CfnOutput(
            self,
            "RegionalHostedZoneId",
            value=domain.domain_name_alias_hosted_zone_id,
            description="Hosted zone id of the regional domain (for an alias record)",
        )
        cdk.CfnOutput(self, "StateTable", value=table.table_name)

        image = lambda_.DockerImageCode.from_image_asset(
            REPO_ROOT,
            file="deploy/aws/Dockerfile",
            platform=ecr_assets.Platform.LINUX_ARM64,
            ignore_mode=cdk.IgnoreMode.DOCKER,  # the repository's .dockerignore
        )
        for hosted in config.constructs:
            self._construct(hosted, api, table, image)

    def _construct(
        self,
        hosted: HostedConstruct,
        api: apigw.RestApi,
        table: dynamodb.Table,
        image: lambda_.DockerImageCode,
    ) -> None:
        config = self.config
        cid, logical = hosted.id, hosted.logical
        name = function_name(cid)
        group_name = schedule_group(cid)
        function_arn = self.format_arn(
            service="lambda",
            resource="function",
            resource_name=name,
            arn_format=cdk.ArnFormat.COLON_RESOURCE_NAME,
        )

        role = iam.Role(
            self,
            f"{logical}Role",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description=f"Runtime of the ATP Construct {cid}",
            # The organization's guardrail SCP lets only roles under this path sign with KMS.
            path=RUNTIME_ROLE_PATH,
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole"
                )
            ],
        )

        key = kms.CfnKey(
            self,
            f"{logical}Key",
            description=f"ATP Construct {cid} registered key (ML-DSA-65)",
            key_spec="ML_DSA_65",
            key_usage="SIGN_VERIFY",
            enable_key_rotation=False,  # rotation is a key change at the Exchange (§4.6)
            key_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AccountAdministers",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:{self.partition}:iam::{self.account}:root"},
                        "Action": KEY_ADMIN_ACTIONS,
                        "Resource": "*",
                    },
                    {
                        "Sid": "RuntimeSigns",
                        "Effect": "Allow",
                        "Principal": {"AWS": role.role_arn},
                        "Action": ["kms:Sign", "kms:GetPublicKey"],
                        "Resource": "*",
                    },
                    {
                        "Sid": "OnlyRuntimeSigns",
                        "Effect": "Deny",
                        "Principal": {"AWS": "*"},
                        "Action": "kms:Sign",
                        "Resource": "*",
                        "Condition": {"ArnNotEquals": {"aws:PrincipalArn": role.role_arn}},
                    },
                ],
            },
        )
        key.apply_removal_policy(RemovalPolicy.RETAIN)

        proofs = s3.Bucket(
            self,
            f"{logical}Proofs",
            object_lock_enabled=True,
            versioned=True,
            object_lock_default_retention=s3.ObjectLockRetention.compliance(Duration.days(1)),
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[
                # Each Proof is retained until its expires_at; the lifecycle then
                # removes it (Challenges are answered -32002, §12.2). Lifecycle rules
                # count whole days: the retention rounded up, plus one.
                s3.LifecycleRule(
                    expiration=Duration.days(-(-config.proof_ttl_seconds // 86400) + 1),
                    noncurrent_version_expiration=Duration.days(1),
                )
            ],
        )

        api_key = secretsmanager.Secret(
            self,
            f"{logical}ExchangeApiKey",
            secret_name=api_key_secret(cid),
            description=f"ATP Exchange API key of the Construct {cid} (set by the Exchange)",
        )

        group = scheduler.CfnScheduleGroup(self, f"{logical}Schedules", name=group_name)
        scheduler_role = iam.Role(
            self,
            f"{logical}SchedulerRole",
            assumed_by=iam.ServicePrincipal(
                "scheduler.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnEquals": {"aws:SourceArn": group.attr_arn},
                },
            ),
            description=f"EventBridge Scheduler invokes the ATP Construct {cid}",
        )
        scheduler_role.add_to_policy(
            iam.PolicyStatement(actions=["lambda:InvokeFunction"], resources=[function_arn])
        )

        function = lambda_.DockerImageFunction(
            self,
            f"{logical}Runtime",
            function_name=name,
            code=image,
            role=role,
            architecture=lambda_.Architecture.ARM_64,
            memory_size=hosted.memory_size,
            timeout=Duration.seconds(60),
            log_group=logs.LogGroup(
                self,
                f"{logical}Logs",
                log_group_name=f"/aws/lambda/{name}",
                retention=logs.RetentionDays.THREE_MONTHS,
                removal_policy=RemovalPolicy.DESTROY,
            ),
            environment={
                "ATP_EXCHANGE_URL": config.exchange_url,
                "ATP_CONSTRUCT_NAME": hosted.name,
                "ATP_CONSTRUCT_URL": f"https://{config.hostname}/{cid}",
                "ATP_PATH_PREFIX": f"/{cid}",
                "ATP_API_KEY_SECRET": api_key_secret(cid),
                "ATP_SECRET_PREFIX": secret_prefix(cid),
                "ATP_TABLE": table.table_name,
                "ATP_TABLE_PREFIX": f"{cid}#",
                "ATP_BUCKET": proofs.bucket_name,
                "ATP_KMS_KEY_ID": key.attr_arn,
                "ATP_KID": KID,
                "ATP_ROUTES": json.dumps(hosted.routes),
                "ATP_SCHEDULER_ROLE_ARN": scheduler_role.role_arn,
                "ATP_SCHEDULER_GROUP": group_name,
                "ATP_PROOF_TTL_SECONDS": str(config.proof_ttl_seconds),
                "ATP_CHALLENGE_PROBABILITY": str(hosted.challenge_probability),
            },
        )

        # Least privilege: exactly the calls of atp.construct.aws, on this Construct's
        # resources (and to its keys of the shared table).
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["dynamodb:GetItem", "dynamodb:PutItem"],
                resources=[table.table_arn],
                conditions={"ForAllValues:StringLike": {"dynamodb:LeadingKeys": [f"{cid}#*"]}},
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["s3:GetObject", "s3:PutObject", "s3:PutObjectRetention"],
                resources=[proofs.arn_for_objects("proofs/*")],
            )
        )
        role.add_to_policy(  # a missing Proof reads as NoSuchKey, not AccessDenied
            iam.PolicyStatement(actions=["s3:ListBucket"], resources=[proofs.bucket_arn])
        )
        role.add_to_policy(
            iam.PolicyStatement(actions=["kms:Sign", "kms:GetPublicKey"], resources=[key.attr_arn])
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["secretsmanager:GetSecretValue"],
                resources=[
                    api_key.secret_arn,
                    self.format_arn(
                        service="secretsmanager",
                        resource="secret",
                        resource_name=secret_prefix(cid) + "*",
                        arn_format=cdk.ArnFormat.COLON_RESOURCE_NAME,
                    ),
                ],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=[
                    "scheduler:CreateSchedule",
                    "scheduler:UpdateSchedule",
                    "scheduler:DeleteSchedule",
                ],
                resources=[
                    self.format_arn(
                        service="scheduler",
                        resource="schedule",
                        resource_name=f"{group_name}/*",
                    )
                ],
            )
        )
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["iam:PassRole"],
                resources=[scheduler_role.role_arn],
                conditions={"StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}},
            )
        )

        # /<id> and everything below it; the path reaches the function unchanged.
        integration = apigw.LambdaIntegration(function, proxy=True, allow_test_invoke=False)
        resource = api.root.add_resource(cid)
        resource.add_method("ANY", integration)
        resource.add_resource("{proxy+}").add_method("ANY", integration)

        if config.registrar_arn:  # the one-shot registration (HOSTED.md)
            function.add_permission(
                f"{logical}Registrar",
                principal=iam.ArnPrincipal(config.registrar_arn),
                action="lambda:InvokeFunction",
            )

        cdk.CfnOutput(
            self,
            f"{logical}Url",
            value=f"https://{config.hostname}/{cid}",
            description=f"Construct {cid}: registered url",
        )
        cdk.CfnOutput(
            self,
            f"{logical}FunctionArn",
            value=function.function_arn,
            description=f"Construct {cid}: function (invoke with the register event)",
        )
        cdk.CfnOutput(
            self,
            f"{logical}KeyArn",
            value=key.attr_arn,
            description=f"Construct {cid}: ML-DSA-65 key (public key by kms:GetPublicKey)",
        )
        cdk.CfnOutput(
            self,
            f"{logical}ApiKeySecret",
            value=api_key_secret(cid),
            description=f"Construct {cid}: Exchange API key secret (set its value)",
        )
