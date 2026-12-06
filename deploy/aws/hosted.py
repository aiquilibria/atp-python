"""
Release-time CloudFormation templates of hosted Constructs (template contract v2).

Two templates, synthesized once per release (``scripts/release_templates.py``) and
deployed by the Exchange through the CloudFormation API alone: every input is a
template Parameter, nothing is read from CDK context at deploy time, and no CDK
asset or bootstrap stack is referenced (the runtime image comes from ``ImageUri``).

``OrganizationStack`` (``atp-org.template.json``), one per organization account:

- The REGIONAL custom domain ``<OrganizationSlug>.<ParentDomain>`` with the hybrid
  post-quantum security policy (X25519MLKEM768, spec §7.7) and endpoint access mode
  ``STRICT``; clients reach it through the Exchange's TLS passthrough (routed by
  SNI, never decrypted).
- The DynamoDB table (partition key ``pk``, TTL ``expires_at``) shared by the
  Constructs, each confined to its keys ``<construct-id>#…`` (``dynamodb:LeadingKeys``).
- The S3 bucket of Proofs, Object Lock in ``COMPLIANCE`` mode, shared by the
  Constructs, each confined to ``proofs/<construct-id>/*``. No role is granted
  ``s3:ListBucket``: whether a Proof exists and when it expires is recorded in the
  table, S3 holds the content (``atp.construct.stores.ObjectProofStore``).

``ConstructStack`` (``atp-construct.template.json``), one per Construct, in the same
account, with the organization stack's outputs passed as parameters:

- The Lambda function ``atp-<ConstructId>`` (container image ``ImageUri``, arm64), its
  runtime role under the guardrail path ``/atp-construct-runtime/``, and its log group.
- KMS key ``ML_DSA_65`` (``SIGN_VERIFY``) whose key policy lets only the runtime role
  sign (the account administers the key but cannot sign with it).
- Secrets Manager: the Exchange API key ``atp/exchange/<ConstructId>/api-key`` and the
  prefix ``atp/construct/<ConstructId>/`` for credentials of proxied services.
- EventBridge Scheduler: the schedule group ``atp-<ConstructId>`` and a role that may
  invoke only this function, for schedules of that group only.
- The Construct's REST API (default ``execute-api`` endpoint disabled) mapped on the
  organization's domain at the base path ``<ConstructId>``: ``/<ConstructId>`` and
  everything below it reach the function, which sees the path as the client sent it.

See ``HOSTED.md`` for the parameters, outputs, release layout, and upgrades.
"""

import hashlib
import json
import re
from typing import Any

import aws_cdk as cdk
from aws_cdk import CfnParameter, Fn, RemovalPolicy, Stack
from aws_cdk import aws_apigateway as apigw
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_scheduler as scheduler
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

TEMPLATE_CONTRACT = "2"
ORG_TEMPLATE = "atp-org.template.json"
CONSTRUCT_TEMPLATE = "atp-construct.template.json"

# Hybrid ML-KEM (X25519MLKEM768) on TLS 1.3, TLS 1.2 with forward-secret suites only.
SECURITY_POLICY_NAME = "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"
STAGE = "live"
KID = "kms-1"
DEFAULT_PARENT_DOMAIN = "aiquilibria.net"
DEFAULT_PROOF_TTL = 7776000  # 90 days
DEFAULT_PROOF_RETENTION_DAYS = 92  # the longest Proof TTL in days, rounded up, plus one

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS_LABEL = rf"^{LABEL}$"
DOMAIN_NAME = rf"^(?:{LABEL}\.)+{LABEL}$"
CONSTRUCT_ID = r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$"
CERTIFICATE_ARN = r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:certificate/[A-Za-z0-9-]+$"
IMAGE_URI = (
    r"^\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/[a-z0-9._/-]+@sha256:[a-f0-9]{64}$"
)
HTTPS_URL = r"^https://[^\s/]+(?:/\S*)?$"
REGISTRAR_ARN = r"^$|^arn:aws[a-z-]*:iam::\d{12}:.+$"
BUCKET_NAME = r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
TABLE_NAME = r"^[A-Za-z0-9_.-]{3,255}$"
PROBABILITY = r"^(?:0(?:\.\d+)?|1(?:\.0+)?)$"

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

# Synthesis context: no construct paths, no CDK version reporting in the templates.
# Findings of CDK's template validation fail the release.
SYNTH_CONTEXT = {
    "aws:cdk:enable-path-metadata": False,
    "aws:cdk:version-reporting": False,
    "@aws-cdk/core:validateAgainstDefaultRules": True,
}


def _stack_props(version: str, what: str) -> dict[str, Any]:
    return {
        # No bootstrap stack and no assets: synthesis fails if a template needs either.
        "synthesizer": cdk.BootstraplessSynthesizer(),
        "analytics_reporting": False,
        "description": (
            f"ATP hosted Constructs: {what} (atp-python {version}, "
            f"template contract v{TEMPLATE_CONTRACT})"
        ),
    }


def _logical_id(construct: Construct, logical_id: str) -> None:
    """A plain logical id: logical ids are part of the upgrade contract (HOSTED.md)."""
    child = construct.node.default_child
    assert isinstance(child, cdk.CfnElement)
    child.override_logical_id(logical_id)


def _output(stack: Stack, name: str, value: str, description: str) -> None:
    """Output ``name``. Outputs are kept in a separate scope, since an output may share
    its name with a parameter (``ConstructId``, ``ExchangeUrl``)."""
    outputs = stack.node.try_find_child("Outputs") or Construct(stack, "Outputs")
    output = cdk.CfnOutput(outputs, name, value=value, description=description)
    output.override_logical_id(name)


class OrganizationStack(Stack):
    """The organization template: the domain, table, and bucket its Constructs share."""

    def __init__(self, scope: Construct, construct_id: str, *, version: str, **kwargs: Any):
        super().__init__(scope, construct_id, **_stack_props(version, "organization"), **kwargs)
        slug = CfnParameter(
            self,
            "OrganizationSlug",
            type="String",
            allowed_pattern=DNS_LABEL,
            description="The organization's slug, a DNS label: the hostname's first label",
        )
        CfnParameter(
            self,
            "ParentDomain",
            type="String",
            default=DEFAULT_PARENT_DOMAIN,
            allowed_pattern=DOMAIN_NAME,
            description="Parent domain of the hostname <OrganizationSlug>.<ParentDomain>",
        )
        certificate = CfnParameter(
            self,
            "CertificateArn",
            type="String",
            allowed_pattern=CERTIFICATE_ARN,
            description="ACM certificate of the hostname, in this account and region",
        )
        exchange = CfnParameter(
            self,
            "ExchangeUrl",
            type="String",
            allowed_pattern=HTTPS_URL,
            description="The Exchange (https); passed on to each Construct stack",
        )
        retention = CfnParameter(
            self,
            "ProofRetentionDays",
            type="Number",
            default=DEFAULT_PROOF_RETENTION_DAYS,
            min_value=2,
            max_value=3653,
            description=(
                "Days after which the bucket's lifecycle expires a Proof: at least the "
                "longest ProofTtlSeconds of its Constructs, in days rounded up, plus one"
            ),
        )
        hostname = Fn.sub("${OrganizationSlug}.${ParentDomain}")

        domain = apigw.CfnDomainName(
            self,
            "Domain",
            domain_name=hostname,
            regional_certificate_arn=certificate.value_as_string,
            endpoint_configuration=apigw.CfnDomainName.EndpointConfigurationProperty(
                types=["REGIONAL"]
            ),
            security_policy=SECURITY_POLICY_NAME,
            # SNI and Host must name this domain (the passthrough keeps both).
            endpoint_access_mode="STRICT",
        )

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
        _logical_id(table, "State")

        bucket = s3.CfnBucket
        proofs = bucket(
            self,
            "Proofs",
            object_lock_enabled=True,
            versioning_configuration=bucket.VersioningConfigurationProperty(status="Enabled"),
            object_lock_configuration=bucket.ObjectLockConfigurationProperty(
                object_lock_enabled="Enabled",
                # Each Proof is written with a retention date (its expires_at);
                # this default covers an object written without one.
                rule=bucket.ObjectLockRuleProperty(
                    default_retention=bucket.DefaultRetentionProperty(mode="COMPLIANCE", days=1)
                ),
            ),
            bucket_encryption=bucket.BucketEncryptionProperty(
                server_side_encryption_configuration=[
                    bucket.ServerSideEncryptionRuleProperty(
                        server_side_encryption_by_default=bucket.ServerSideEncryptionByDefaultProperty(
                            sse_algorithm="AES256"
                        )
                    )
                ]
            ),
            public_access_block_configuration=bucket.PublicAccessBlockConfigurationProperty(
                block_public_acls=True,
                block_public_policy=True,
                ignore_public_acls=True,
                restrict_public_buckets=True,
            ),
            ownership_controls=bucket.OwnershipControlsProperty(
                rules=[bucket.OwnershipControlsRuleProperty(object_ownership="BucketOwnerEnforced")]
            ),
            lifecycle_configuration=bucket.LifecycleConfigurationProperty(
                rules=[
                    # A Proof is retained until its expires_at (Object Lock); the
                    # lifecycle then removes it, and a Challenge is answered -32002
                    # from the table's record (§12.2).
                    bucket.RuleProperty(
                        id="ExpireProofs",
                        status="Enabled",
                        prefix="proofs/",
                        expiration_in_days=retention.value_as_number,
                        noncurrent_version_expiration=bucket.NoncurrentVersionExpirationProperty(
                            noncurrent_days=1
                        ),
                    )
                ]
            ),
        )
        proofs.apply_removal_policy(RemovalPolicy.RETAIN)
        s3.CfnBucketPolicy(
            self,
            "ProofsPolicy",
            bucket=proofs.ref,
            policy_document={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "TlsOnly",
                        "Effect": "Deny",
                        "Principal": {"AWS": "*"},
                        "Action": "s3:*",
                        "Resource": [proofs.attr_arn, Fn.join("", [proofs.attr_arn, "/*"])],
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            },
        )

        _output(self, "TemplateVersion", version, "atp-python release of this template")
        _output(self, "OrganizationSlug", slug.value_as_string, "The organization's slug")
        _output(self, "Hostname", hostname, "Hostname of the Constructs (pass to Constructs)")
        _output(
            self,
            "RegionalDomainName",
            domain.attr_regional_domain_name,
            "Upstream of the TLS passthrough (API Gateway regional domain)",
        )
        _output(
            self,
            "RegionalHostedZoneId",
            domain.attr_regional_hosted_zone_id,
            "Hosted zone id of the regional domain (for an alias record)",
        )
        _output(self, "StateTableName", table.table_name, "Shared table (pass to Constructs)")
        _output(self, "StateTableArn", table.table_arn, "Shared table ARN")
        _output(self, "ProofBucketName", proofs.ref, "Shared Proof bucket (pass to Constructs)")
        _output(self, "ProofBucketArn", proofs.attr_arn, "Shared Proof bucket ARN")
        _output(self, "ExchangeUrl", exchange.value_as_string, "The Exchange (pass to Constructs)")


class ConstructStack(Stack):
    """The Construct template: one Construct of the organization (see the module docstring)."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        version: str,
        image_uri: str | None = None,
        **kwargs: Any,
    ):
        super().__init__(scope, construct_id, **_stack_props(version, "Construct"), **kwargs)
        cid = CfnParameter(
            self,
            "ConstructId",
            type="String",
            allowed_pattern=CONSTRUCT_ID,
            description="1-40 of a-z, 0-9, inner hyphens: path /<id>, function atp-<id>",
        )
        name = CfnParameter(
            self,
            "ConstructName",
            type="String",
            default="",
            max_length=256,
            description="The registered system name (default: the ConstructId)",
        )
        image_default: dict[str, Any] = {}
        if image_uri is not None:
            if not re.match(IMAGE_URI, image_uri):
                raise ValueError(f"image_uri {image_uri!r} is not an ECR image pinned by digest")
            image_default["default"] = image_uri
        image = CfnParameter(
            self,
            "ImageUri",
            type="String",
            allowed_pattern=IMAGE_URI,
            description="The runtime image, pinned by digest (default: this release's image)",
            **image_default,
        )
        hostname = CfnParameter(
            self,
            "Hostname",
            type="String",
            allowed_pattern=DOMAIN_NAME,
            description="Output Hostname of the organization stack",
        )
        table_name = CfnParameter(
            self,
            "StateTableName",
            type="String",
            allowed_pattern=TABLE_NAME,
            description="Output StateTableName of the organization stack",
        )
        bucket_name = CfnParameter(
            self,
            "ProofBucketName",
            type="String",
            allowed_pattern=BUCKET_NAME,
            description="Output ProofBucketName of the organization stack",
        )
        exchange = CfnParameter(
            self,
            "ExchangeUrl",
            type="String",
            allowed_pattern=HTTPS_URL,
            description="Output ExchangeUrl of the organization stack",
        )
        CfnParameter(
            self,
            "ProofTtlSeconds",
            type="Number",
            default=DEFAULT_PROOF_TTL,
            min_value=60,
            description=(
                "Proof retention registered and enforced: at most the organization "
                "stack's ProofRetentionDays minus one day"
            ),
        )
        probability = CfnParameter(
            self,
            "ChallengeProbability",
            type="String",
            default="0",
            allowed_pattern=PROBABILITY,
            description="Probability of challenging the agent at each close (0 to 1)",
        )
        memory = CfnParameter(
            self,
            "MemorySize",
            type="Number",
            default=512,
            min_value=128,
            max_value=10240,
            description="Function memory (MB)",
        )
        routes = CfnParameter(
            self,
            "Routes",
            type="String",
            default="[]",
            description="JSON list of routes (atp.construct.routes_from_config)",
        )
        registrar = CfnParameter(
            self,
            "RegistrarArn",
            type="String",
            default="",
            allowed_pattern=REGISTRAR_ARN,
            description="IAM principal allowed to invoke the function (registration); optional",
        )
        has_name = cdk.CfnCondition(
            self, "HasName", expression=Fn.condition_not(Fn.condition_equals(name, ""))
        )
        has_registrar = cdk.CfnCondition(
            self, "HasRegistrar", expression=Fn.condition_not(Fn.condition_equals(registrar, ""))
        )

        function_name = Fn.sub("atp-${ConstructId}")
        group_name = Fn.sub("atp-${ConstructId}")
        api_key_secret = Fn.sub("atp/exchange/${ConstructId}/api-key")
        url = Fn.sub("https://${Hostname}/${ConstructId}")
        arn = "arn:${AWS::Partition}:%s:${AWS::Region}:${AWS::AccountId}:%s"
        function_arn = Fn.sub(arn % ("lambda", "function:atp-${ConstructId}"))

        role = iam.Role(
            self,
            "RuntimeRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Runtime of an ATP Construct",
            # The organization's guardrail SCP lets only roles under this path sign with KMS.
            path=RUNTIME_ROLE_PATH,
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole"
                )
            ],
        )
        _logical_id(role, "RuntimeRole")

        key = kms.CfnKey(
            self,
            "Key",
            description=Fn.sub("ATP Construct ${ConstructId} registered key (ML-DSA-65)"),
            key_spec="ML_DSA_65",
            key_usage="SIGN_VERIFY",
            enable_key_rotation=False,  # rotation is a key change at the Exchange (§4.6)
            key_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AccountAdministers",
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": Fn.sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:root")
                        },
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

        api_key = secretsmanager.Secret(
            self,
            "ExchangeApiKey",
            secret_name=api_key_secret,
            description="ATP Exchange API key of the Construct (set by the Exchange)",
        )
        _logical_id(api_key, "ExchangeApiKey")

        group = scheduler.CfnScheduleGroup(self, "Schedules", name=group_name)
        scheduler_role = iam.Role(
            self,
            "SchedulerRole",
            assumed_by=iam.ServicePrincipal(
                "scheduler.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": self.account},
                    "ArnEquals": {"aws:SourceArn": group.attr_arn},
                },
            ),
            description="EventBridge Scheduler invokes an ATP Construct",
        )
        _logical_id(scheduler_role, "SchedulerRole")
        scheduler_policy = iam.Policy(
            self,
            "SchedulerPolicy",
            roles=[scheduler_role],
            statements=[
                iam.PolicyStatement(actions=["lambda:InvokeFunction"], resources=[function_arn])
            ],
        )
        _logical_id(scheduler_policy, "SchedulerPolicy")

        log_group = logs.CfnLogGroup(
            self,
            "Logs",
            log_group_name=Fn.sub("/aws/lambda/atp-${ConstructId}"),
            retention_in_days=90,
        )

        # Least privilege: exactly the calls of atp.construct.aws, on this Construct's
        # resources and on its keys of the shared table and bucket. No s3:ListBucket:
        # whether a Proof exists is read from the table.
        policy = iam.Policy(self, "RuntimePolicy", roles=[role])
        _logical_id(policy, "RuntimePolicy")
        policy.add_statements(
            iam.PolicyStatement(
                actions=["dynamodb:GetItem", "dynamodb:PutItem"],
                resources=[Fn.sub(arn % ("dynamodb", "table/${StateTableName}"))],
                conditions={
                    "ForAllValues:StringLike": {
                        "dynamodb:LeadingKeys": [Fn.sub("${ConstructId}#*")]
                    }
                },
            ),
            iam.PolicyStatement(
                actions=["s3:GetObject", "s3:PutObject", "s3:PutObjectRetention"],
                resources=[
                    Fn.sub("arn:${AWS::Partition}:s3:::${ProofBucketName}/proofs/${ConstructId}/*")
                ],
            ),
            iam.PolicyStatement(actions=["kms:Sign", "kms:GetPublicKey"], resources=[key.attr_arn]),
            iam.PolicyStatement(
                actions=["secretsmanager:GetSecretValue"],
                resources=[
                    api_key.secret_arn,
                    Fn.sub(arn % ("secretsmanager", "secret:atp/construct/${ConstructId}/*")),
                ],
            ),
            iam.PolicyStatement(
                actions=[
                    "scheduler:CreateSchedule",
                    "scheduler:UpdateSchedule",
                    "scheduler:DeleteSchedule",
                ],
                resources=[Fn.sub(arn % ("scheduler", "schedule/atp-${ConstructId}/*"))],
            ),
            iam.PolicyStatement(
                actions=["iam:PassRole"],
                resources=[scheduler_role.role_arn],
                conditions={"StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}},
            ),
        )

        function = lambda_.CfnFunction(
            self,
            "Runtime",
            function_name=function_name,
            package_type="Image",
            code=lambda_.CfnFunction.CodeProperty(image_uri=image.value_as_string),
            architectures=["arm64"],
            role=role.role_arn,
            memory_size=memory.value_as_number,
            timeout=60,
            logging_config=lambda_.CfnFunction.LoggingConfigProperty(
                log_group=log_group.ref, log_format="Text"
            ),
            environment=lambda_.CfnFunction.EnvironmentProperty(
                variables={
                    "ATP_EXCHANGE_URL": exchange.value_as_string,
                    "ATP_CONSTRUCT_NAME": Fn.condition_if(
                        has_name.logical_id, name.value_as_string, cid.value_as_string
                    ).to_string(),
                    "ATP_CONSTRUCT_URL": url,
                    "ATP_PATH_PREFIX": Fn.sub("/${ConstructId}"),
                    "ATP_API_KEY_SECRET": api_key_secret,
                    "ATP_SECRET_PREFIX": Fn.sub("atp/construct/${ConstructId}/"),
                    "ATP_TABLE": table_name.value_as_string,
                    "ATP_TABLE_PREFIX": Fn.sub("${ConstructId}#"),
                    "ATP_BUCKET": bucket_name.value_as_string,
                    "ATP_PROOF_PREFIX": Fn.sub("proofs/${ConstructId}/"),
                    "ATP_KMS_KEY_ID": key.attr_arn,
                    "ATP_KID": KID,
                    "ATP_ROUTES": routes.value_as_string,
                    "ATP_SCHEDULER_ROLE_ARN": scheduler_role.role_arn,
                    "ATP_SCHEDULER_GROUP": group_name,
                    "ATP_PROOF_TTL_SECONDS": Fn.sub("${ProofTtlSeconds}"),
                    "ATP_CHALLENGE_PROBABILITY": probability.value_as_string,
                }
            ),
        )
        # The function starts only once its role may write its logs, read its key and
        # secrets, and reach its keys of the table and bucket. LoggingConfig already
        # references the log group, so only the policy needs DependsOn.
        function.node.add_dependency(policy)

        # The Construct's REST API, served only through the organization's domain at
        # the base path <ConstructId>. API Gateway leaves the base path in the event's
        # path, so the function sees /<ConstructId>/… as the client sent it.
        api = apigw.CfnRestApi(
            self,
            "Api",
            name=function_name,
            description=Fn.sub("ATP Construct ${ConstructId}"),
            endpoint_configuration=apigw.CfnRestApi.EndpointConfigurationProperty(
                types=["REGIONAL"]
            ),
            # Only the custom domain serves the API: its TLS is post-quantum.
            disable_execute_api_endpoint=True,
            security_policy=SECURITY_POLICY_NAME,
            endpoint_access_mode="STRICT",
            # Bodies reach the function as their exact bytes (base64), which a
            # digest-bound signed request needs (§7.5).
            binary_media_types=["*/*"],
        )
        integration = apigw.CfnMethod.IntegrationProperty(
            type="AWS_PROXY",
            integration_http_method="POST",
            uri=Fn.sub(
                "arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/2015-03-31/"
                "functions/${Function}/invocations",
                {"Function": function.attr_arn},
            ),
        )
        proxy = apigw.CfnResource(
            self,
            "ProxyResource",
            rest_api_id=api.ref,
            parent_id=api.attr_root_resource_id,
            path_part="{proxy+}",
        )
        methods = [
            apigw.CfnMethod(
                self,
                logical,
                rest_api_id=api.ref,
                resource_id=resource_id,
                http_method="ANY",
                authorization_type="NONE",  # every served call is a signed request (§7.5)
                integration=integration,
            )
            for logical, resource_id in (
                ("RootMethod", api.attr_root_resource_id),  # /<ConstructId>
                ("ProxyMethod", proxy.ref),  # /<ConstructId>/…
            )
        ]
        # A new deployment per release, so that an upgrade redeploys the stage.
        deployment = apigw.CfnDeployment(
            self,
            "Deployment" + hashlib.sha256(version.encode()).hexdigest()[:10],
            rest_api_id=api.ref,
            description=f"atp-python {version}",
        )
        deployment.node.add_dependency(*methods)
        stage = apigw.CfnStage(
            self, "Stage", rest_api_id=api.ref, deployment_id=deployment.ref, stage_name=STAGE
        )
        mapping = apigw.CfnBasePathMapping(
            self,
            "Mapping",
            domain_name=hostname.value_as_string,
            base_path=cid.value_as_string,
            rest_api_id=api.ref,
            stage=STAGE,
        )
        mapping.node.add_dependency(stage)

        lambda_.CfnPermission(
            self,
            "ApiInvokes",
            action="lambda:InvokeFunction",
            function_name=function.attr_arn,
            principal="apigateway.amazonaws.com",
            source_arn=Fn.sub(arn % ("execute-api", "${Api}/" + STAGE + "/*/*"), {"Api": api.ref}),
        )
        registrar_invokes = lambda_.CfnPermission(
            self,
            "RegistrarInvokes",
            action="lambda:InvokeFunction",
            function_name=function.attr_arn,
            principal=registrar.value_as_string,
        )
        registrar_invokes.cfn_options.condition = has_registrar
        # The default "" never reaches Principal: the condition omits the permission.
        cdk.Validations.of(registrar_invokes).acknowledge(
            cdk.Acknowledgment(
                id="CloudFormation-Validate::W1030", reason="RegistrarArn is used only when set"
            )
        )

        _output(self, "TemplateVersion", version, "atp-python release of this template")
        _output(self, "ConstructId", cid.value_as_string, "The Construct id")
        _output(self, "Url", url, "The registered url")
        _output(self, "FunctionName", function.ref, "The function")
        _output(self, "FunctionArn", function.attr_arn, "Invoke with the register event")
        _output(self, "KeyArn", key.attr_arn, "ML-DSA-65 key (public key by kms:GetPublicKey)")
        _output(self, "ApiKeySecretName", api_key_secret, "Exchange API key secret (set its value)")
        _output(self, "ApiKeySecretArn", api_key.secret_arn, "Exchange API key secret ARN")
        _output(self, "RuntimeRoleArn", role.role_arn, "The runtime role")
        _output(self, "RestApiId", api.ref, "The Construct's REST API")
        _output(self, "ScheduleGroupName", group.ref, "The Construct's schedule group")


# Markers of a template that needs CDK at deploy time: asset parameters, the bootstrap
# stack (its version parameter and check rule, its staging bucket and repository),
# and CDK metadata.
_CDK_MARKERS = (
    "AssetParameters",
    "BootstrapVersion",
    "CheckBootstrapVersion",
    "cdk-hnb659fds",
    "aws:asset:",
    "aws:cdk:path",
    "CDKMetadata",
    "cdk-assets",
    "container-assets",
)


def deployment_problems(template: dict[str, Any]) -> list[str]:
    """What would make ``template`` need CDK, Docker, or a bootstrap stack to deploy."""
    text = json.dumps(template)
    problems = [f"references {m!r}" for m in _CDK_MARKERS if m in text]
    for name, resource in template.get("Resources", {}).items():
        kind = str(resource.get("Type", ""))
        if kind == "AWS::CDK::Metadata":
            problems.append(f"resource {name} is CDK metadata")
        if kind.startswith("Custom::") or kind == "AWS::CloudFormation::CustomResource":
            problems.append(f"resource {name} is a custom resource (a CDK-deployed handler)")
        if kind == "AWS::Lambda::Function" and "ImageUri" not in json.dumps(
            resource.get("Properties", {}).get("Code", {})
        ):
            problems.append(f"function {name} has no ImageUri")
    for name, parameter in template.get("Parameters", {}).items():
        if str(parameter.get("Type", "")).startswith("AWS::SSM::Parameter::Value"):
            problems.append(f"parameter {name} reads SSM (a bootstrap stack)")
    return problems


def synthesize(version: str, image_uri: str | None, outdir: str) -> dict[str, dict[str, Any]]:
    """
    Synthesize both templates; returns ``{file name: template}``. Raises
    ``ValueError`` if a template references a CDK asset or the bootstrap stack.
    """
    app = cdk.App(outdir=outdir, context=SYNTH_CONTEXT)
    org = OrganizationStack(app, "AtpOrganization", version=version)
    construct = ConstructStack(app, "AtpConstruct", version=version, image_uri=image_uri)
    assembly = app.synth()
    templates = {
        ORG_TEMPLATE: assembly.get_stack_by_name(org.stack_name).template,
        CONSTRUCT_TEMPLATE: assembly.get_stack_by_name(construct.stack_name).template,
    }
    for name, template in templates.items():
        problems = deployment_problems(template)
        if problems:
            raise ValueError(f"{name}: {'; '.join(problems)}")
    return templates
