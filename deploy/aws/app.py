"""
AWS CDK app: the ATP Construct runtime as one Lambda function behind a function URL.

Resources:

- KMS key ``ML_DSA_65`` (``SIGN_VERIFY``): the Construct's registered key (spec §4.6);
  the private key never leaves KMS.
- DynamoDB table (partition key ``pk``, TTL ``expires_at``): Task records with the
  calls served within each Task, commit states, and the nonce cache (spec §7.5, §8.5).
- S3 bucket with Object Lock in ``COMPLIANCE`` mode: Proofs under ``proofs/``, each
  retained until its ``expires_at`` (§5.1); a one-day default retention covers any
  object written without its date. The runtime has no ``s3:ListBucket``: whether a
  Proof exists and when it expires is recorded in the table.
- SSM Parameter Store: the Exchange API key ``/atp/construct/exchange-api-key`` and
  credentials of proxied services under ``/atp/construct/``, ``SecureString``
  parameters with the AWS managed key, put by the operator (CloudFormation cannot
  create a ``SecureString``, and their values never appear in this template).
- EventBridge Scheduler role: one-time schedules that close Tasks whose agent never
  returns and retry pending commits.
- Lambda (container image of this repository, ``Dockerfile``: Debian 13 with OpenSSL 3.5,
  so its TLS 1.3 negotiates X25519MLKEM768 as §7.7 requires) with a function URL. The
  URL needs no
  AWS authentication: every served call is a signed request whose chain the runtime
  verifies (§7.5, §9.4), and Challenges are signed requests too (§10).

Hosted Constructs (one organization account, N Constructs) are deployed from
release-time CloudFormation templates instead: ``hosted.py``,
``scripts/release_templates.py``, and ``HOSTED.md``.

Configure with context (``cdk.json`` or ``-c``): ``atp:exchangeUrl``,
``atp:constructName``, ``atp:routes`` (see ``atp.construct.routes_from_config``),
``atp:proofTtlSeconds``, ``atp:challengeProbability``; ``-c`` passes each value as a
string, so ``atp:routes`` is then its JSON (``atp-construct deploy-info`` prints these
for a grants file). Synthesize with ``cdk synth``;
the stack is environment-agnostic, so synthesis performs no lookups against AWS.
"""

import json
from pathlib import Path

import aws_cdk as cdk
from aws_cdk import Duration, RemovalPolicy, Stack
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ecr_assets as ecr_assets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_s3 as s3
from constructs import Construct

FUNCTION_NAME = "atp-construct"
PARAMETER_PREFIX = "/atp/construct/"
SCHEDULE_PREFIX = "atp-"
REPO_ROOT = str(Path(__file__).resolve().parents[2])


def routes_context(value: object) -> list:
    """``atp:routes`` from ``cdk.json`` (a list) or from ``-c`` (its JSON, a string)."""
    routes = json.loads(value) if isinstance(value, str) else value
    if not isinstance(routes, list):
        raise ValueError("The context value atp:routes is a list of routes (or its JSON)")
    local = [r.get("cmd") for r in routes if isinstance(r, dict) and ("stdio" in r or "local" in r)]
    if local:
        raise ValueError(
            f"atp:routes: {', '.join(map(str, local))}: a local server (stdio) runs on its "
            "principal's computer; a deployed Construct cannot serve it"
        )
    return routes


class ConstructStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        ctx = self.node.try_get_context
        proof_ttl = int(ctx("atp:proofTtlSeconds") or 7776000)
        exchange_url = ctx("atp:exchangeUrl")
        if not exchange_url:
            raise ValueError("Set the context value atp:exchangeUrl (cdk.json or -c)")

        key = kms.CfnKey(
            self,
            "SigningKey",
            description="ATP Construct registered key (ML-DSA-65)",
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
                        "Action": "kms:*",
                        "Resource": "*",
                    }
                ],
            },
        )
        key.apply_removal_policy(RemovalPolicy.RETAIN)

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

        proofs = s3.Bucket(
            self,
            "Proofs",
            object_lock_enabled=True,
            versioned=True,
            object_lock_default_retention=s3.ObjectLockRetention.compliance(Duration.days(1)),
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[
                # Proofs are retained per object until expires_at; afterward the
                # lifecycle removes them (Challenges are then answered -32002, §12.2).
                s3.LifecycleRule(
                    expiration=Duration.seconds(proof_ttl).plus(Duration.days(1)),
                    noncurrent_version_expiration=Duration.days(1),
                )
            ],
        )

        function_arn = self.format_arn(
            service="lambda",
            resource="function",
            resource_name=FUNCTION_NAME,
            arn_format=cdk.ArnFormat.COLON_RESOURCE_NAME,
        )
        scheduler_role = iam.Role(
            self,
            "SchedulerRole",
            assumed_by=iam.ServicePrincipal("scheduler.amazonaws.com"),
            description="EventBridge Scheduler invokes the ATP Construct",
        )
        scheduler_role.add_to_policy(
            iam.PolicyStatement(actions=["lambda:InvokeFunction"], resources=[function_arn])
        )

        function = lambda_.DockerImageFunction(
            self,
            "Runtime",
            function_name=FUNCTION_NAME,
            code=lambda_.DockerImageCode.from_image_asset(
                REPO_ROOT,
                file="deploy/aws/Dockerfile",
                platform=ecr_assets.Platform.LINUX_ARM64,
                ignore_mode=cdk.IgnoreMode.DOCKER,  # the repository's .dockerignore
            ),
            architecture=lambda_.Architecture.ARM_64,
            memory_size=512,
            timeout=Duration.seconds(900),  # a streamed response runs up to 15 minutes
            environment={
                "ATP_EXCHANGE_URL": exchange_url,
                "ATP_CONSTRUCT_NAME": ctx("atp:constructName") or "construct",
                "ATP_API_KEY_PARAMETER": PARAMETER_PREFIX + "exchange-api-key",
                "ATP_PARAMETER_PREFIX": PARAMETER_PREFIX,
                "ATP_TABLE": table.table_name,
                "ATP_BUCKET": proofs.bucket_name,
                "ATP_KMS_KEY_ID": key.attr_arn,
                "ATP_KID": "kms-1",
                "ATP_ROUTES": json.dumps(routes_context(ctx("atp:routes") or [])),
                "ATP_SCHEDULER_ROLE_ARN": scheduler_role.role_arn,
                "ATP_SCHEDULER_GROUP": "default",
                "ATP_PROOF_TTL_SECONDS": str(proof_ttl),
                "ATP_CHALLENGE_PROBABILITY": str(ctx("atp:challengeProbability") or 0),
                "ATP_STREAM_LEASE_SECONDS": "870",
            },
        )
        # cfn-lint W3005 (redundant DependsOn): the CDK adds DependsOn on the service
        # role, which the function's Role already references by GetAtt. The CDK emits
        # it, the dependency is correct, and only this resource is exempted.
        function_resource = function.node.default_child
        assert isinstance(function_resource, cdk.CfnResource)
        function_resource.add_metadata("cfn-lint", {"config": {"ignore_checks": ["W3005"]}})
        # The runtime streams HTTP responses (atp.construct.lambda_runtime, spec §7.8).
        url = function.add_function_url(
            auth_type=lambda_.FunctionUrlAuthType.NONE,
            invoke_mode=lambda_.InvokeMode.RESPONSE_STREAM,
        )

        # Least privilege: exactly the calls of atp.construct.aws, on these resources.
        function.add_to_role_policy(
            iam.PolicyStatement(
                actions=["dynamodb:GetItem", "dynamodb:PutItem"], resources=[table.table_arn]
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                # s3:GetObjectVersion: a Proof is read by the version recorded when it
                # was written, which a delete marker does not hide.
                actions=[
                    "s3:GetObject",
                    "s3:GetObjectVersion",
                    "s3:PutObject",
                    "s3:PutObjectRetention",
                ],
                resources=[proofs.arn_for_objects("proofs/*")],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(actions=["kms:Sign", "kms:GetPublicKey"], resources=[key.attr_arn])
        )
        # The AWS managed key aws/ssm decrypts for the account's principals through
        # SSM: ssm:GetParameter alone, on these parameters, confines reading them.
        function.add_to_role_policy(
            iam.PolicyStatement(
                actions=["ssm:GetParameter"],
                resources=[
                    self.format_arn(
                        service="ssm",
                        resource="parameter",
                        resource_name=PARAMETER_PREFIX.lstrip("/") + "*",
                    )
                ],
            )
        )
        function.add_to_role_policy(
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
                        resource_name=f"default/{SCHEDULE_PREFIX}*",
                    )
                ],
            )
        )
        function.add_to_role_policy(
            iam.PolicyStatement(
                actions=["iam:PassRole"],
                resources=[scheduler_role.role_arn],
                conditions={"StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}},
            )
        )
        function.add_to_role_policy(  # the registered url is the function URL
            iam.PolicyStatement(actions=["lambda:GetFunctionUrlConfig"], resources=[function_arn])
        )

        cdk.CfnOutput(self, "ConstructUrl", value=url.url)
        cdk.CfnOutput(self, "SigningKeyArn", value=key.attr_arn)
        cdk.CfnOutput(self, "ApiKeyParameter", value=PARAMETER_PREFIX + "exchange-api-key")
        cdk.CfnOutput(self, "StateTable", value=table.table_name)
        cdk.CfnOutput(self, "ProofBucket", value=proofs.bucket_name)


if __name__ == "__main__":
    app = cdk.App()
    ConstructStack(app, "AtpConstruct")
    app.synth()
