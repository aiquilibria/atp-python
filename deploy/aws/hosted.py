"""
Release-time CloudFormation templates of hosted Constructs (template contract v5).

Three templates, synthesized once per release (``scripts/release_templates.py``) and
deployed by the Exchange through the CloudFormation API alone: every input is a
template Parameter, nothing is read from CDK context at deploy time, and no CDK
asset or bootstrap stack is referenced (the runtime image comes from ``ImageUri``).

``OrganizationStack`` (``atp-org.template.json``), one per organization account:

- The REGIONAL custom domain ``<OrganizationSlug>.<ParentDomain>`` with the hybrid
  post-quantum security policy (X25519MLKEM768, spec §7.7) and endpoint access mode
  ``STRICT``; clients reach it through the Exchange's TLS passthrough (routed by
  SNI, never decrypted), which refuses handshakes that do not offer ML-KEM: the
  Constructs' strict address.
- With ``LenientAccess`` ``true``, a second REGIONAL custom domain
  ``<OrganizationSlug>.compat.<ParentDomain>`` with the same security policy and its
  own certificate (``LenientCertificateArn``): the Constructs' lenient address, which
  the passthrough forwards without the ML-KEM check. A Construct serves there only
  tokens issued for it (``atp.construct.runtime``). Post-quantum caveat: on the
  lenient address, a client that does not offer ML-KEM sends its token, requests,
  and responses under classical key exchange; recorded traffic could be decrypted
  later by a quantum-capable adversary. Records are unaffected: signatures and
  commits remain ML-DSA, and the strict address is unchanged. Turning it off
  removes the domain (and, with ``LenientHostname`` emptied, each Construct's
  mapping): outstanding lenient tokens then fail to connect.
- The DynamoDB table (partition key ``pk``, TTL ``expires_at``) shared by the
  Constructs, each confined to its keys ``<construct-id>#…`` (``dynamodb:LeadingKeys``).
- The S3 bucket of Proofs, Object Lock in ``COMPLIANCE`` mode, shared by the
  Constructs, each confined to ``proofs/<construct-id>/*``. No role is granted
  ``s3:ListBucket``: whether a Proof exists and when it expires is recorded in the
  table, with the version S3 wrote, and S3 holds the content, read by that version
  (``atp.construct.stores.ObjectProofStore``). Object Lock's default retention and
  the lifecycle expiry are ``ProofRetentionDays`` (default 31), chosen by the
  Exchange for the whole platform and never changed on a provisioned organization.
  The bucket, its policy, and its lifecycle are those of ``_proof_bucket``.

- The Proof archive of local Constructs (``atp.construct.archive_service``), always:
  a bucket encrypted with the archive's own KMS key and otherwise the bucket of
  hosted Constructs' Proofs (``_proof_bucket``: Object Lock in ``COMPLIANCE`` mode,
  versioned, written once, lifecycle ``ProofRetentionDays``), and one function,
  ``atp-archive``,
  at the base path ``archive`` of the strict domain only, throttled by API Gateway.
  It stores the Proofs that local Constructs and their agents upload before they
  commit, and answers ``atp.challenge`` for them. Its role (the one role of this
  template, hence ``CAPABILITY_IAM``) may get objects of that bucket, by version
  too, and put them with a retention date, use that key through S3, and get and put
  items ``archive#…`` of
  the table, and get one parameter, the organization's archive credential
  ``/atp/archive/exchange-api-key`` (a ``SecureString`` the Exchange writes: the
  AIquilibria Exchange serves key histories and system records only with its credential,
  as an Exchange MAY require, §4.6); it
  deletes nothing, and it holds no signing key.

``UserStack`` (``atp-user.template.json``), one per member who hosts Constructs:

- The member's KMS key ``ML_DSA_65`` (``SIGN_VERIFY``), registered by every personal
  Construct of the member. Its key policy lets only runtime roles under the IAM path
  ``/atp-construct-runtime/<UserId>/`` sign, so one member's Construct cannot sign as
  another's; the account administers the key but cannot sign with it.
- No secret: the member's Exchange API key is the ``SecureString`` parameter
  ``/atp/<UserId>/exchange-api-key``, written by the Exchange (CloudFormation cannot
  create a ``SecureString``, and a template never holds a secret).

The key's scope is a *key owner*, one segment of the role path and the parameter
path (``_owner_key``). An owner is a member (``UserId``, a UUID) for now; a shared
Construct would get a dedicated key under an owner segment that is never a UUID.

``ConstructStack`` (``atp-construct.template.json``), one per Construct, in the same
account, with the organization and user stacks' outputs passed as parameters:

- The Lambda function ``atp-<ConstructId>`` (container image ``ImageUri``, arm64, a
  custom runtime that streams responses, 900 s), its runtime role under
  ``/atp-construct-runtime/<UserId>/``, and its log group.
- Signing with its member's key (``UserKeyArn``); the ``kid`` is derived from the key.
- ``ProofTtlSeconds`` (default 30 days), registered as ``proof_ttl_seconds``: the
  Exchange passes at most ``(ProofRetentionDays - 1) * 86400`` of the organization.
- Parameter Store: the member's API key and the credentials of proxied services under
  ``/atp/<UserId>/<ConstructId>/``, both ``SecureString`` with the AWS managed key.
- EventBridge Scheduler: the schedule group ``atp-<ConstructId>`` and a role that may
  invoke only this function, for schedules of that group only.
- The Construct's REST API (default ``execute-api`` endpoint disabled) mapped on the
  organization's domain at the base path ``<ConstructId>``: ``/<ConstructId>`` and
  everything below it reach the function, which sees the path as the client sent it
  (its servers' MCP endpoints are ``/<ConstructId>/mcp<cmd>``). The Lambda proxy
  integration streams responses (``ResponseTransferMode: STREAM``, up to 15 minutes). With
  ``LenientHostname`` (the organization stack's ``LenientHostname`` output), a second
  mapping at the same base path on the lenient domain, and the function's
  ``ATP_CONSTRUCT_LENIENT_HOSTS`` names it.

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
from constructs import Construct

TEMPLATE_CONTRACT = "5"
ORG_TEMPLATE = "atp-org.template.json"
USER_TEMPLATE = "atp-user.template.json"
CONSTRUCT_TEMPLATE = "atp-construct.template.json"

# Hybrid ML-KEM (X25519MLKEM768) on TLS 1.3, TLS 1.2 with forward-secret suites only.
SECURITY_POLICY_NAME = "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"
STAGE = "live"
# API Gateway streams a response for up to 15 minutes; the function runs as long, and
# the runtime interrupts a stream (committing its use) half a minute before.
FUNCTION_TIMEOUT_SECONDS = 900
STREAM_LEASE_SECONDS = 870
DEFAULT_PARENT_DOMAIN = "aiquilibria.net"
LENIENT_LABEL = "compat"  # the lenient hostname: <slug>.compat.<parent domain>
# Proof retention is a deployment-time setting of the platform (the Exchange's
# configuration), passed to every organization and Construct stack; these are the
# templates' defaults and bounds.
PROOF_RETENTION_DAYS = 31  # Object Lock default and lifecycle: the TTL plus one day
PROOF_RETENTION_DAYS_MIN = 2  # a TTL of at least one day, plus one day
PROOF_RETENTION_DAYS_MAX = 3650
DAY_SECONDS = 86400
PROOF_TTL_SECONDS = (PROOF_RETENTION_DAYS - 1) * DAY_SECONDS  # 2592000, 30 days
PROOF_TTL_SECONDS_MAX = (PROOF_RETENTION_DAYS_MAX - 1) * DAY_SECONDS
KEY_PENDING_WINDOW_DAYS = 7  # the shortest: a deleted user stack's key goes soon

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS_LABEL = rf"^{LABEL}$"
DOMAIN_NAME = rf"^(?:{LABEL}\.)+{LABEL}$"
CONSTRUCT_ID = r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$"
# A member's id at the Exchange (a lowercase UUID): the key owner of personal Constructs.
USER_ID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
KMS_KEY_ARN = r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$"
ROLE_ARNS = r"^$|^arn:aws[a-z-]*:iam::\d{12}:role/atp-construct-runtime/\S+$"
CERTIFICATE_ARN = r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:certificate/[A-Za-z0-9-]+$"
IMAGE_URI = (
    r"^\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/[a-z0-9._/-]+@sha256:[a-f0-9]{64}$"
)
HTTPS_URL = r"^https://[^\s/]+(?:/\S*)?$"
REGISTRAR_ARN = r"^$|^arn:aws[a-z-]*:iam::\d{12}:.+$"
BUCKET_NAME = r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
TABLE_NAME = r"^[A-Za-z0-9_.-]{3,255}$"
PROBABILITY = r"^(?:0(?:\.\d+)?|1(?:\.0+)?)$"

# The account administers each key but cannot sign with it (nor grant signing), nor
# read its public key: Sign and GetPublicKey are for the owner's runtime roles only (the
# public key is in the register answer and the Exchange's key history).
KEY_ADMIN_ACTIONS = [
    "kms:CancelKeyDeletion",
    "kms:CreateAlias",
    "kms:DeleteAlias",
    "kms:DescribeKey",
    "kms:DisableKey",
    "kms:EnableKey",
    "kms:GetKeyPolicy",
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

# The Proof archive of local Constructs (organization template): served at the base
# path "archive" of the strict domain, so no Construct may have that id. Its function
# answers within API Gateway's integration timeout; nothing is streamed.
ARCHIVE = "archive"
ARCHIVE_FUNCTION_NAME = "atp-archive"
ARCHIVE_TIMEOUT_SECONDS = 29
ARCHIVE_MEMORY_MB = 512
ARCHIVE_ENTRY_POINT = ["/opt/venv/bin/python", "-m", "atp.construct.archive_aws"]
ARCHIVE_TABLE_PREFIX = "archive#"  # atp.construct.archive_aws.TABLE_PREFIX
# Requests per second, and burst, that API Gateway lets through to the archive (uploads
# and Challenges together); beyond it callers are answered 429, which uploaders retry.
ARCHIVE_RATE_LIMIT = 50
ARCHIVE_BURST_LIMIT = 100
# The archive's key encrypts and decrypts for S3 only; the account administers it
# without using it.
ARCHIVE_KEY_ADMIN_ACTIONS = [
    "kms:CancelKeyDeletion",
    "kms:CreateAlias",
    "kms:DeleteAlias",
    "kms:DescribeKey",
    "kms:DisableKey",
    "kms:DisableKeyRotation",
    "kms:EnableKey",
    "kms:EnableKeyRotation",
    "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus",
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
]
ARCHIVE_KEY_USE_ACTIONS = ["kms:Decrypt", "kms:GenerateDataKey"]

# IAM path of Construct runtime roles; the Exchange's guardrail SCP matches
# arn:aws:iam::*:role/atp-construct-runtime/* (aqlbr HOSTED_RUNTIME_ROLE_PATTERN). Each
# key owner has a path below it: /atp-construct-runtime/<owner>/.
RUNTIME_ROLE_PATH = "/atp-construct-runtime/"
# Parameter Store root: /atp/<owner>/exchange-api-key, /atp/<owner>/<construct-id>/<name>.
PARAMETER_ROOT = "/atp/"
API_KEY_PARAMETER = "exchange-api-key"
# The archive's Exchange API key: a key owner that is never a member's id (a UUID).
ARCHIVE_API_KEY_PARAMETER = PARAMETER_ROOT + ARCHIVE + "/" + API_KEY_PARAMETER
SIGN_ACTIONS = ["kms:Sign", "kms:GetPublicKey"]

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


def _output(
    stack: Stack,
    name: str,
    value: str,
    description: str,
    condition: cdk.CfnCondition | None = None,
) -> None:
    """Output ``name`` (only under ``condition``, when given). Outputs are kept in a
    separate scope, since an output may share its name with a parameter
    (``ConstructId``, ``ExchangeUrl``)."""
    outputs = stack.node.try_find_child("Outputs") or Construct(stack, "Outputs")
    output = cdk.CfnOutput(outputs, name, value=value, description=description, condition=condition)
    output.override_logical_id(name)


def _image_parameter(stack: Stack, image_uri: str | None) -> CfnParameter:
    """``ImageUri``: the runtime image by digest, defaulting to the release's."""
    default: dict[str, Any] = {}
    if image_uri is not None:
        if not re.match(IMAGE_URI, image_uri):
            raise ValueError(f"image_uri {image_uri!r} is not an ECR image pinned by digest")
        default["default"] = image_uri
    return CfnParameter(
        stack,
        "ImageUri",
        type="String",
        allowed_pattern=IMAGE_URI,
        description="The runtime image, pinned by digest (default: this release's image)",
        **default,
    )


# What a role that stores Proofs may do with its objects of a Proof bucket
# (atp.construct.aws.S3ObjectStore), and nothing else there: s3:GetObjectVersion
# reads the version recorded when a Proof was written, which a delete marker laid
# over it does not hide (s3:GetObject reads a Proof recorded without a version);
# s3:PutObjectRetention is what S3 asks of a put that carries a retention date, and
# in COMPLIANCE mode, the only one the bucket policy admits, it never shortens one.
# No s3:ListBucket or s3:ListBucketVersions, and no delete of any kind.
PROOF_OBJECT_ACTIONS = [
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:PutObject",
    "s3:PutObjectRetention",
]


def _proof_bucket(
    stack: Stack,
    logical_id: str,
    policy_logical_id: str,
    *,
    retention: CfnParameter,
    encryption: s3.CfnBucket.ServerSideEncryptionRuleProperty,
) -> s3.CfnBucket:
    """
    A bucket of Proofs and its bucket policy: the one definition of how Proofs are
    protected at rest, for the hosted Constructs' Proofs (``Proofs``) and for the
    archived Proofs of local Constructs (``Archive``). The two differ in
    ``encryption`` alone.

    - Object Lock, which is chosen when a bucket is created and needs versioning.
      Each Proof is written once with a ``COMPLIANCE`` retention date, its
      ``expires_at``; the default retention (``retention`` days) covers an object
      written without one. Until that date no principal, the account's root
      included, deletes or overwrites the stored version. A delete without a
      version id only lays a delete marker over it; Proofs are read by the version
      recorded when they were written (``PROOF_OBJECT_ACTIONS``), so the marker
      hides nothing.
    - The bucket policy: TLS only; every ``PutObject`` carries ``If-None-Match``
      (``S3ObjectStore.put``), so a stored Proof is not overwritten by a newer
      version, whoever writes; and no retention date in ``GOVERNANCE`` mode, which
      can be bypassed and shortened.
    - The lifecycle, on ``retention`` days as well: a Proof's retention date as written
      is never later than that after it is written (the Constructs register a
      ``proof_ttl_seconds`` within it; the archive refuses an ``expires_at`` beyond
      it), so its lock has ended when the lifecycle makes its version noncurrent
      (behind a delete marker) and, a day later, removes that version. The lifecycle
      never removes a version still under its lock: a Proof cited as evidence, whose
      lock was moved later (``s3:PutObjectRetention``, spec v0.3 §5.1), stays behind
      the marker, read by its version, until its moved date. A Challenge for a removed
      Proof is answered -32002 from the table's record (§12.2).
    """
    bucket = s3.CfnBucket
    proofs = bucket(
        stack,
        logical_id,
        object_lock_enabled=True,
        versioning_configuration=bucket.VersioningConfigurationProperty(status="Enabled"),
        object_lock_configuration=bucket.ObjectLockConfigurationProperty(
            object_lock_enabled="Enabled",
            rule=bucket.ObjectLockRuleProperty(
                default_retention=bucket.DefaultRetentionProperty(
                    mode="COMPLIANCE", days=retention.value_as_number
                )
            ),
        ),
        bucket_encryption=bucket.BucketEncryptionProperty(
            server_side_encryption_configuration=[encryption]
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
                bucket.RuleProperty(
                    id="ExpireProofs",
                    status="Enabled",
                    prefix="proofs/",
                    expiration_in_days=retention.value_as_number,
                    noncurrent_version_expiration=bucket.NoncurrentVersionExpirationProperty(
                        noncurrent_days=1
                    ),
                    abort_incomplete_multipart_upload=bucket.AbortIncompleteMultipartUploadProperty(
                        days_after_initiation=1
                    ),
                ),
                # A delete marker with no version left behind it is removed then,
                # not ProofRetentionDays later as the rule above would.
                bucket.RuleProperty(
                    id="RemoveDeleteMarkers",
                    status="Enabled",
                    prefix="proofs/",
                    expired_object_delete_marker=True,
                ),
            ]
        ),
    )
    proofs.apply_removal_policy(RemovalPolicy.RETAIN)
    objects = Fn.join("", [proofs.attr_arn, "/*"])
    s3.CfnBucketPolicy(
        stack,
        policy_logical_id,
        bucket=proofs.ref,
        policy_document={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "TlsOnly",
                    "Effect": "Deny",
                    "Principal": {"AWS": "*"},
                    "Action": "s3:*",
                    "Resource": [proofs.attr_arn, objects],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                },
                {
                    "Sid": "WriteOnce",
                    "Effect": "Deny",
                    "Principal": {"AWS": "*"},
                    "Action": "s3:PutObject",
                    "Resource": objects,
                    "Condition": {"Null": {"s3:if-none-match": "true"}},
                },
                {
                    "Sid": "ComplianceOnly",
                    "Effect": "Deny",
                    "Principal": {"AWS": "*"},
                    "Action": ["s3:PutObject", "s3:PutObjectRetention"],
                    "Resource": objects,
                    "Condition": {"StringEquals": {"s3:object-lock-mode": "GOVERNANCE"}},
                },
            ],
        },
    )
    return proofs


def owner_role_path(owner: str) -> str:
    """The IAM path of the runtime roles of a key owner (``owner``: a ``Fn::Sub`` term)."""
    return f"{RUNTIME_ROLE_PATH}{owner}/"


def owner_parameter_path(owner: str) -> str:
    """The Parameter Store path of a key owner (``owner``: a ``Fn::Sub`` term)."""
    return f"{PARAMETER_ROOT}{owner}/"


def _owner_key(
    stack: Stack,
    *,
    owner: str,
    description: str,
    alias: str,
    extra_signers: list[Any] | None = None,
) -> kms.CfnKey:
    """
    The ML-DSA-65 key of a key owner: only runtime roles under the owner's path may
    ``Sign`` or ``GetPublicKey`` (``aws:PrincipalArn``, so the policy holds before any
    such role exists), and the account administers the key without signing or
    granting. ``extra_signers`` are key policy statements (or ``Fn::If`` of one) that
    let further principals sign, for a key change in progress.

    ``owner`` is a ``Fn::Sub`` term (``${UserId}``); a shared Construct's key would
    use a different owner term with the same policy.
    """
    runtime_roles = Fn.sub(
        "arn:${AWS::Partition}:iam::${AWS::AccountId}:role" + owner_role_path(owner) + "*"
    )
    key = kms.CfnKey(
        stack,
        "Key",
        description=Fn.sub(description),
        key_spec="ML_DSA_65",
        key_usage="SIGN_VERIFY",
        enable_key_rotation=False,  # rotation is a key change at the Exchange (§4.6)
        pending_window_in_days=KEY_PENDING_WINDOW_DAYS,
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
                    # The account principal with a condition: IAM must also allow the
                    # role (its runtime policy names this key), and only roles under
                    # the owner's path qualify.
                    "Sid": "OwnerRuntimesSign",
                    "Effect": "Allow",
                    "Principal": {
                        "AWS": Fn.sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:root")
                    },
                    "Action": SIGN_ACTIONS,
                    "Resource": "*",
                    "Condition": {"ArnLike": {"aws:PrincipalArn": runtime_roles}},
                },
                *(extra_signers or []),
            ],
        },
    )
    # Deleting the stack schedules the key's deletion (shortest window); a replacement
    # (which a change set check refuses) would keep the old key.
    key.apply_removal_policy(RemovalPolicy.DESTROY)
    key.cfn_options.update_replace_policy = cdk.CfnDeletionPolicy.RETAIN
    kms.CfnAlias(stack, "KeyAlias", alias_name=Fn.sub(alias), target_key_id=key.ref)
    return key


class UserStack(Stack):
    """The user template: the signing key of one member's personal Constructs."""

    def __init__(self, scope: Construct, construct_id: str, *, version: str, **kwargs: Any):
        super().__init__(scope, construct_id, **_stack_props(version, "user"), **kwargs)
        user = CfnParameter(
            self,
            "UserId",
            type="String",
            allowed_pattern=USER_ID,
            description="The member's id at the Exchange (a lowercase UUID)",
        )
        CfnParameter(
            self,
            "OrganizationSlug",
            type="String",
            allowed_pattern=DNS_LABEL,
            description="The organization's slug (names the key's alias)",
        )
        reassigned = CfnParameter(
            self,
            "ReassignedRoleArns",
            type="String",
            default="",
            allowed_pattern=ROLE_ARNS,
            description=(
                "Comma-separated runtime role ARNs of Constructs being reassigned to this "
                "member, allowed to sign during their key change; empty otherwise"
            ),
        )
        has_reassigned = cdk.CfnCondition(
            self,
            "HasReassigned",
            expression=Fn.condition_not(Fn.condition_equals(reassigned.value_as_string, "")),
        )
        # A key change (spec §4.6) signs its key_proof with the new key too, from the
        # runtime role still under the previous owner's path: named here directly, so
        # the key policy alone lets it sign while the deployer reassigns.
        reassigning = Fn.condition_if(
            has_reassigned.logical_id,
            {
                "Sid": "ReassignedRuntimesSign",
                "Effect": "Allow",
                "Principal": {"AWS": Fn.split(",", reassigned.value_as_string)},
                "Action": SIGN_ACTIONS,
                "Resource": "*",
            },
            Fn.ref("AWS::NoValue"),
        )
        key = _owner_key(
            self,
            owner="${UserId}",
            description="ATP hosted Constructs of member ${UserId} (ML-DSA-65)",
            alias="alias/atp/${OrganizationSlug}/${UserId}",
            extra_signers=[reassigning],
        )

        _output(self, "TemplateVersion", version, "atp-python release of this template")
        _output(self, "UserId", user.value_as_string, "The member (pass to Constructs)")
        _output(self, "KeyArn", key.attr_arn, "The member's key (pass to Constructs as UserKeyArn)")
        _output(
            self,
            "RuntimeRolePath",
            Fn.sub(owner_role_path("${UserId}")),
            "IAM path of the member's Construct runtime roles",
        )
        _output(
            self,
            "ApiKeyParameterName",
            Fn.sub(owner_parameter_path("${UserId}") + API_KEY_PARAMETER),
            "SecureString the Exchange writes with the member's API key",
        )


class OrganizationStack(Stack):
    """The organization template: the domain, table, and bucket its Constructs share,
    and the Proof archive of its local Constructs."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        version: str,
        image_uri: str | None = None,
        **kwargs: Any,
    ):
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
            default=PROOF_RETENTION_DAYS,
            min_value=PROOF_RETENTION_DAYS_MIN,
            max_value=PROOF_RETENTION_DAYS_MAX,
            description=(
                "Days Proofs are kept (Object Lock COMPLIANCE default and lifecycle "
                "expiry); the platform's setting, never changed once provisioned"
            ),
        )
        lenient_access = CfnParameter(
            self,
            "LenientAccess",
            type="String",
            default="false",
            allowed_values=["true", "false"],
            description=(
                "true: also serve the lenient address <OrganizationSlug>.compat.<ParentDomain>, "
                "which accepts classical key exchange (tokens issued for it only)"
            ),
        )
        lenient_certificate = CfnParameter(
            self,
            "LenientCertificateArn",
            type="String",
            default="",
            allowed_pattern=f"^$|{CERTIFICATE_ARN}",
            description=(
                "ACM certificate of the lenient hostname, in this account and region "
                "(required when LenientAccess is true)"
            ),
        )
        image = _image_parameter(self, image_uri)
        rate_limit = CfnParameter(
            self,
            "ArchiveRateLimit",
            type="Number",
            default=ARCHIVE_RATE_LIMIT,
            min_value=1,
            max_value=10000,
            description="Requests per second API Gateway lets through to the Proof archive",
        )
        burst_limit = CfnParameter(
            self,
            "ArchiveBurstLimit",
            type="Number",
            default=ARCHIVE_BURST_LIMIT,
            min_value=1,
            max_value=5000,
            description="Burst of requests API Gateway lets through to the Proof archive",
        )
        lenient_on = cdk.CfnCondition(
            self, "LenientOn", expression=Fn.condition_equals(lenient_access, "true")
        )
        cdk.CfnRule(
            self,
            "LenientNeedsCertificate",
            rule_condition=Fn.condition_equals(lenient_access.value_as_string, "true"),
            assertions=[
                cdk.CfnRuleAssertion(
                    assert_=Fn.condition_not(
                        Fn.condition_equals(lenient_certificate.value_as_string, "")
                    ),
                    assert_description="LenientAccess true needs LenientCertificateArn",
                )
            ],
        )
        hostname = Fn.sub("${OrganizationSlug}.${ParentDomain}")
        lenient_hostname = Fn.sub(f"${{OrganizationSlug}}.{LENIENT_LABEL}.${{ParentDomain}}")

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
        # The lenient address: the same security policy (ML-KEM whenever the client
        # offers it); the passthrough in front does not require ML-KEM for this name.
        lenient_domain = apigw.CfnDomainName(
            self,
            "LenientDomain",
            domain_name=lenient_hostname,
            regional_certificate_arn=lenient_certificate.value_as_string,
            endpoint_configuration=apigw.CfnDomainName.EndpointConfigurationProperty(
                types=["REGIONAL"]
            ),
            security_policy=SECURITY_POLICY_NAME,
            endpoint_access_mode="STRICT",
        )
        lenient_domain.cfn_options.condition = lenient_on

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

        # The bucket of hosted Constructs' Proofs, encrypted by S3 (SSE-S3): each
        # Construct's role reads and writes only proofs/<construct-id>/*.
        proofs = _proof_bucket(
            self,
            "Proofs",
            "ProofsPolicy",
            retention=retention,
            encryption=s3.CfnBucket.ServerSideEncryptionRuleProperty(
                server_side_encryption_by_default=s3.CfnBucket.ServerSideEncryptionByDefaultProperty(
                    sse_algorithm="AES256"
                )
            ),
        )

        archive = self._archive(
            version=version,
            domain=domain,
            table=table,
            image=image,
            exchange=exchange,
            retention=retention,
            rate_limit=rate_limit,
            burst_limit=burst_limit,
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
        _output(
            self,
            "LenientHostname",
            Fn.condition_if(lenient_on.logical_id, lenient_hostname, "").to_string(),
            "Hostname of the lenient address, empty when off (pass to Constructs as "
            "LenientHostname)",
        )
        # Absent when LenientAccess is false (the domain does not exist then).
        _output(
            self,
            "LenientRegionalDomainName",
            lenient_domain.attr_regional_domain_name,
            "Upstream of the lenient address's passthrough (only when LenientAccess is true)",
            lenient_on,
        )
        _output(
            self,
            "LenientRegionalHostedZoneId",
            lenient_domain.attr_regional_hosted_zone_id,
            "Hosted zone id of the lenient regional domain (only when LenientAccess is true)",
            lenient_on,
        )
        _output(self, "StateTableName", table.table_name, "Shared table (pass to Constructs)")
        _output(self, "StateTableArn", table.table_arn, "Shared table ARN")
        _output(self, "ProofBucketName", proofs.ref, "Shared Proof bucket (pass to Constructs)")
        _output(self, "ProofBucketArn", proofs.attr_arn, "Shared Proof bucket ARN")
        _output(self, "ExchangeUrl", exchange.value_as_string, "The Exchange (pass to Constructs)")
        for name, (value, description) in archive.items():
            _output(self, name, value, description)

    def _archive(
        self,
        *,
        version: str,
        domain: apigw.CfnDomainName,
        table: dynamodb.Table,
        image: CfnParameter,
        exchange: CfnParameter,
        retention: CfnParameter,
        rate_limit: CfnParameter,
        burst_limit: CfnParameter,
    ) -> dict[str, tuple[str, str]]:
        """
        The Proof archive of local Constructs (``atp.construct.archive_service``): a
        bucket encrypted with its own KMS key, and one function at the base path
        ``archive`` of the strict domain that stores uploads and answers Challenges.
        Always part of the organization: a local Construct needs nothing else here.
        Returns the outputs (name → value, description).
        """
        arn = "arn:${AWS::Partition}:%s:${AWS::Region}:${AWS::AccountId}:%s"
        url = Fn.sub("https://${OrganizationSlug}.${ParentDomain}/" + ARCHIVE)
        did = Fn.sub("did:web:${OrganizationSlug}.${ParentDomain}:" + ARCHIVE)
        account = Fn.sub("arn:${AWS::Partition}:iam::${AWS::AccountId}:root")

        # Under the runtime role path, in a segment that is no member's id: the
        # Exchange's guardrail policy lets only its deploying roles create or change
        # roles under that path. The role signs with no key (no member's key policy
        # admits this segment, and the role has no kms:Sign) and reads one parameter,
        # its Exchange API key (ARCHIVE_API_KEY_PARAMETER).
        role = iam.Role(
            self,
            "ArchiveRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="The Proof archive of local Constructs",
            path=owner_role_path(ARCHIVE),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole"
                )
            ],
        )
        _logical_id(role, "ArchiveRole")

        # One key for the archive, not one per member: S3 encrypts with a symmetric
        # key (a member's key is ML-DSA, for signing only), a member with only local
        # Constructs has no user stack, and the archive does not know which member a
        # system belongs to. Only the archive's role may use it, and only through S3:
        # no other principal of the account reads a stored Proof.
        via_s3 = {"StringEquals": {"kms:ViaService": Fn.sub("s3.${AWS::Region}.amazonaws.com")}}
        key = kms.CfnKey(
            self,
            "ArchiveKey",
            description=Fn.sub("ATP Proof archive of ${OrganizationSlug} (S3 encryption)"),
            key_spec="SYMMETRIC_DEFAULT",
            key_usage="ENCRYPT_DECRYPT",
            enable_key_rotation=True,
            key_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AccountAdministers",
                        "Effect": "Allow",
                        "Principal": {"AWS": account},
                        "Action": ARCHIVE_KEY_ADMIN_ACTIONS,
                        "Resource": "*",
                    },
                    {
                        "Sid": "ArchiveEncryptsAndDecryptsThroughS3",
                        "Effect": "Allow",
                        "Principal": {"AWS": role.role_arn},
                        "Action": ARCHIVE_KEY_USE_ACTIONS,
                        "Resource": "*",
                        "Condition": via_s3,
                    },
                ],
            },
        )
        # Without the key the stored Proofs cannot be read: kept with the bucket.
        key.apply_removal_policy(RemovalPolicy.RETAIN)
        kms.CfnAlias(
            self,
            "ArchiveKeyAlias",
            alias_name=Fn.sub("alias/atp/${OrganizationSlug}/" + ARCHIVE),
            target_key_id=key.ref,
        )

        # The same bucket as Proofs but for its encryption: the archive's own key,
        # which no other principal of the account may use.
        proofs = _proof_bucket(
            self,
            "Archive",
            "ArchivePolicy",
            retention=retention,
            encryption=s3.CfnBucket.ServerSideEncryptionRuleProperty(
                server_side_encryption_by_default=s3.CfnBucket.ServerSideEncryptionByDefaultProperty(
                    sse_algorithm="aws:kms", kms_master_key_id=key.attr_arn
                ),
                bucket_key_enabled=True,
            ),
        )

        log_group = logs.CfnLogGroup(
            self,
            "ArchiveLogs",
            log_group_name="/aws/lambda/" + ARCHIVE_FUNCTION_NAME,
            retention_in_days=90,
        )

        # Least privilege: its objects (PROOF_OBJECT_ACTIONS), its key through S3, and
        # its own items of the shared table (the record of each Proof, and nonces).
        # No s3:ListBucket (the table says whether a Proof exists), no
        # s3:DeleteObject or s3:DeleteObjectVersion, no s3:BypassGovernanceRetention,
        # no change to the bucket's configuration, no signing key, and one parameter:
        # the archive's Exchange API key, with which it reads the key histories and
        # system records it verifies (spec v0.3 §4.6). The AWS managed key aws/ssm
        # decrypts through SSM for any principal of the account, so ssm:GetParameter
        # on this one parameter is what confines it.
        policy = iam.Policy(self, "ArchiveRolePolicy", roles=[role])
        _logical_id(policy, "ArchiveRolePolicy")
        policy.add_statements(
            iam.PolicyStatement(
                actions=["dynamodb:GetItem", "dynamodb:PutItem"],
                resources=[table.table_arn],
                conditions={
                    "ForAllValues:StringLike": {
                        "dynamodb:LeadingKeys": [ARCHIVE_TABLE_PREFIX + "*"]
                    }
                },
            ),
            iam.PolicyStatement(
                actions=PROOF_OBJECT_ACTIONS,
                resources=[Fn.join("", [proofs.attr_arn, "/proofs/*"])],
            ),
            iam.PolicyStatement(
                actions=ARCHIVE_KEY_USE_ACTIONS, resources=[key.attr_arn], conditions=via_s3
            ),
            iam.PolicyStatement(
                actions=["ssm:GetParameter"],
                resources=[Fn.sub(arn % ("ssm", "parameter" + ARCHIVE_API_KEY_PARAMETER))],
            ),
        )

        function = lambda_.CfnFunction(
            self,
            "ArchiveFunction",
            function_name=ARCHIVE_FUNCTION_NAME,
            description="ATP Proof archive of local Constructs: uploads and Challenges",
            package_type="Image",
            code=lambda_.CfnFunction.CodeProperty(image_uri=image.value_as_string),
            # The Construct runtime's image, started as the archive.
            image_config=lambda_.CfnFunction.ImageConfigProperty(entry_point=ARCHIVE_ENTRY_POINT),
            architectures=["arm64"],
            role=role.role_arn,
            memory_size=ARCHIVE_MEMORY_MB,
            timeout=ARCHIVE_TIMEOUT_SECONDS,
            logging_config=lambda_.CfnFunction.LoggingConfigProperty(
                log_group=log_group.ref, log_format="Text"
            ),
            environment=lambda_.CfnFunction.EnvironmentProperty(
                variables={
                    "ATP_EXCHANGE_URL": exchange.value_as_string,
                    "ATP_ARCHIVE_URL": url,
                    "ATP_ARCHIVE_DID": did,
                    "ATP_TABLE": table.table_name,
                    "ATP_TABLE_PREFIX": ARCHIVE_TABLE_PREFIX,
                    "ATP_BUCKET": proofs.ref,
                    "ATP_ARCHIVE_KMS_KEY_ID": key.attr_arn,
                    "ATP_ARCHIVE_RETENTION_DAYS": retention.value_as_string,
                    "ATP_API_KEY_PARAMETER": ARCHIVE_API_KEY_PARAMETER,
                }
            ),
        )
        function.node.add_dependency(policy)

        # The archive's REST API, served only through the strict domain at the base
        # path "archive", and never mapped on the lenient domain: uploads and
        # Challenges are signed requests of ATP systems.
        api = apigw.CfnRestApi(
            self,
            "ArchiveApi",
            name=ARCHIVE_FUNCTION_NAME,
            description="ATP Proof archive of local Constructs",
            endpoint_configuration=apigw.CfnRestApi.EndpointConfigurationProperty(
                types=["REGIONAL"]
            ),
            disable_execute_api_endpoint=True,
            security_policy=SECURITY_POLICY_NAME,
            endpoint_access_mode="STRICT",
            # A Proof reaches the function as its exact bytes (base64), and comes back so.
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
            "ArchiveProxyResource",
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
                authorization_type="NONE",  # every call is a signed request (§7.5)
                integration=integration,
            )
            for logical, resource_id in (
                ("ArchiveRootMethod", api.attr_root_resource_id),  # /archive
                ("ArchiveProxyMethod", proxy.ref),  # /archive/…
            )
        ]
        deployment = apigw.CfnDeployment(
            self,
            "ArchiveDeployment" + hashlib.sha256(version.encode()).hexdigest()[:10],
            rest_api_id=api.ref,
            description=f"atp-python {version}",
        )
        deployment.node.add_dependency(*methods)
        stage = apigw.CfnStage(
            self,
            "ArchiveStage",
            rest_api_id=api.ref,
            deployment_id=deployment.ref,
            stage_name=STAGE,
            # Rate limiting (spec §12.2, §13.2): beyond it API Gateway answers 429
            # before the function runs.
            method_settings=[
                apigw.CfnStage.MethodSettingProperty(
                    resource_path="/*",
                    http_method="*",
                    throttling_rate_limit=rate_limit.value_as_number,
                    throttling_burst_limit=burst_limit.value_as_number,
                )
            ],
        )
        mapping = apigw.CfnBasePathMapping(
            self,
            "ArchiveMapping",
            domain_name=domain.ref,
            base_path=ARCHIVE,
            rest_api_id=api.ref,
            stage=STAGE,
        )
        mapping.node.add_dependency(stage)
        lambda_.CfnPermission(
            self,
            "ArchiveApiInvokes",
            action="lambda:InvokeFunction",
            function_name=function.attr_arn,
            principal="apigateway.amazonaws.com",
            source_arn=Fn.sub(arn % ("execute-api", "${Api}/" + STAGE + "/*/*"), {"Api": api.ref}),
        )
        return {
            "ArchiveUrl": (url, "The Proof archive of local Constructs: uploads, Challenges"),
            "ArchiveDid": (did, "The archive's DID: the aud of uploads"),
            "ArchiveBucketName": (proofs.ref, "The archive's bucket"),
            "ArchiveKeyArn": (key.attr_arn, "The KMS key of the archive's bucket"),
            "ArchiveFunctionArn": (function.attr_arn, "The archive's function"),
            "ArchiveRestApiId": (api.ref, "The archive's REST API"),
            "ArchiveApiKeyParameterName": (
                ARCHIVE_API_KEY_PARAMETER,
                "SecureString the Exchange writes with the archive's Exchange API key",
            ),
        }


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
        CfnParameter(
            self,
            "UserId",
            type="String",
            allowed_pattern=USER_ID,
            description="Output UserId of the user stack of the member who hosts it",
        )
        user_key = CfnParameter(
            self,
            "UserKeyArn",
            type="String",
            allowed_pattern=KMS_KEY_ARN,
            description="Output KeyArn of the same user stack",
        )
        name = CfnParameter(
            self,
            "ConstructName",
            type="String",
            default="",
            max_length=256,
            description="The registered system name (default: the ConstructId)",
        )
        image = _image_parameter(self, image_uri)
        hostname = CfnParameter(
            self,
            "Hostname",
            type="String",
            allowed_pattern=DOMAIN_NAME,
            description="Output Hostname of the organization stack",
        )
        lenient_hostname = CfnParameter(
            self,
            "LenientHostname",
            type="String",
            default="",
            allowed_pattern=f"^$|{DOMAIN_NAME}",
            description=(
                "Output LenientHostname of the organization stack to serve the lenient "
                "address too; empty: not served there"
            ),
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
        proof_ttl = CfnParameter(
            self,
            "ProofTtlSeconds",
            type="Number",
            default=PROOF_TTL_SECONDS,
            min_value=DAY_SECONDS,
            max_value=PROOF_TTL_SECONDS_MAX,
            description=(
                "Registered proof_ttl_seconds: at most (ProofRetentionDays - 1) * 86400 "
                "of the organization stack (the Exchange enforces it)"
            ),
        )
        registrar = CfnParameter(
            self,
            "RegistrarArn",
            type="String",
            default="",
            allowed_pattern=REGISTRAR_ARN,
            description="IAM principal allowed to invoke the function (registration); optional",
        )
        # The conversation page (atp.construct.conversation): who may open it and what
        # it links to. Each defaults to empty; without OrganizationId the Construct
        # serves no conversation page.
        organization_id = CfnParameter(
            self,
            "OrganizationId",
            type="String",
            default="",
            allowed_pattern=f"^$|{USER_ID}",
            description="The organization (the conversation grant's org); empty: no conversations",
        )
        console_url = CfnParameter(
            self,
            "ConsoleUrl",
            type="String",
            default="",
            allowed_pattern=f"^$|{HTTPS_URL}",
            description="The web console (the conversation page's links)",
        )
        exchange_public_url = CfnParameter(
            self,
            "ExchangePublicUrl",
            type="String",
            default="",
            allowed_pattern=f"^$|{HTTPS_URL}",
            description="The Exchange as grants name it (iss); empty: ExchangeUrl",
        )
        conversation_agents = CfnParameter(
            self,
            "ConversationAgents",
            type="String",
            default="",
            max_length=2048,
            description=(
                "JSON: the agent (or list of agents) conversations are held with "
                "(atp.construct.conversation.ConversationAgent)"
            ),
        )
        # /archive of the organization's hostname is its Proof archive.
        cdk.CfnRule(
            self,
            "ArchiveIsReserved",
            assertions=[
                cdk.CfnRuleAssertion(
                    assert_=Fn.condition_not(Fn.condition_equals(cid.value_as_string, ARCHIVE)),
                    assert_description="ConstructId archive is reserved for the Proof archive",
                )
            ],
        )
        has_name = cdk.CfnCondition(
            self, "HasName", expression=Fn.condition_not(Fn.condition_equals(name, ""))
        )
        has_registrar = cdk.CfnCondition(
            self, "HasRegistrar", expression=Fn.condition_not(Fn.condition_equals(registrar, ""))
        )
        has_lenient = cdk.CfnCondition(
            self,
            "HasLenient",
            expression=Fn.condition_not(Fn.condition_equals(lenient_hostname, "")),
        )

        function_name = Fn.sub("atp-${ConstructId}")
        group_name = Fn.sub("atp-${ConstructId}")
        owner = "${UserId}"  # the key owner: the member (shared Constructs: later)
        api_key_parameter = Fn.sub(owner_parameter_path(owner) + API_KEY_PARAMETER)
        parameter_prefix = Fn.sub(owner_parameter_path(owner) + "${ConstructId}/")
        parameter_arn = "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter"
        url = Fn.sub("https://${Hostname}/${ConstructId}")
        arn = "arn:${AWS::Partition}:%s:${AWS::Region}:${AWS::AccountId}:%s"
        function_arn = Fn.sub(arn % ("lambda", "function:atp-${ConstructId}"))

        role = iam.Role(
            self,
            "RuntimeRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="Runtime of an ATP Construct",
            # The organization's guardrail SCP lets only roles under
            # /atp-construct-runtime/ sign with KMS; the member's key, only roles under
            # the member's path.
            path=Fn.sub(owner_role_path(owner)),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole"
                )
            ],
        )
        _logical_id(role, "RuntimeRole")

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
        # resources, its member's key and API key, and its keys of the shared table and
        # bucket (PROOF_OBJECT_ACTIONS on its Proofs, and no delete). No s3:ListBucket:
        # whether a Proof exists, and which version it is, is read from the table. No
        # KMS permission for Parameter Store: the AWS managed key aws/ssm decrypts for
        # any principal of the account calling through SSM, so ssm:GetParameter on a
        # parameter is what confines reading it (and no ssm:GetParametersByPath, which
        # is authorized on the path asked, not on the parameters returned).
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
                actions=PROOF_OBJECT_ACTIONS,
                resources=[
                    Fn.sub("arn:${AWS::Partition}:s3:::${ProofBucketName}/proofs/${ConstructId}/*")
                ],
            ),
            iam.PolicyStatement(actions=SIGN_ACTIONS, resources=[user_key.value_as_string]),
            iam.PolicyStatement(
                actions=["ssm:GetParameter"],
                resources=[
                    Fn.sub(parameter_arn + owner_parameter_path(owner) + API_KEY_PARAMETER),
                    Fn.sub(parameter_arn + owner_parameter_path(owner) + "${ConstructId}/*"),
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
            # A streamed response may run up to API Gateway's 15 minutes; a stream is
            # interrupted, and its use committed, at ATP_STREAM_LEASE_SECONDS.
            timeout=FUNCTION_TIMEOUT_SECONDS,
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
                    "ATP_API_KEY_PARAMETER": api_key_parameter,
                    "ATP_PARAMETER_PREFIX": parameter_prefix,
                    "ATP_TABLE": table_name.value_as_string,
                    "ATP_TABLE_PREFIX": Fn.sub("${ConstructId}#"),
                    "ATP_BUCKET": bucket_name.value_as_string,
                    "ATP_PROOF_PREFIX": Fn.sub("proofs/${ConstructId}/"),
                    # The kid is derived from the key (atp.construct.aws.kms_kid), so a
                    # key change needs no kid in the template.
                    "ATP_KMS_KEY_ID": user_key.value_as_string,
                    "ATP_ROUTES": routes.value_as_string,
                    "ATP_SCHEDULER_ROLE_ARN": scheduler_role.role_arn,
                    "ATP_SCHEDULER_GROUP": group_name,
                    "ATP_PROOF_TTL_SECONDS": proof_ttl.value_as_string,
                    "ATP_CHALLENGE_PROBABILITY": probability.value_as_string,
                    # The lenient address's hostname (empty: none); there the runtime
                    # serves only tokens issued for it.
                    "ATP_CONSTRUCT_LENIENT_HOSTS": lenient_hostname.value_as_string,
                    "ATP_STREAM_LEASE_SECONDS": str(STREAM_LEASE_SECONDS),
                    # The conversation page: the grant's construct_id, org, and sub (the
                    # member it belongs to), the console it links to, the agents.
                    "ATP_CONSTRUCT_ID": cid.value_as_string,
                    "ATP_CONSTRUCT_OWNER_TYPE": "user",
                    "ATP_CONSTRUCT_OWNER_USER_ID": Fn.ref("UserId"),
                    "ATP_ORGANIZATION_ID": organization_id.value_as_string,
                    "ATP_CONSOLE_URL": console_url.value_as_string,
                    "ATP_EXCHANGE_PUBLIC_URL": exchange_public_url.value_as_string,
                    "ATP_CONSTRUCT_AGENTS": conversation_agents.value_as_string,
                }
            ),
        )
        # The function starts only once its role may write its logs, sign, read its
        # parameters, and reach its keys of the table and bucket. LoggingConfig already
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
        # Response streaming (spec v0.3 §7.8): API Gateway invokes the function with
        # InvokeWithResponseStream and passes its response on as it comes (the runtime
        # answers in the HTTP integration format, atp.construct.lambda_runtime). The
        # client-facing TLS is the custom domain's, as for a buffered response.
        integration = apigw.CfnMethod.IntegrationProperty(
            type="AWS_PROXY",
            integration_http_method="POST",
            uri=Fn.sub(
                "arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/2021-11-15/"
                "functions/${Function}/response-streaming-invocations",
                {"Function": function.attr_arn},
            ),
            response_transfer_mode="STREAM",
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
        lenient_mapping = apigw.CfnBasePathMapping(
            self,
            "LenientMapping",
            domain_name=lenient_hostname.value_as_string,
            base_path=cid.value_as_string,
            rest_api_id=api.ref,
            stage=STAGE,
        )
        lenient_mapping.cfn_options.condition = has_lenient
        lenient_mapping.node.add_dependency(stage)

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
        _output(
            self,
            "LenientUrl",
            Fn.condition_if(
                has_lenient.logical_id, Fn.sub("https://${LenientHostname}/${ConstructId}"), ""
            ).to_string(),
            "The Construct on the lenient address; empty when not served there",
        )
        _output(self, "FunctionName", function.ref, "The function")
        _output(self, "FunctionArn", function.attr_arn, "Invoke with the register event")
        _output(
            self,
            "ParameterPathPrefix",
            parameter_prefix,
            "Parameter Store prefix of its credentials (SecureString, written by the Exchange)",
        )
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
    Synthesize the three templates; returns ``{file name: template}``. Raises
    ``ValueError`` if a template references a CDK asset or the bootstrap stack.
    """
    app = cdk.App(outdir=outdir, context=SYNTH_CONTEXT)
    org = OrganizationStack(app, "AtpOrganization", version=version, image_uri=image_uri)
    user = UserStack(app, "AtpUser", version=version)
    construct = ConstructStack(app, "AtpConstruct", version=version, image_uri=image_uri)
    assembly = app.synth()
    templates = {
        ORG_TEMPLATE: assembly.get_stack_by_name(org.stack_name).template,
        USER_TEMPLATE: assembly.get_stack_by_name(user.stack_name).template,
        CONSTRUCT_TEMPLATE: assembly.get_stack_by_name(construct.stack_name).template,
    }
    for name, template in templates.items():
        problems = deployment_problems(template)
        if problems:
            raise ValueError(f"{name}: {'; '.join(problems)}")
    return templates
