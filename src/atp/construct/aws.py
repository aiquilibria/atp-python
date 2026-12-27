"""
AWS backend of the Construct runtime (extra ``aws``: ``pip install atp-python[aws]``).

=========================  ==========================================================
``DynamoKeyValueStore``     DynamoDB: ``PutItem`` with a condition on ``version``
                            (or ``attribute_not_exists``), strongly consistent reads,
                            and ``expires_at`` as the table's TTL attribute
``S3ObjectStore``           S3 with Object Lock: ``PutObject`` with
                            ``If-None-Match: *`` and a retention date per object
                            (``COMPLIANCE`` by default); needs no ``ListBucket``
``ParameterStoreSecrets``   SSM Parameter Store: ``GetParameter`` of ``SecureString``
                            parameters, cached per instance
``KmsSigner``               AWS KMS with a ``ML_DSA_65`` key (``SIGN_VERIFY``): ``Sign``
                            with ``ML_DSA_SHAKE_256``; messages up to 4096 bytes are
                            sent ``RAW``, longer ones as their 64-byte representative
                            μ (``EXTERNAL_MU``, FIPS 204 §6.2); the public key comes
                            from ``GetPublicKey`` (DER SubjectPublicKeyInfo)
``EventBridgeScheduler``    EventBridge Scheduler: one-time ``at()`` schedules that
                            invoke the function with the event, deleted after
                            completion
=========================  ==========================================================

``lambda_handler`` serves HTTP calls with ``ConstructApp`` (a Lambda function URL,
payload format 2.0, or an API Gateway REST API Lambda proxy integration, payload
format 1.0), the scheduler's events, the one-shot ``register`` event, and the
``change_key`` event (a key change, spec §4.6), each answered whole. The container
image runs ``atp.construct.lambda_runtime`` instead, a Runtime API client that streams
HTTP responses and the ``run_task`` event with ``"stream": true`` (spec v0.3 §7.8);
``construct_from_env`` builds the Construct from the environment (see the
deployments under ``deploy/aws``: ``app.py`` and ``HOSTED.md``).
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import boto3
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.serialization import load_der_public_key

from atp.construct.app import ConstructApp
from atp.construct.ports import (
    ConditionFailedError,
    HttpRequest,
    HttpResponse,
    Item,
    StoredObject,
)
from atp.construct.runtime import EVENT, Construct, Settings, routes_from_config
from atp.construct.stores import PROOF_PREFIX
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.exceptions import ATPKeyError
from atp.core.hashing import canonical_timestamp
from atp.core.keys import ML_DSA_65, VerifyingKey, registration_entry, validate_kid
from atp.core.models import SystemRegistration

logger = logging.getLogger(__name__)

KMS_KEY_SPEC = "ML_DSA_65"
KMS_SIGNING_ALGORITHM = "ML_DSA_SHAKE_256"
KMS_MAX_RAW_MESSAGE = 4096


def _code(error: ClientError) -> str:
    return str(error.response.get("Error", {}).get("Code", ""))


# ---------------------------------------------------------------------------
# DynamoDB
# ---------------------------------------------------------------------------


class DynamoKeyValueStore:
    """
    A ``KeyValueStore`` in a DynamoDB table with partition key ``pk`` (string) and
    TTL attribute ``expires_at``. Items: ``pk``, ``value`` (JSON), ``version``,
    ``expires_at``. DynamoDB deletes expired items lazily, so reads and creates also
    treat an item whose ``expires_at`` has passed as absent.

    ``prefix`` is prepended to every ``pk``: Constructs that share a table each keep
    their items under a distinct prefix (``<construct-id>#`` in the hosted
    deployment, where IAM confines each Construct to its prefix with
    ``dynamodb:LeadingKeys``).
    """

    def __init__(self, table: str, *, client: Any = None, clock: Any = time.time, prefix: str = ""):
        self.table = table
        self.client = client or boto3.client("dynamodb")
        self._clock = clock
        self.prefix = prefix

    def get(self, key: str) -> Item | None:
        response = self.client.get_item(
            TableName=self.table, Key={"pk": {"S": self.prefix + key}}, ConsistentRead=True
        )
        item = response.get("Item")
        if item is None:
            return None
        if "expires_at" in item and float(item["expires_at"]["N"]) <= self._clock():
            return None
        return Item(json.loads(item["value"]["S"]), int(item["version"]["N"]))

    def put(
        self,
        key: str,
        value: dict[str, Any],
        *,
        expect: int | None,
        expires_at: float | None = None,
    ) -> int:
        version = 1 if expect is None else expect + 1
        item: dict[str, Any] = {
            "pk": {"S": self.prefix + key},
            "value": {"S": json.dumps(value, separators=(",", ":"), sort_keys=True)},
            "version": {"N": str(version)},
        }
        if expires_at is not None:
            item["expires_at"] = {"N": str(int(expires_at) + 1)}
        if expect is None:
            condition = "attribute_not_exists(pk) OR expires_at <= :now"
            values = {":now": {"N": str(int(self._clock()))}}
        else:
            condition = "version = :expect"
            values = {":expect": {"N": str(expect)}}
        try:
            self.client.put_item(
                TableName=self.table,
                Item=item,
                ConditionExpression=condition,
                ExpressionAttributeValues=values,
            )
        except ClientError as e:
            if _code(e) == "ConditionalCheckFailedException":
                raise ConditionFailedError(f"conditional write of {key} failed") from e
            raise
        return version


# ---------------------------------------------------------------------------
# S3
# ---------------------------------------------------------------------------


def _version_id(response: Mapping[str, Any]) -> str | None:
    """The version id in an S3 response; ``None`` where the bucket has no versions
    (S3 then sends none, or ``null``)."""
    version = response.get("VersionId")
    return str(version) if version and version != "null" else None


class S3ObjectStore:
    """
    An ``ObjectStore`` in an S3 bucket created with Object Lock. Each object is
    written once (``If-None-Match: *``) with a retention date; in ``COMPLIANCE``
    mode no user, including the account root, can delete or overwrite it before.

    The store needs ``s3:GetObject``, ``s3:GetObjectVersion``, ``s3:PutObject``, and
    ``s3:PutObjectRetention`` on its keys only. Without ``s3:ListBucket`` S3
    answers a missing key with ``AccessDenied``, which ``get`` raises rather than
    reading as absent: the runtime asks only for Proofs its index holds
    (``ObjectProofStore``). ``NoSuchKey`` (granted ``ListBucket``) reads as absent.

    The bucket is versioned (Object Lock requires it), and the lock is on the
    version written. A delete without a version id, which an administrator of the
    account can make, removes nothing but lays a delete marker over that version, and
    a read by key alone then finds no object. ``put`` therefore returns the
    ``VersionId`` S3 assigned, for the caller's record of the object, and a read
    with ``version`` asks for that version (``s3:GetObjectVersion``), which a delete
    marker does not hide. The store never lists versions. A read by version that S3
    refuses (a role without ``s3:GetObjectVersion``, from a template older than the
    image) is tried again by key alone.

    ``mode=None`` is a bucket without Object Lock: objects are still written once,
    with no retention date. ``kms_key_id`` encrypts each object with that KMS key
    (SSE-KMS), as the Proof archive's bucket is.
    """

    def __init__(
        self,
        bucket: str,
        *,
        client: Any = None,
        mode: str | None = "COMPLIANCE",
        prefix: str = "",
        kms_key_id: str | None = None,
    ):
        self.bucket = bucket
        self.client = client or boto3.client("s3")
        self.mode = mode
        self.prefix = prefix
        self.kms_key_id = kms_key_id

    def put(self, key: str, data: bytes, *, retain_until: datetime) -> str | None:
        """Write ``key`` once; returns the version id S3 gave it (``None`` in a
        bucket without versioning)."""
        until = retain_until if retain_until.tzinfo else retain_until.replace(tzinfo=UTC)
        if until.microsecond:
            # The date is sent in whole seconds: the next one, never an earlier date.
            until = until.replace(microsecond=0) + timedelta(seconds=1)
        extra: dict[str, Any] = {}
        if self.mode is not None:
            extra.update(ObjectLockMode=self.mode, ObjectLockRetainUntilDate=until)
        if self.kms_key_id:
            extra.update(
                ServerSideEncryption="aws:kms", SSEKMSKeyId=self.kms_key_id, BucketKeyEnabled=True
            )
        try:
            response = self.client.put_object(
                Bucket=self.bucket,
                Key=self.prefix + key,
                Body=data,
                ContentType="application/json",
                IfNoneMatch="*",
                ChecksumAlgorithm="SHA256",
                **extra,
            )
        except ClientError as e:
            if _code(e) in ("PreconditionFailed", "ConditionalRequestConflict", "412"):
                raise ConditionFailedError(f"object {key} exists") from e
            raise
        return _version_id(response)

    def extend_retention(self, key: str, until: datetime, *, version: str | None = None) -> None:
        """
        Move the ``COMPLIANCE`` retention date of ``key`` (of ``version`` when given)
        to ``until`` (``s3:PutObjectRetention``, which in ``COMPLIANCE`` mode only
        ever extends a date): the version's bytes are not rewritten, and S3's
        lifecycle does not remove a version while it is locked, so the Proof is kept
        until the new date even past the bucket's lifecycle expiry (its version then
        sits behind a delete marker, and is read by its version id). The caller asks
        only for a date later than the one it recorded (S3 refuses to shorten a
        ``COMPLIANCE`` date); the store reads no retention (no
        ``s3:GetObjectRetention``). Without Object Lock, nothing to do.
        """
        if self.mode is None:
            return
        until = until if until.tzinfo else until.replace(tzinfo=UTC)
        if until.microsecond:
            until = until.replace(microsecond=0) + timedelta(seconds=1)
        where: dict[str, Any] = {"Bucket": self.bucket, "Key": self.prefix + key}
        if version is not None:
            where["VersionId"] = version
        try:
            self.client.put_object_retention(
                **where, Retention={"Mode": self.mode, "RetainUntilDate": until}
            )
        except ClientError as e:
            if _code(e) in ("NoSuchKey", "NoSuchVersion", "404"):
                raise KeyError(key) from e
            raise

    def read(self, key: str, *, version: str | None = None) -> StoredObject | None:
        """
        The bytes of ``key`` and their version id: of ``version`` when given (a
        delete marker over it does not hide it), else of the current version.
        """
        where = {"Bucket": self.bucket, "Key": self.prefix + key}
        try:
            if version is None:
                response = self.client.get_object(**where)
            else:
                try:
                    response = self.client.get_object(**where, VersionId=version)
                except ClientError as e:
                    if _code(e) not in ("AccessDenied", "403"):
                        raise
                    logger.warning(
                        f"Reading version {version} of {key} was refused "
                        "(s3:GetObjectVersion?); reading the current version"
                    )
                    response = self.client.get_object(**where)
        except ClientError as e:
            if _code(e) in ("NoSuchKey", "NoSuchVersion", "404"):
                return None
            raise
        data: bytes = response["Body"].read()
        return StoredObject(data, _version_id(response))

    def get(self, key: str, *, version: str | None = None) -> bytes | None:
        stored = self.read(key, version=version)
        return stored.data if stored is not None else None


# ---------------------------------------------------------------------------
# Systems Manager Parameter Store
# ---------------------------------------------------------------------------


class ParameterStoreSecrets:
    """
    A ``SecretStore`` in SSM Parameter Store: ``name`` is the parameter
    ``<prefix><name>``, read with ``GetParameter`` and ``WithDecryption`` (a
    ``SecureString``; with the AWS managed key ``alias/aws/ssm`` the reader needs
    ``ssm:GetParameter`` on the parameter and no KMS permission).

    Values are cached for ``ttl`` seconds: standard parameters share a throughput
    limit per account and region, and a credential is read on every proxied call.
    A missing parameter raises ``KeyError`` and is not cached.
    """

    def __init__(
        self,
        *,
        client: Any = None,
        prefix: str = "",
        ttl: float = 300.0,
        clock: Any = time.monotonic,
    ):
        self.client = client or boto3.client("ssm")
        self.prefix = prefix
        self.ttl = ttl
        self._clock = clock
        self._cache: dict[str, tuple[float, str]] = {}

    def get(self, name: str) -> str:
        parameter = self.prefix + name
        cached = self._cache.get(parameter)
        now = self._clock()
        if cached is not None and cached[0] > now:
            return cached[1]
        try:
            response = self.client.get_parameter(Name=parameter, WithDecryption=True)
        except ClientError as e:
            if _code(e) == "ParameterNotFound":
                raise KeyError(name) from e
            raise
        value = str(response["Parameter"]["Value"])
        self._cache[parameter] = (now + self.ttl, value)
        return value


# ---------------------------------------------------------------------------
# KMS
# ---------------------------------------------------------------------------


def external_mu(public_key: bytes, message: bytes, context: bytes = b"") -> bytes:
    """
    The message representative μ of ML-DSA (FIPS 204 Algorithm 7, line 6) for pure
    ML-DSA with ``context``: ``SHAKE256(SHAKE256(pk, 64) || 0 || len(ctx) || ctx || M, 64)``.
    """
    if len(context) > 255:
        raise ValueError("an ML-DSA context is at most 255 bytes")
    tr = hashlib.shake_256(public_key).digest(64)
    return hashlib.shake_256(tr + bytes((0, len(context))) + context + message).digest(64)


def kms_kid(public_key: bytes) -> str:
    """
    The ``kid`` derived from a raw public key: ``kms-`` and the first 12 hex digits
    of its SHA-256. Every Construct that registers the key names it alike, and a
    key change (a new key) always brings a new ``kid``.
    """
    return "kms-" + hashlib.sha256(public_key).hexdigest()[:12]


class KmsSigner:
    """
    A ``Signer`` whose ML-DSA-65 private key stays in AWS KMS (spec §4.6).

    Args:
        key_id: Key id, ARN, or alias of a KMS key with key spec ``ML_DSA_65`` and
            key usage ``SIGN_VERIFY``.
        kid: The key identifier registered at the Exchange; ``None`` derives it
            from the public key (``kms_kid``).
        client: A ``kms`` client.
        public_key: The raw public key, if known (skips ``GetPublicKey``).
    """

    def __init__(
        self,
        key_id: str,
        *,
        kid: str | None = "k1",
        client: Any = None,
        public_key: bytes | None = None,
    ):
        self.key_id = key_id
        self.alg = ML_DSA_65
        self.client = client or boto3.client("kms")
        if public_key is None:
            response = self.client.get_public_key(KeyId=key_id)
            if response.get("KeySpec") != KMS_KEY_SPEC:
                raise ATPKeyError(f"KMS key {key_id} is not {KMS_KEY_SPEC}")
            if KMS_SIGNING_ALGORITHM not in response.get("SigningAlgorithms", []):
                raise ATPKeyError(f"KMS key {key_id} does not sign with {KMS_SIGNING_ALGORITHM}")
            loaded = load_der_public_key(response["PublicKey"])
            public_key = loaded.public_bytes_raw()  # type: ignore[union-attr]
        self.public_key = VerifyingKey(ML_DSA_65, public_key)
        self.kid = validate_kid(kms_kid(public_key) if kid is None else kid)

    def __repr__(self) -> str:
        return f"KmsSigner(key_id={self.key_id!r}, kid={self.kid!r})"

    def sign(self, message: bytes) -> bytes:
        """Pure ML-DSA-65 with an empty context, by KMS."""
        if len(message) <= KMS_MAX_RAW_MESSAGE:
            body, message_type = message, "RAW"
        else:
            body, message_type = external_mu(self.public_key.public_bytes, message), "EXTERNAL_MU"
        response = self.client.sign(
            KeyId=self.key_id,
            Message=body,
            MessageType=message_type,
            SigningAlgorithm=KMS_SIGNING_ALGORITHM,
        )
        signature: bytes = response["Signature"]
        return signature


# ---------------------------------------------------------------------------
# EventBridge Scheduler
# ---------------------------------------------------------------------------


class EventBridgeScheduler:
    """
    A ``Scheduler`` on EventBridge Scheduler: each event is a one-time schedule
    ``at(…)`` (UTC) that invokes ``target_arn`` (the function) with the event as
    input, through ``role_arn``, and is deleted after it runs. Schedules fire to
    the minute; an event due sooner than ``min_delay`` seconds is set that far out.
    """

    def __init__(
        self,
        target_arn: str,
        role_arn: str,
        *,
        group: str = "default",
        prefix: str = "atp-",
        client: Any = None,
        min_delay: float = 60.0,
        clock: Any = time.time,
    ):
        self.target_arn = target_arn
        self.role_arn = role_arn
        self.group = group
        self.prefix = prefix
        self.client = client or boto3.client("scheduler")
        self.min_delay = min_delay
        self._clock = clock

    def schedule(self, name: str, at: datetime, event: dict[str, Any]) -> None:
        when = max(at.timestamp(), self._clock() + self.min_delay)
        expression = datetime.fromtimestamp(when, tz=UTC).strftime("at(%Y-%m-%dT%H:%M:%S)")
        params = {
            "Name": self.prefix + name,
            "GroupName": self.group,
            "ScheduleExpression": expression,
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "ActionAfterCompletion": "DELETE",
            "Target": {
                "Arn": self.target_arn,
                "RoleArn": self.role_arn,
                "Input": json.dumps(event),
            },
        }
        try:
            self.client.create_schedule(**params)
        except ClientError as e:
            if _code(e) != "ConflictException":
                raise
            self.client.update_schedule(**params)

    def cancel(self, name: str) -> None:
        try:
            self.client.delete_schedule(Name=self.prefix + name, GroupName=self.group)
        except ClientError as e:
            if _code(e) != "ResourceNotFoundException":
                raise


# ---------------------------------------------------------------------------
# Lambda
# ---------------------------------------------------------------------------


def construct_from_env(
    env: Mapping[str, str] | None = None,
    *,
    clients: Mapping[str, Any] | None = None,
    function_arn: str | None = None,
) -> Construct:
    """
    Build the Construct from the environment:

    ==============================  ================================================
    ``ATP_EXCHANGE_URL``            the Exchange
    ``ATP_API_KEY_PARAMETER``       Parameter Store name of the Exchange API key, a
                                    ``SecureString`` (or ``ATP_API_KEY``)
    ``ATP_TABLE``, ``ATP_BUCKET``   the DynamoDB table and the Object Lock bucket
    ``ATP_TABLE_PREFIX``            prefix of this Construct's keys in a shared table
    ``ATP_PROOF_PREFIX``            prefix of its Proofs in the bucket (default
                                    ``proofs/``; ``proofs/<construct-id>/`` in a
                                    shared bucket)
    ``ATP_KMS_KEY_ID``, ``ATP_KID``  the ML-DSA-65 key and its registered ``kid``
                                    (unset: derived from the key, ``kms_kid``)
    ``ATP_ROUTES``                  JSON list of routes (``routes_from_config``);
                                    a local server (``stdio``, ``local``) is
                                    refused with ``ValueError``: it runs only on
                                    its principal's computer
    ``ATP_PARAMETER_PREFIX``        Parameter Store prefix of the credentials of
                                    proxied services (``SecureString`` parameters)
    ``ATP_PARAMETER_CACHE_SECONDS`` how long a parameter value is cached (300)
    ``ATP_SCHEDULER_ROLE_ARN``      role EventBridge Scheduler uses to invoke the
                                    function (no scheduler when unset);
                                    ``ATP_SCHEDULER_GROUP``
    ``ATP_PROOF_TTL_SECONDS``,      retention of Proofs, challenge probability,
    ``ATP_CHALLENGE_PROBABILITY``,  hold bound
    ``ATP_HOLD_SECONDS``
    ``ATP_CONSTRUCT_LENIENT_HOSTS`` comma-separated hostnames of the lenient
                                    address (``Settings.lenient_hosts``; empty:
                                    none)
    ``ATP_STREAM_LEASE_SECONDS``    the longest a streamed response runs
                                    (``Settings.stream_lease_seconds``, 900)
    ``ATP_POLL_SECONDS``            how often a request under way reads its Task's
                                    record for a stop (``Settings.poll_seconds``,
                                    0.25)
    ==============================  ================================================

    ``clients`` maps service names (``dynamodb``, ``s3``, ``kms``,
    ``ssm``, ``scheduler``) to boto3 clients (default: new clients).
    """
    env = os.environ if env is None else env
    clients = dict(clients or {})

    def client(name: str) -> Any:
        if name not in clients:
            clients[name] = boto3.client(name)  # type: ignore[call-overload]
        return clients[name]

    cache = float(env.get("ATP_PARAMETER_CACHE_SECONDS", "300"))
    secrets = ParameterStoreSecrets(
        client=client("ssm"), prefix=env.get("ATP_PARAMETER_PREFIX", ""), ttl=cache
    )
    api_key = env.get("ATP_API_KEY")
    if not api_key and env.get("ATP_API_KEY_PARAMETER"):
        api_key = ParameterStoreSecrets(client=client("ssm"), ttl=cache).get(
            env["ATP_API_KEY_PARAMETER"]
        )
    signer = KmsSigner(env["ATP_KMS_KEY_ID"], kid=env.get("ATP_KID") or None, client=client("kms"))
    ttl = int(env.get("ATP_PROOF_TTL_SECONDS", str(90 * 86400)))
    atp_client = ATPClient(
        ATPConfig(
            api_key=api_key,
            exchange_url=env["ATP_EXCHANGE_URL"],
            signing_key=signer,
            proof_ttl_seconds=ttl,
        )
    )
    scheduler = None
    if env.get("ATP_SCHEDULER_ROLE_ARN") and function_arn:
        scheduler = EventBridgeScheduler(
            function_arn,
            env["ATP_SCHEDULER_ROLE_ARN"],
            group=env.get("ATP_SCHEDULER_GROUP", "default"),
            client=client("scheduler"),
        )
    settings = Settings(
        challenge_probability=float(env.get("ATP_CHALLENGE_PROBABILITY", "0")),
        hold_seconds=float(env.get("ATP_HOLD_SECONDS", "5")),
        lenient_hosts=lenient_hosts(env),
        stream_lease_seconds=float(env.get("ATP_STREAM_LEASE_SECONDS", "900")),
        poll_seconds=float(env.get("ATP_POLL_SECONDS", "0.25")),
    )
    return Construct(
        client=atp_client,
        signer=signer,
        kv=DynamoKeyValueStore(
            env["ATP_TABLE"], client=client("dynamodb"), prefix=env.get("ATP_TABLE_PREFIX", "")
        ),
        objects=S3ObjectStore(env["ATP_BUCKET"], client=client("s3")),
        secrets=secrets,
        scheduler=scheduler,
        # Local servers need a process on the principal's computer: refused here.
        routes=routes_from_config(json.loads(env.get("ATP_ROUTES", "[]")), local_servers=False),
        settings=settings,
        proof_prefix=env.get("ATP_PROOF_PREFIX", PROOF_PREFIX),
    )


LENIENT_HOSTS_ENV = "ATP_CONSTRUCT_LENIENT_HOSTS"


def lenient_hosts(env: Mapping[str, str]) -> tuple[str, ...]:
    """The lenient address's hostnames, from ``ATP_CONSTRUCT_LENIENT_HOSTS``."""
    return tuple(h.strip() for h in env.get(LENIENT_HOSTS_ENV, "").split(",") if h.strip())


def _function_url(env: Mapping[str, str], clients: Mapping[str, Any]) -> str | None:
    """The registered ``url``: ``ATP_CONSTRUCT_URL``, else the function's URL."""
    if env.get("ATP_CONSTRUCT_URL"):
        return env["ATP_CONSTRUCT_URL"]
    name = env.get("AWS_LAMBDA_FUNCTION_NAME")
    if not name:
        return None
    lambda_client = clients.get("lambda") or boto3.client("lambda")
    try:
        return str(lambda_client.get_function_url_config(FunctionName=name)["FunctionUrl"])
    except ClientError:
        return None


_app: ConstructApp | None = None
_registration: SystemRegistration | None = None

REGISTER_EVENT = "register"  # {"atp_construct": "register"}: the one-shot registration
# {"atp_construct": "change_key", "new_key_arn": …, "retire_old": true}: a key change
CHANGE_KEY_EVENT = "change_key"
# How long the replaced key stays valid after a change that retires it: the time the
# deployer has to point the stack at the new key (cold instances still sign with the
# key in ATP_KMS_KEY_ID until then).
DEFAULT_RETIRE_AFTER_SECONDS = 3600


async def app_from_env(
    env: Mapping[str, str] | None = None,
    *,
    clients: Mapping[str, Any] | None = None,
    function_arn: str | None = None,
) -> ConstructApp:
    """
    The Lambda's ``ConstructApp``, built and registered once per instance: the
    registration (idempotent at the Exchange) carries the KMS key in ``keys`` and a
    ``key_proof`` signed by KMS (spec §4.5).
    """
    global _app, _registration
    if _app is None:
        env = os.environ if env is None else env
        construct = construct_from_env(env, clients=clients, function_arn=function_arn)
        url = _function_url(env, clients or {})
        if not url:
            # Spec §4.5: a registration MUST include the url at which the Construct's
            # Challenges are answered (the template sets ATP_CONSTRUCT_URL to <Url>).
            raise RuntimeError(
                "The hosted Construct has no url to register (spec §4.5): set "
                "ATP_CONSTRUCT_URL, or give the function a function URL"
            )
        _registration = await construct.start(env.get("ATP_CONSTRUCT_NAME", "construct"), url=url)
        _app = ConstructApp(construct)
        try:  # streams an instance that stopped left open (spec v0.3 §7.8)
            await construct.recover_streams()
        except Exception as e:
            logger.warning(f"Recovering open streams failed: {e}")
    return _app


def registration_result(app: ConstructApp) -> dict[str, Any]:
    """
    The answer to the one-shot ``register`` event: the Exchange's registration of
    this Construct and the key it registered (no private material).
    """
    if _registration is None:
        raise RuntimeError("The Construct is not registered")
    return {
        "registered": True,
        "system_id": _registration.system_id,
        "system_uri": _registration.system_uri,
        "did": _registration.did,
        "registered_at": canonical_timestamp(_registration.registered_at),
        "url": _registration.url,
        "url_verified": _registration.url_verified,
        "proof_ttl_seconds": _registration.proof_ttl_seconds,
        "key": registration_entry(app.construct.signer),
    }


async def change_key(
    app: ConstructApp, event: Mapping[str, Any], *, now: datetime | None = None
) -> dict[str, Any]:
    """
    Answer the ``change_key`` event: register the KMS key ``new_key_arn`` (its
    ``kid`` derived from its public key) with ``POST /systems/{id}/keys`` (spec
    §4.6), the ``key_proof`` signed by the current key (authorizing the change) and
    by the new key (possession). With ``retire_old``, the current key is retired at
    ``now`` plus ``retire_after_seconds`` (default one hour, ``0`` for at once).

    The current key is the one this instance signs with, or ``current_key_arn``
    (registered as ``current_kid``, default derived) when the stack already points
    at the new key, as in a migration from template contract v2. The runtime role
    needs ``kms:Sign`` and ``kms:GetPublicKey`` on both keys while the change runs
    (``HOSTED.md``); afterward this instance signs with the new key. Changing to
    the current key changes nothing.
    """
    construct = app.construct
    signer = construct.signer
    new_key_arn = event.get("new_key_arn")
    if not isinstance(new_key_arn, str) or not new_key_arn:
        raise ValueError("change_key needs new_key_arn, the ARN of an ML_DSA_65 KMS key")
    if not isinstance(signer, KmsSigner):
        raise TypeError("change_key needs a Construct that signs with a KMS key")
    current = signer
    if event.get("current_key_arn"):
        kid = event.get("current_kid")
        current = KmsSigner(
            str(event["current_key_arn"]), kid=str(kid) if kid else None, client=signer.client
        )
    new = KmsSigner(new_key_arn, kid=None, client=signer.client)
    if new.public_key.public_bytes == current.public_key.public_bytes:
        return {"changed": False, "system_id": construct.system_id, "key": registration_entry(new)}
    retire: dict[str, datetime] | None = None
    if event.get("retire_old"):
        delay = float(event.get("retire_after_seconds", DEFAULT_RETIRE_AFTER_SECONDS))
        if delay < 0:
            raise ValueError("retire_after_seconds must not be negative")
        retire = {current.kid: (now or datetime.now(UTC)) + timedelta(seconds=delay)}
    await construct.client.change_keys(add=[new], retire=retire, signed_by=current, now=now)
    # The new key is valid from the second the Exchange received the change, and
    # validity is compared with iat at second precision (spec §4.6): sign with it
    # at once.
    construct.signer = new
    return {
        "changed": True,
        "system_id": construct.system_id,
        "key": registration_entry(new),
        "previous_key": registration_entry(current),
        "retired": (
            {"kid": current.kid, "valid_until": canonical_timestamp(retire[current.kid])}
            if retire
            else None
        ),
    }


def _header_values(event: dict[str, Any]) -> dict[str, str]:
    """
    The request headers. API Gateway's payload 1.0 keeps only the last value of a
    repeated header in ``headers`` and every value in ``multiValueHeaders``; repeated
    values are joined with commas (RFC 9110 §5.3), so ``ATP-Proofs`` sent on several
    lines reads as one list.
    """
    headers = {str(k): str(v) for k, v in (event.get("headers") or {}).items()}
    for name, values in (event.get("multiValueHeaders") or {}).items():
        if isinstance(values, list) and values:
            headers[str(name)] = ",".join(str(v) for v in values)
    return headers


def _http_request(event: dict[str, Any]) -> HttpRequest:
    body = event.get("body") or ""
    raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode("utf-8")
    context = event.get("requestContext") or {}
    if "httpMethod" in event:  # API Gateway REST API, Lambda proxy integration (1.0)
        method, path = str(event["httpMethod"]), str(event.get("path") or "/")
        multi = event.get("multiValueQueryStringParameters") or {}
        single = event.get("queryStringParameters") or {}
        pairs = [(str(k), str(v)) for k, vs in multi.items() for v in (vs or [])] or [
            (str(k), str(v)) for k, v in single.items() if v is not None
        ]
        query = urlencode(pairs)
    else:  # a Lambda function URL (2.0)
        method = context.get("http", {}).get("method", "POST")
        path = str(event.get("rawPath", "/"))
        query = str(event.get("rawQueryString") or "")
    # The hostname the request arrived on, as the platform saw it (the custom domain,
    # whose TLS handshake and Host header API Gateway matched in STRICT mode).
    host = context.get("domainName")
    return HttpRequest(
        method,
        path,
        _header_values(event),
        raw,
        str(host) if isinstance(host, str) else None,
        query=query,
    )


def _is_http(event: dict[str, Any]) -> bool:
    context = event.get("requestContext")
    if not isinstance(context, dict):
        return False
    return "http" in context or "httpMethod" in event


def _within(path: str, prefix: str) -> bool:
    """True when ``path`` is ``prefix`` or below it (``/a`` covers ``/a/b``, not ``/ab``)."""
    prefix = prefix.rstrip("/")
    return not prefix or path == prefix or path.startswith(prefix + "/")


def is_http_event(event: dict[str, Any]) -> bool:
    """Whether ``event`` is an HTTP call (a function URL, or API Gateway's proxy)."""
    return _is_http(event)


async def http_response(
    event: dict[str, Any], app: ConstructApp, *, path_prefix: str | None = None
) -> HttpResponse:
    """
    The Construct's answer to an HTTP call event, possibly streamed
    (``HttpResponse.stream``); see ``handle_lambda_event`` for ``path_prefix``.
    """
    request = _http_request(event)
    prefix = os.environ.get("ATP_PATH_PREFIX", "") if path_prefix is None else path_prefix
    if not _within(request.path, prefix):
        return HttpResponse(404, b'{"error":{"code":-32600,"message":"Not found"}}')
    return await app.handle(request, base_path=prefix)


async def handle_lambda_event(
    event: dict[str, Any], app: ConstructApp, *, path_prefix: str | None = None
) -> dict[str, Any]:
    """
    Answer an HTTP call (function URL or API Gateway proxy), handle a scheduled
    event, or answer the one-shot ``register`` event or a ``change_key`` event.

    ``path_prefix`` (default: ``ATP_PATH_PREFIX``): the path under which this
    Construct is served, ``/<construct-id>`` when Constructs share a hostname; a
    call outside it is answered 404. Below it are the base path (``/``) and the
    servers' MCP endpoints (``/mcp<cmd>``); the request keeps the path as the caller
    sent it. The hostname is ``requestContext.domainName`` (the strict or the
    lenient domain the base path is mapped on).
    """
    if _is_http(event):
        response = await http_response(event, app, path_prefix=path_prefix)
        body = response.body
        if response.stream is not None:  # answered whole (a buffered integration)
            body = b"".join([chunk async for chunk in response.stream])
        await app.settle()
        try:
            text, encoded = body.decode("utf-8"), False
        except UnicodeDecodeError:  # a font of the conversation page, say
            text, encoded = base64.b64encode(body).decode("ascii"), True
        return {
            "statusCode": response.status,
            "headers": response.headers,
            "body": text,
            "isBase64Encoded": encoded,
        }
    if event.get(EVENT) == REGISTER_EVENT:
        return registration_result(app)
    if event.get(EVENT) == CHANGE_KEY_EVENT:
        return await change_key(app, event)
    return await app.handle_event(event)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """The Lambda entry point."""

    async def run() -> dict[str, Any]:
        app = await app_from_env(function_arn=getattr(context, "invoked_function_arn", None))
        return await handle_lambda_event(event, app)

    return asyncio.run(run())


__all__ = [
    "DynamoKeyValueStore",
    "EventBridgeScheduler",
    "KmsSigner",
    "S3ObjectStore",
    "ParameterStoreSecrets",
    "app_from_env",
    "change_key",
    "construct_from_env",
    "external_mu",
    "kms_kid",
    "lenient_hosts",
    "handle_lambda_event",
    "http_response",
    "is_http_event",
    "lambda_handler",
    "registration_result",
]
