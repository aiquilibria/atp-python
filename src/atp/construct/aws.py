"""
AWS backend of the Construct runtime (extra ``aws``: ``pip install atp-python[aws]``).

=========================  ==========================================================
``DynamoKeyValueStore``     DynamoDB: ``PutItem`` with a condition on ``version``
                            (or ``attribute_not_exists``), strongly consistent reads,
                            and ``expires_at`` as the table's TTL attribute
``S3ObjectStore``           S3 with Object Lock: ``PutObject`` with
                            ``If-None-Match: *`` and a retention date per object
                            (``COMPLIANCE`` by default); needs no ``ListBucket``
``SecretsManagerSecrets``   AWS Secrets Manager: ``GetSecretValue``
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
format 1.0), the scheduler's events, and the one-shot ``register`` event;
``construct_from_env`` builds the Construct from the environment (see the
deployments under ``deploy/aws``: ``app.py`` and ``HOSTED.md``).
"""

import asyncio
import base64
import hashlib
import json
import os
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.serialization import load_der_public_key

from atp.construct.app import ConstructApp
from atp.construct.ports import ConditionFailedError, HttpRequest, HttpResponse, Item
from atp.construct.runtime import EVENT, Construct, Settings, routes_from_config
from atp.construct.stores import PROOF_PREFIX
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.exceptions import ATPKeyError
from atp.core.hashing import canonical_timestamp
from atp.core.keys import ML_DSA_65, VerifyingKey, registration_entry, validate_kid
from atp.core.models import SystemRegistration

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


class S3ObjectStore:
    """
    An ``ObjectStore`` in an S3 bucket created with Object Lock. Each object is
    written once (``If-None-Match: *``) with a retention date; in ``COMPLIANCE``
    mode no user, including the account root, can delete or overwrite it before.

    The store needs ``s3:GetObject``, ``s3:PutObject``, and
    ``s3:PutObjectRetention`` on its keys only. Without ``s3:ListBucket`` S3
    answers a missing key with ``AccessDenied``, which ``get`` raises rather than
    reading as absent: the runtime asks only for Proofs its index holds
    (``ObjectProofStore``). ``NoSuchKey`` (granted ``ListBucket``) reads as absent.
    """

    def __init__(
        self, bucket: str, *, client: Any = None, mode: str = "COMPLIANCE", prefix: str = ""
    ):
        self.bucket = bucket
        self.client = client or boto3.client("s3")
        self.mode = mode
        self.prefix = prefix

    def put(self, key: str, data: bytes, *, retain_until: datetime) -> None:
        until = retain_until if retain_until.tzinfo else retain_until.replace(tzinfo=UTC)
        try:
            self.client.put_object(
                Bucket=self.bucket,
                Key=self.prefix + key,
                Body=data,
                ContentType="application/json",
                IfNoneMatch="*",
                ObjectLockMode=self.mode,
                ObjectLockRetainUntilDate=until,
                ChecksumAlgorithm="SHA256",
            )
        except ClientError as e:
            if _code(e) in ("PreconditionFailed", "ConditionalRequestConflict", "412"):
                raise ConditionFailedError(f"object {key} exists") from e
            raise

    def get(self, key: str) -> bytes | None:
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=self.prefix + key)
        except ClientError as e:
            if _code(e) in ("NoSuchKey", "404"):
                return None
            raise
        data: bytes = response["Body"].read()
        return data


# ---------------------------------------------------------------------------
# Secrets Manager
# ---------------------------------------------------------------------------


class SecretsManagerSecrets:
    """A ``SecretStore`` in AWS Secrets Manager; ``name`` is a secret id under ``prefix``."""

    def __init__(self, *, client: Any = None, prefix: str = ""):
        self.client = client or boto3.client("secretsmanager")
        self.prefix = prefix

    def get(self, name: str) -> str:
        try:
            response = self.client.get_secret_value(SecretId=self.prefix + name)
        except ClientError as e:
            if _code(e) == "ResourceNotFoundException":
                raise KeyError(name) from e
            raise
        if "SecretString" in response:
            return str(response["SecretString"])
        return bytes(response["SecretBinary"]).decode("utf-8")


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


class KmsSigner:
    """
    A ``Signer`` whose ML-DSA-65 private key stays in AWS KMS (spec §4.6).

    Args:
        key_id: Key id, ARN, or alias of a KMS key with key spec ``ML_DSA_65`` and
            key usage ``SIGN_VERIFY``.
        kid: The key identifier registered at the Exchange.
        client: A ``kms`` client.
        public_key: The raw public key, if known (skips ``GetPublicKey``).
    """

    def __init__(
        self,
        key_id: str,
        *,
        kid: str = "k1",
        client: Any = None,
        public_key: bytes | None = None,
    ):
        self.key_id = key_id
        self.kid = validate_kid(kid)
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
    ``ATP_API_KEY_SECRET``          Secrets Manager id of the Exchange API key (or
                                    ``ATP_API_KEY``)
    ``ATP_TABLE``, ``ATP_BUCKET``   the DynamoDB table and the Object Lock bucket
    ``ATP_TABLE_PREFIX``            prefix of this Construct's keys in a shared table
    ``ATP_PROOF_PREFIX``            prefix of its Proofs in the bucket (default
                                    ``proofs/``; ``proofs/<construct-id>/`` in a
                                    shared bucket)
    ``ATP_KMS_KEY_ID``, ``ATP_KID``  the ML-DSA-65 key and its registered ``kid``
    ``ATP_ROUTES``                  JSON list of routes (``routes_from_config``)
    ``ATP_SECRET_PREFIX``           prefix of the credentials of proxied services
    ``ATP_SCHEDULER_ROLE_ARN``      role EventBridge Scheduler uses to invoke the
                                    function (no scheduler when unset);
                                    ``ATP_SCHEDULER_GROUP``
    ``ATP_PROOF_TTL_SECONDS``,      retention of Proofs, challenge probability,
    ``ATP_CHALLENGE_PROBABILITY``,  hold bound
    ``ATP_HOLD_SECONDS``
    ==============================  ================================================

    ``clients`` maps service names (``dynamodb``, ``s3``, ``kms``,
    ``secretsmanager``, ``scheduler``) to boto3 clients (default: new clients).
    """
    env = os.environ if env is None else env
    clients = dict(clients or {})

    def client(name: str) -> Any:
        if name not in clients:
            clients[name] = boto3.client(name)  # type: ignore[call-overload]
        return clients[name]

    secrets = SecretsManagerSecrets(
        client=client("secretsmanager"), prefix=env.get("ATP_SECRET_PREFIX", "")
    )
    api_key = env.get("ATP_API_KEY")
    if not api_key and env.get("ATP_API_KEY_SECRET"):
        api_key = SecretsManagerSecrets(client=client("secretsmanager")).get(
            env["ATP_API_KEY_SECRET"]
        )
    signer = KmsSigner(env["ATP_KMS_KEY_ID"], kid=env.get("ATP_KID", "k1"), client=client("kms"))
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
        routes=routes_from_config(json.loads(env.get("ATP_ROUTES", "[]"))),
        settings=settings,
        proof_prefix=env.get("ATP_PROOF_PREFIX", PROOF_PREFIX),
    )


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
        _registration = await construct.start(
            env.get("ATP_CONSTRUCT_NAME", "construct"), url=_function_url(env, clients or {})
        )
        _app = ConstructApp(construct)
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
    if "httpMethod" in event:  # API Gateway REST API, Lambda proxy integration (1.0)
        method, path = str(event["httpMethod"]), str(event.get("path") or "/")
    else:  # a Lambda function URL (2.0)
        method = event.get("requestContext", {}).get("http", {}).get("method", "POST")
        path = str(event.get("rawPath", "/"))
    return HttpRequest(method, path, _header_values(event), raw)


def _is_http(event: dict[str, Any]) -> bool:
    context = event.get("requestContext")
    if not isinstance(context, dict):
        return False
    return "http" in context or "httpMethod" in event


def _within(path: str, prefix: str) -> bool:
    """True when ``path`` is ``prefix`` or below it (``/a`` covers ``/a/b``, not ``/ab``)."""
    prefix = prefix.rstrip("/")
    return not prefix or path == prefix or path.startswith(prefix + "/")


async def handle_lambda_event(
    event: dict[str, Any], app: ConstructApp, *, path_prefix: str | None = None
) -> dict[str, Any]:
    """
    Answer an HTTP call (function URL or API Gateway proxy), handle a scheduled
    event, or answer the one-shot ``register`` event.

    ``path_prefix`` (default: ``ATP_PATH_PREFIX``): the path under which this
    Construct is served, ``/<construct-id>`` when Constructs share a hostname; a
    call outside it is answered 404. The path is passed on unchanged, as the
    caller sent it.
    """
    if _is_http(event):
        request = _http_request(event)
        prefix = os.environ.get("ATP_PATH_PREFIX", "") if path_prefix is None else path_prefix
        if not _within(request.path, prefix):
            response = HttpResponse(404, b'{"error":{"code":-32600,"message":"Not found"}}')
        else:
            response = await app.handle(request)
        return {
            "statusCode": response.status,
            "headers": response.headers,
            "body": response.body.decode("utf-8"),
            "isBase64Encoded": False,
        }
    if event.get(EVENT) == REGISTER_EVENT:
        return registration_result(app)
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
    "SecretsManagerSecrets",
    "app_from_env",
    "construct_from_env",
    "external_mu",
    "handle_lambda_event",
    "lambda_handler",
    "registration_result",
]
