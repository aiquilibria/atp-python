"""AWS backend of the Construct runtime. DynamoDB, S3 Object Lock, Secrets Manager, and
EventBridge Scheduler run on moto; moto's KMS has no ML-DSA keys, so ``KmsSigner`` is
tested with botocore's Stubber (exact request parameters) and with a botocore hook that
signs with a local ML-DSA-65 key (requests still validated against the KMS model)."""

import asyncio
import base64
import json
from datetime import UTC, datetime, timedelta

import pytest

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

from botocore.awsrequest import AWSResponse  # noqa: E402
from botocore.stub import Stubber  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding,
    PublicFormat,
)

from atp.construct import (  # noqa: E402
    Grant,
    HttpRequest,
    aws,  # noqa: E402
)
from atp.construct.ports import ConditionFailedError  # noqa: E402
from atp.construct.stores import ObjectProofStore  # noqa: E402
from atp.core.exceptions import ATPProofExpiredError, ATPStorageError  # noqa: E402
from atp.core.proof import (  # noqa: E402
    build_invocation,
    build_outcome,
    build_proof,
    new_task_id,
)

from ._world import Participant  # noqa: E402
from .conftest import CRM_TOKEN, agent_target  # noqa: E402

REGION = "us-east-1"
TABLE, BUCKET = "atp-construct", "atp-construct-proofs"
FUNCTION_ARN = "arn:aws:lambda:us-east-1:123456789012:function:atp-construct"
ROLE_ARN = "arn:aws:iam::123456789012:role/atp-construct-scheduler"


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def aws_env(monkeypatch):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(name, value)
    with moto.mock_aws():
        dynamodb = boto3.client("dynamodb", region_name=REGION)
        dynamodb.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)
        yield {
            "dynamodb": dynamodb,
            "s3": s3,
            "secretsmanager": boto3.client("secretsmanager", region_name=REGION),
            "scheduler": boto3.client("scheduler", region_name=REGION),
        }


class FakeKms:
    """Answers KMS GetPublicKey and Sign for one ML-DSA-65 key, after botocore validated
    the request against the KMS model."""

    def __init__(self) -> None:
        self.key = mldsa.MLDSA65PrivateKey.generate()
        self.public_der = self.key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
        self.signs: list[dict] = []
        self._params: dict = {}

    def install(self, client) -> None:
        client.meta.events.register("before-parameter-build.kms.*", self._remember)
        client.meta.events.register("before-call.kms.GetPublicKey", self._get_public_key)
        client.meta.events.register("before-call.kms.Sign", self._sign)

    def _remember(self, params, **kwargs):
        self._params = dict(params)

    def _get_public_key(self, **kwargs):
        return AWSResponse(None, 200, {}, None), {
            "KeyId": self._params["KeyId"],
            "PublicKey": self.public_der,
            "KeySpec": "ML_DSA_65",
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": ["ML_DSA_SHAKE_256"],
        }

    def _sign(self, **kwargs):
        params = self._params
        self.signs.append(params)
        assert params["SigningAlgorithm"] == "ML_DSA_SHAKE_256"
        if params["MessageType"] == "RAW":
            signature = self.key.sign(params["Message"])
        else:
            assert params["MessageType"] == "EXTERNAL_MU" and len(params["Message"]) == 64
            signature = self.key.sign_mu(params["Message"])
        return AWSResponse(None, 200, {}, None), {
            "KeyId": params["KeyId"],
            "Signature": signature,
            "SigningAlgorithm": "ML_DSA_SHAKE_256",
        }


# ---------------------------------------------------------------------------
# Ports on AWS
# ---------------------------------------------------------------------------


def test_dynamodb_conditional_writes_and_expiry(aws_env):
    clock = Clock()
    kv = aws.DynamoKeyValueStore(TABLE, client=aws_env["dynamodb"], clock=clock)
    assert kv.get("task:r") is None
    assert kv.put("task:r", {"head": None}, expect=None) == 1
    with pytest.raises(ConditionFailedError):
        kv.put("task:r", {"head": "u0"}, expect=None)
    assert kv.put("task:r", {"head": "u1"}, expect=1) == 2
    with pytest.raises(ConditionFailedError):
        kv.put("task:r", {"head": "u2"}, expect=1)
    assert kv.get("task:r").value == {"head": "u1"}

    kv.put("nonce:x", {"exp": 1}, expect=None, expires_at=clock.now + 30)
    with pytest.raises(ConditionFailedError):
        kv.put("nonce:x", {"exp": 1}, expect=None, expires_at=clock.now + 30)
    clock.now += 60  # past the TTL, before DynamoDB deletes the item
    assert kv.get("nonce:x") is None
    assert kv.put("nonce:x", {"exp": 2}, expect=None, expires_at=clock.now + 30) == 1


def test_s3_object_lock_store(aws_env):
    s3 = aws_env["s3"]
    store = aws.S3ObjectStore(BUCKET, client=s3)
    until = datetime.now(UTC) + timedelta(days=1)
    store.put("proofs/a.json", b'{"a":1}', retain_until=until)
    assert store.get("proofs/a.json") == b'{"a":1}'
    assert store.get("proofs/missing.json") is None
    with pytest.raises(ConditionFailedError):
        store.put("proofs/a.json", b"{}", retain_until=until)
    head = s3.head_object(Bucket=BUCKET, Key="proofs/a.json")
    assert head["ObjectLockMode"] == "COMPLIANCE"
    assert head["ObjectLockRetainUntilDate"] >= until.replace(microsecond=0)
    with pytest.raises(s3.exceptions.ClientError):
        s3.delete_object(Bucket=BUCKET, Key="proofs/a.json", VersionId=head["VersionId"])


def test_s3_get_without_list_bucket_raises_access_denied():
    """Without s3:ListBucket a missing key answers AccessDenied: never read as absent."""
    s3 = boto3.client("s3", region_name=REGION, aws_access_key_id="a", aws_secret_access_key="b")
    store = aws.S3ObjectStore(BUCKET, client=s3)
    with Stubber(s3) as stub:
        stub.add_client_error("get_object", "AccessDenied", http_status_code=403)
        with pytest.raises(s3.exceptions.ClientError):
            store.get("proofs/gateway/missing")
        stub.add_client_error("get_object", "NoSuchKey", http_status_code=404)
        assert store.get("proofs/gateway/missing") is None


async def test_proof_existence_and_expiry_come_from_the_index(aws_env):
    """A shared bucket, prefix proofs/<construct-id>/: S3 holds the content, DynamoDB
    answers whether a Proof exists and whether it expired, so S3 is never asked for a
    missing key (which, without ListBucket, would read AccessDenied)."""
    clock = Clock(datetime.now(UTC).timestamp())
    s3 = aws_env["s3"]
    gets: list[str] = []
    s3.meta.events.register(
        "before-parameter-build.s3.GetObject", lambda params, **kw: gets.append(params["Key"])
    )
    kv = aws.DynamoKeyValueStore(TABLE, client=aws_env["dynamodb"], clock=clock, prefix="gw#")
    store = ObjectProofStore(
        aws.S3ObjectStore(BUCKET, client=s3), kv, prefix="proofs/gw/", clock=clock
    )
    proof = build_proof(
        system_uri="https://exchange.test/systems/c0ffee",
        task_id=new_task_id(),
        invocation=build_invocation("q"),
        outcome=build_outcome("r"),
        ttl_seconds=3600,
        system_type="construct",
    )
    await store.save(proof)
    head = s3.head_object(Bucket=BUCKET, Key=f"proofs/gw/{proof.task_id}")
    assert head["ObjectLockMode"] == "COMPLIANCE"
    item = aws_env["dynamodb"].get_item(
        TableName=TABLE, Key={"pk": {"S": f"gw#proof:{proof.task_id}"}}
    )["Item"]
    assert int(item["expires_at"]["N"]) > proof.expires_at.timestamp() + 86400  # tombstone
    assert await store.get_record(proof.task_id) == json.loads(proof.model_dump_json())
    assert gets == [f"proofs/gw/{proof.task_id}"]

    assert await store.get_record(new_task_id()) is None
    assert len(gets) == 1  # the index answered; S3 was not asked
    with pytest.raises(ATPStorageError):
        await store.save(proof)

    clock.now += 3601
    with pytest.raises(ATPProofExpiredError):
        await store.get_record(proof.task_id)
    assert await store.expired_at(proof.task_id) == proof.expires_at
    assert len(gets) == 1


def test_secrets_manager(aws_env):
    sm = aws_env["secretsmanager"]
    sm.create_secret(Name="atp/crm", SecretString=json.dumps({"Authorization": "Bearer t"}))
    secrets = aws.SecretsManagerSecrets(client=sm, prefix="atp/")
    assert json.loads(secrets.get("crm")) == {"Authorization": "Bearer t"}
    with pytest.raises(KeyError):
        secrets.get("absent")


def test_eventbridge_scheduler(aws_env):
    sc = aws_env["scheduler"]
    clock = Clock(datetime(2026, 12, 3, 10, 0, tzinfo=UTC).timestamp())
    scheduler = aws.EventBridgeScheduler(FUNCTION_ARN, ROLE_ARN, client=sc, clock=clock)
    at = datetime(2026, 12, 3, 10, 30, tzinfo=UTC)
    scheduler.schedule("deadline-r", at, {"atp_construct": "deadline", "task_id": "r"})
    found = sc.get_schedule(Name="atp-deadline-r", GroupName="default")
    assert found["ScheduleExpression"] == "at(2026-12-03T10:30:00)"
    assert found["ActionAfterCompletion"] == "DELETE"
    assert json.loads(found["Target"]["Input"]) == {"atp_construct": "deadline", "task_id": "r"}
    assert found["Target"]["Arn"] == FUNCTION_ARN
    scheduler.schedule("deadline-r", at + timedelta(minutes=5), {"n": 2})  # replaced
    assert sc.get_schedule(Name="atp-deadline-r")["ScheduleExpression"].endswith("10:35:00)")
    scheduler.schedule("commit-u", at - timedelta(hours=1), {"n": 3})  # past: a minute out
    assert sc.get_schedule(Name="atp-commit-u")["ScheduleExpression"] == "at(2026-12-03T10:01:00)"
    scheduler.cancel("deadline-r")
    scheduler.cancel("deadline-r")  # absent: no error
    with pytest.raises(sc.exceptions.ResourceNotFoundException):
        sc.get_schedule(Name="atp-deadline-r")


def test_kms_signer_request_shapes_with_stubber():
    key = mldsa.MLDSA65PrivateKey.generate()
    der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    raw = key.public_key().public_bytes_raw()
    short, long = b"m" * 4096, b"x" * 4097
    mu = aws.external_mu(raw, long)
    kms = boto3.client("kms", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="x")
    stub = Stubber(kms)
    stub.add_response(
        "get_public_key",
        {
            "KeyId": "k",
            "PublicKey": der,
            "KeySpec": "ML_DSA_65",
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": ["ML_DSA_SHAKE_256"],
        },
        {"KeyId": "alias/atp-construct"},
    )
    for message, kind in ((short, "RAW"), (mu, "EXTERNAL_MU")):
        signature = key.sign(message) if kind == "RAW" else key.sign_mu(message)
        stub.add_response(
            "sign",
            {"KeyId": "k", "Signature": signature, "SigningAlgorithm": "ML_DSA_SHAKE_256"},
            {
                "KeyId": "alias/atp-construct",
                "Message": message,
                "MessageType": kind,
                "SigningAlgorithm": "ML_DSA_SHAKE_256",
            },
        )
    with stub:
        signer = aws.KmsSigner("alias/atp-construct", kid="kms-1", client=kms)
        assert signer.public_key.public_bytes == raw and signer.kid == "kms-1"
        assert signer.public_key.verify(signer.sign(short), short)
        # A signature over the external μ verifies over the message itself.
        assert signer.public_key.verify(signer.sign(long), long)
    stub.assert_no_pending_responses()


def test_kms_signer_refuses_other_keys():
    kms = boto3.client("kms", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="x")
    stub = Stubber(kms)
    stub.add_response(
        "get_public_key",
        {"KeyId": "k", "PublicKey": b"x", "KeySpec": "ECC_NIST_P256"},
        {"KeyId": "k"},
    )
    with stub, pytest.raises(ValueError, match="ML_DSA_65"):
        aws.KmsSigner("k", client=kms)


# ---------------------------------------------------------------------------
# The Construct on AWS
# ---------------------------------------------------------------------------


def env_for(**extra) -> dict[str, str]:
    return {
        "ATP_EXCHANGE_URL": "https://exchange.test",
        "ATP_API_KEY_SECRET": "atp/exchange-api-key",
        "ATP_TABLE": TABLE,
        "ATP_BUCKET": BUCKET,
        "ATP_KMS_KEY_ID": "alias/atp-construct",
        "ATP_KID": "kms-1",
        "ATP_SECRET_PREFIX": "atp/",
        "ATP_SCHEDULER_ROLE_ARN": ROLE_ARN,
        "ATP_PROOF_TTL_SECONDS": "3600",
        "ATP_HOLD_SECONDS": "0.2",
        "ATP_CONSTRUCT_NAME": "aws-gateway",
        "ATP_CONSTRUCT_URL": "https://construct.test/",
        "ATP_ROUTES": json.dumps(
            [
                {
                    "cmd": "/crm/contacts/read",
                    "proxy": {"url": "https://crm.test/contacts", "method": "GET", "secret": "crm"},
                }
            ]
        ),
        **extra,
    }


def aws_clients(aws_env, fake_kms: FakeKms) -> dict:
    sm = aws_env["secretsmanager"]
    sm.create_secret(Name="atp/exchange-api-key", SecretString="test-key")
    sm.create_secret(Name="atp/crm", SecretString=CRM_TOKEN)
    kms = boto3.client("kms", region_name=REGION)
    fake_kms.install(kms)
    return {**aws_env, "kms": kms}


async def test_construct_serves_and_commits_on_aws(
    aws_env, router, exchange, services, agent, clock, monkeypatch
):
    monkeypatch.setattr(aws, "_app", None)
    fake_kms = FakeKms()
    app = await aws.app_from_env(
        env_for(), clients=aws_clients(aws_env, fake_kms), function_arn=FUNCTION_ARN
    )
    construct = app.construct
    assert exchange.systems[construct.system_id]["type"] == "construct"
    assert exchange.systems[construct.system_id]["keys"][0]["kid"] == "kms-1"

    opened = await construct.open_task(
        agent_target(agent),
        {"q": "contacts"},
        [Grant("/crm/contacts/read", [["==", ".region", "EU"]])],
        deadline=datetime.now(UTC) + timedelta(minutes=10),
    )
    schedule = aws_env["scheduler"].get_schedule(Name=f"atp-deadline-{opened.task_id}")
    assert schedule["Target"]["Arn"] == FUNCTION_ARN

    headers, body = agent.signed_http(
        construct.did, opened.delegations, "/crm/contacts/read", {"region": "EU"}, new_task_id()
    )
    event = {
        "version": "2.0",
        "rawPath": "/",
        "headers": {k.lower(): v for k, v in headers.items()},
        "body": body.decode(),
        "isBase64Encoded": False,
        "requestContext": {"http": {"method": "POST"}},
    }
    answer = await aws.handle_lambda_event(event, app)
    assert answer["statusCode"] == 200, answer
    use = json.loads(answer["body"])["atp_metadata"]["responder_task_id"]
    # Committed with a system signature made by KMS (the fake Exchange verified it).
    assert exchange.sketch(construct.system_id, use)["dependencies"][0]["task_id"] == opened.task_id
    assert services.crm_calls[-1].headers["authorization"] == f"Bearer {CRM_TOKEN}"
    stored = aws_env["s3"].head_object(Bucket=BUCKET, Key=f"proofs/{use}")
    assert stored["ObjectLockMode"] == "COMPLIANCE"
    assert {s["MessageType"] for s in fake_kms.signs} >= {"RAW"}
    assert construct.kv.get(f"task:{opened.task_id}").value["head"] == use

    closed = await aws.handle_lambda_event(
        {"atp_construct": "deadline", "task_id": opened.task_id}, app
    )
    assert closed["closed"] is True
    assert exchange.sketch(construct.system_id, opened.task_id) is not None


def test_lambda_handler(aws_env, router, exchange, monkeypatch):
    monkeypatch.setattr(aws, "_app", None)
    fake_kms = FakeKms()
    clients = aws_clients(aws_env, fake_kms)
    asyncio.run(aws.app_from_env(env_for(), clients=clients, function_arn=FUNCTION_ARN))
    challenger = Participant("auditor", "agent")
    asyncio.run(challenger.register())
    target = aws._app.construct
    request = challenger.client.challenge_request(new_task_id(), target.did)

    class Context:
        invoked_function_arn = FUNCTION_ARN

    event = {
        "rawPath": "/",
        "headers": {"content-type": "application/json"},
        "body": json.dumps(request),
        "isBase64Encoded": False,
        "requestContext": {"http": {"method": "POST"}},
    }
    answer = aws.lambda_handler(event, Context())
    assert answer["statusCode"] == 200
    assert json.loads(answer["body"])["error"]["code"] == -32001  # verified, then not found

    unsigned = {**event, "body": json.dumps({"q": 1})}
    assert aws.lambda_handler(unsigned, Context())["statusCode"] == 401
    missing = aws.lambda_handler({"atp_construct": "commit", "task_id": new_task_id()}, Context())
    assert missing == {"committed": False}


def test_external_mu_matches_fips_204():
    key = mldsa.MLDSA65PrivateKey.generate()
    message = b"atp" * 2000
    mu = aws.external_mu(key.public_key().public_bytes_raw(), message)
    key.public_key().verify(key.sign_mu(mu), message)
    with pytest.raises(ValueError):
        aws.external_mu(b"", b"", b"x" * 256)


async def test_http_request_from_a_base64_function_url_event():
    import base64

    event = {
        "rawPath": "/x",
        "headers": {"a": "b"},
        "body": base64.b64encode(b"\x00\x01").decode(),
        "isBase64Encoded": True,
        "requestContext": {"http": {"method": "POST"}},
    }
    request = aws._http_request(event)
    assert request == HttpRequest("POST", "/x", {"a": "b"}, b"\x00\x01")


# ---------------------------------------------------------------------------
# Hosted: API Gateway REST API proxy events, the path prefix, registration
# ---------------------------------------------------------------------------


def hosted_env(**extra) -> dict[str, str]:
    return env_for(
        ATP_CONSTRUCT_URL="https://acme.aiquilibria.net/gateway",
        ATP_PATH_PREFIX="/gateway",
        ATP_TABLE_PREFIX="gateway#",
        ATP_PROOF_PREFIX="proofs/gateway/",
        ATP_SCHEDULER_GROUP="default",
        **extra,
    )


def rest_event(method: str, path: str, headers: dict[str, str], body: bytes) -> dict:
    """An API Gateway REST API Lambda proxy event (payload 1.0) with ``*/*`` binary."""
    return {
        "resource": "/gateway/{proxy+}",
        "path": path,
        "httpMethod": method,
        "headers": dict(headers),
        "multiValueHeaders": {k: [v] for k, v in headers.items()},
        "queryStringParameters": None,
        "pathParameters": {"proxy": path.removeprefix("/gateway/")},
        "requestContext": {
            "resourcePath": "/gateway/{proxy+}",
            "httpMethod": method,
            "path": path,
            "domainName": "acme.aiquilibria.net",
            "stage": "live",
        },
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def test_dynamodb_key_prefix(aws_env):
    kv = aws.DynamoKeyValueStore(TABLE, client=aws_env["dynamodb"], prefix="gateway#")
    other = aws.DynamoKeyValueStore(TABLE, client=aws_env["dynamodb"], prefix="crm#")
    kv.put("task:r", {"head": None}, expect=None)
    assert other.get("task:r") is None
    assert other.put("task:r", {"head": "x"}, expect=None) == 1
    stored = aws_env["dynamodb"].get_item(TableName=TABLE, Key={"pk": {"S": "gateway#task:r"}})
    assert json.loads(stored["Item"]["value"]["S"]) == {"head": None}


def test_rest_api_request_mapping():
    headers = {"Content-Type": "application/json", "ATP-Proofs": "b"}
    event = rest_event("POST", "/gateway/crm/read", headers, b"\x00\xff{}")
    event["multiValueHeaders"]["ATP-Proofs"] = ["a", "b"]  # sent on two lines
    request = aws._http_request(event)
    assert (request.method, request.path, request.body) == (
        "POST",
        "/gateway/crm/read",
        b"\x00\xff{}",
    )
    assert request.header("atp-proofs") == "a,b"
    assert aws._within("/gateway", "/gateway") and aws._within("/gateway/x", "/gateway/")
    assert not aws._within("/gatewayx", "/gateway") and not aws._within("/", "/gateway")
    assert aws._within("/anything", "")


async def test_hosted_construct_serves_rest_api_events(
    aws_env, router, exchange, services, agent, clock, monkeypatch
):
    monkeypatch.setattr(aws, "_app", None)
    fake_kms = FakeKms()
    app = await aws.app_from_env(
        hosted_env(), clients=aws_clients(aws_env, fake_kms), function_arn=FUNCTION_ARN
    )
    construct = app.construct
    assert exchange.systems[construct.system_id]["url"] == "https://acme.aiquilibria.net/gateway"

    opened = await construct.open_task(
        agent_target(agent),
        {"q": "contacts"},
        [Grant("/crm/contacts/read", [["==", ".region", "EU"]])],
        deadline=datetime.now(UTC) + timedelta(minutes=10),
    )
    # The Task record lives under the Construct's prefix of the shared table.
    item = aws_env["dynamodb"].get_item(
        TableName=TABLE, Key={"pk": {"S": f"gateway#task:{opened.task_id}"}}
    )
    assert "Item" in item

    headers, body = agent.signed_http(
        construct.did, opened.delegations, "/crm/contacts/read", {"region": "EU"}, new_task_id()
    )
    event = rest_event("POST", "/gateway/crm/contacts/read", headers, body)
    answer = await aws.handle_lambda_event(event, app, path_prefix="/gateway")
    assert answer["statusCode"] == 200, answer
    assert answer["isBase64Encoded"] is False
    use = json.loads(answer["body"])["atp_metadata"]["responder_task_id"]
    assert exchange.sketch(construct.system_id, use)["dependencies"][0]["task_id"] == opened.task_id

    # Another Construct's path never reaches this one.
    outside = rest_event("POST", "/crm-eu/x", headers, body)
    refused = await aws.handle_lambda_event(outside, app, path_prefix="/gateway")
    assert refused["statusCode"] == 404


def test_register_event_and_first_invocation(aws_env, router, exchange, monkeypatch):
    """The one-shot registration: the first invocation registers with a KMS key_proof."""
    monkeypatch.setattr(aws, "_app", None)
    monkeypatch.setattr(aws, "_registration", None)
    fake_kms = FakeKms()
    clients = aws_clients(aws_env, fake_kms)
    for name, value in hosted_env().items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(aws.boto3, "client", lambda service, *a, **k: clients[service])

    class Context:
        invoked_function_arn = FUNCTION_ARN

    answer = aws.lambda_handler({"atp_construct": "register"}, Context())
    assert answer["registered"] is True
    system = exchange.systems[answer["system_id"]]
    assert system["type"] == "construct"
    assert answer["url"] == "https://acme.aiquilibria.net/gateway"
    assert answer["key"]["kid"] == "kms-1" and answer["key"]["alg"] == "ML-DSA-65"
    raw = fake_kms.key.public_key().public_bytes_raw()
    assert answer["key"]["public_key"] == base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    assert [k["kid"] for k in system["keys"]] == ["kms-1"]
    assert answer["did"] and answer["system_uri"].endswith(answer["system_id"])
    # The key_proof was signed by KMS (spec §4.5).
    assert [s["Message"][:14] for s in fake_kms.signs][:1] == [b"atp-key-proof|"]
    # Again on a warm instance: the same registration, without registering anew.
    signs = len(fake_kms.signs)
    assert aws.lambda_handler({"atp_construct": "register"}, Context()) == answer
    assert len(fake_kms.signs) == signs

    # An API Gateway call under the prefix reaches the runtime; outside it, refused.
    served = aws.lambda_handler(
        rest_event("POST", "/gateway", {"content-type": "application/json"}, b"{}"), Context()
    )
    assert served["statusCode"] == 401  # unsigned (§7.5)
    outside = aws.lambda_handler(
        rest_event("POST", "/other/x", {"content-type": "application/json"}, b"{}"), Context()
    )
    assert outside["statusCode"] == 404
