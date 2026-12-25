"""AWS backend of the Construct runtime. DynamoDB, S3 Object Lock, SSM Parameter Store, and
EventBridge Scheduler run on moto; moto's KMS has no ML-DSA keys, so ``KmsSigner`` is
tested with botocore's Stubber (exact request parameters) and with a botocore hook that
signs with a local ML-DSA-65 key (requests still validated against the KMS model)."""

import asyncio
import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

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
from atp.core.hashing import canonical_timestamp  # noqa: E402
from atp.core.proof import (  # noqa: E402
    build_invocation,
    build_outcome,
    build_proof,
    new_task_id,
)
from atp.core.signed_requests import (  # noqa: E402
    SignedEnvelopes,
    invoke,
    mcp_args,
    mcp_tools_call_params,
)

from ._world import Participant  # noqa: E402
from .conftest import CRM_TOKEN, agent_target  # noqa: E402

REGION = "us-east-1"
TABLE, BUCKET = "atp-construct", "atp-construct-proofs"
FUNCTION_ARN = "arn:aws:lambda:us-east-1:123456789012:function:atp-construct"
ROLE_ARN = "arn:aws:iam::123456789012:role/atp-construct-scheduler"
USER = "0f8e3c1a-5b2d-4e6f-9a7b-1c2d3e4f5a6b"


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
            "ssm": boto3.client("ssm", region_name=REGION),
            "scheduler": boto3.client("scheduler", region_name=REGION),
        }


class FakeKms:
    """Answers KMS GetPublicKey and Sign for ML-DSA-65 keys, after botocore validated
    the request against the KMS model: ``key`` for any key id, or the key ``add``ed
    under an id."""

    def __init__(self) -> None:
        self.key = mldsa.MLDSA65PrivateKey.generate()
        self.public_der = self.key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
        self.others: dict[str, mldsa.MLDSA65PrivateKey] = {}
        self.signs: list[dict] = []
        self._params: dict = {}

    def add(self, key_id: str) -> mldsa.MLDSA65PrivateKey:
        self.others[key_id] = mldsa.MLDSA65PrivateKey.generate()
        return self.others[key_id]

    def _key(self) -> mldsa.MLDSA65PrivateKey:
        return self.others.get(self._params["KeyId"], self.key)

    def install(self, client) -> None:
        client.meta.events.register("before-parameter-build.kms.*", self._remember)
        client.meta.events.register("before-call.kms.GetPublicKey", self._get_public_key)
        client.meta.events.register("before-call.kms.Sign", self._sign)

    def _remember(self, params, **kwargs):
        self._params = dict(params)

    def _get_public_key(self, **kwargs):
        return AWSResponse(None, 200, {}, None), {
            "KeyId": self._params["KeyId"],
            "PublicKey": self._key()
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
            "KeySpec": "ML_DSA_65",
            "KeyUsage": "SIGN_VERIFY",
            "SigningAlgorithms": ["ML_DSA_SHAKE_256"],
        }

    def _sign(self, **kwargs):
        params = self._params
        self.signs.append(params)
        assert params["SigningAlgorithm"] == "ML_DSA_SHAKE_256"
        key = self._key()
        if params["MessageType"] == "RAW":
            signature = key.sign(params["Message"])
        else:
            assert params["MessageType"] == "EXTERNAL_MU" and len(params["Message"]) == 64
            signature = key.sign_mu(params["Message"])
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


@pytest.mark.parametrize("backend", ["dynamodb", "sqlite"])
def test_stream_store_keeps_each_message_durably(aws_env, backend, tmp_path):
    """Record before forward (spec v0.3 §7.8) in DynamoDB (GetItem/PutItem only) and SQLite."""
    from atp.construct.local import SQLiteKeyValueStore
    from atp.construct.stores import STREAM_PIECE, StreamStore

    clock = Clock()
    if backend == "dynamodb":
        kv: Any = aws.DynamoKeyValueStore(
            TABLE, client=aws_env["dynamodb"], clock=clock, prefix="c1#"
        )
    else:
        kv = SQLiteKeyValueStore(tmp_path / "kv.db", clock=clock)
    store = StreamStore(kv, clock=clock)
    lease = clock.now + 900
    store.begin("u1", {"kind": "use", "task_id": "r", "previous": None}, lease)
    store.begin("u2", {"kind": "task", "task_id": "u2"}, lease + 10)
    assert store.open() == {"u1": lease, "u2": lease + 10}
    large = {"message": {"data": "x" * (2 * STREAM_PIECE + 5)}, "seq": 2}
    store.append("u1", 0, {"message": {"n": 1}, "seq": 1}, lease)
    store.append("u1", 1, large, lease)  # over DynamoDB's item size: split in pieces
    store.append("u1", 2, {"message": {"m": 1}, "reply": {"error": {"code": -32601}}}, lease)
    with pytest.raises(ConditionFailedError):  # create-only
        store.append("u1", 0, {"message": {"n": 0}}, lease)
    assert store.entries("u1")[1] == large
    assert len(store.entries("u1")) == 3
    assert store.header("u1")["kind"] == "use"
    store.finish("u1")
    assert store.open() == {"u2": lease + 10}
    assert store.entries("u3") == []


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


def administrator():
    """Another principal of the account, one that may delete: no role of the
    templates can."""
    return boto3.client("s3", region_name=REGION)


def test_s3_reads_the_version_it_wrote_under_a_delete_marker(aws_env):
    s3 = aws_env["s3"]
    store = aws.S3ObjectStore(BUCKET, client=s3)
    until = datetime.now(UTC) + timedelta(days=1)
    version = store.put("proofs/a.json", b'{"a":1}', retain_until=until)
    assert version == s3.head_object(Bucket=BUCKET, Key="proofs/a.json")["VersionId"]
    assert store.read("proofs/a.json") == aws.StoredObject(b'{"a":1}', version)

    # A delete without a version id removes nothing: it lays a delete marker.
    marker = administrator().delete_object(Bucket=BUCKET, Key="proofs/a.json")
    assert marker["DeleteMarker"] is True
    assert store.get("proofs/a.json") is None  # by key alone, hidden
    assert store.get("proofs/a.json", version=version) == b'{"a":1}'
    assert store.read("proofs/a.json", version=version) == aws.StoredObject(b'{"a":1}', version)
    assert store.get("proofs/a.json", version="no-such-version") is None
    with pytest.raises(s3.exceptions.ClientError):  # still locked
        s3.delete_object(Bucket=BUCKET, Key="proofs/a.json", VersionId=version)


def test_s3_read_by_version_asks_for_that_version_and_never_lists():
    s3 = boto3.client("s3", region_name=REGION, aws_access_key_id="a", aws_secret_access_key="b")
    store = aws.S3ObjectStore(BUCKET, client=s3, prefix="proofs/gw/")
    with Stubber(s3) as stub:
        stub.add_client_error(
            "get_object",
            "NoSuchVersion",
            http_status_code=404,
            expected_params={"Bucket": BUCKET, "Key": "proofs/gw/t", "VersionId": "v1"},
        )
        assert store.get("t", version="v1") is None
        # A role without s3:GetObjectVersion (a template older than the image): the
        # current version, as before versions were recorded.
        stub.add_client_error(
            "get_object",
            "AccessDenied",
            http_status_code=403,
            expected_params={"Bucket": BUCKET, "Key": "proofs/gw/t", "VersionId": "v1"},
        )
        stub.add_client_error(
            "get_object",
            "AccessDenied",
            http_status_code=403,
            expected_params={"Bucket": BUCKET, "Key": "proofs/gw/t"},
        )
        with pytest.raises(s3.exceptions.ClientError):
            store.get("t", version="v1")
        stub.assert_no_pending_responses()


def test_s3_put_without_versioning_returns_no_version():
    s3 = boto3.client("s3", region_name=REGION, aws_access_key_id="a", aws_secret_access_key="b")
    store = aws.S3ObjectStore(BUCKET, client=s3, mode=None)
    with Stubber(s3) as stub:
        stub.add_response("put_object", {"ETag": '"e"'})
        assert store.put("k", b"{}", retain_until=datetime.now(UTC)) is None
        stub.add_response("put_object", {"ETag": '"e"', "VersionId": "null"})
        assert store.put("k", b"{}", retain_until=datetime.now(UTC)) is None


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

    assert item["value"]["S"] and json.loads(item["value"]["S"])["version"] == head["VersionId"]

    assert await store.get_record(new_task_id()) is None
    assert len(gets) == 1  # the index answered; S3 was not asked
    with pytest.raises(ATPStorageError):
        await store.save(proof)

    clock.now += 3601
    with pytest.raises(ATPProofExpiredError):
        await store.get_record(proof.task_id)
    assert await store.expired_at(proof.task_id) == proof.expires_at
    assert len(gets) == 1


def test_parameter_store_secure_strings_cached(aws_env):
    ssm = aws_env["ssm"]
    prefix = f"/atp/{USER}/gateway/"
    ssm.put_parameter(
        Name=prefix + "crm",
        Type="SecureString",
        Value=json.dumps({"Authorization": "Bearer t"}),
    )
    reads: list[dict] = []
    ssm.meta.events.register(
        "before-parameter-build.ssm.GetParameter", lambda params, **kw: reads.append(params)
    )
    clock = Clock(0.0)
    secrets = aws.ParameterStoreSecrets(client=ssm, prefix=prefix, ttl=300, clock=clock)
    assert json.loads(secrets.get("crm")) == {"Authorization": "Bearer t"}
    assert reads == [{"Name": prefix + "crm", "WithDecryption": True}]
    # Cached: standard parameters share a throughput limit.
    ssm.put_parameter(Name=prefix + "crm", Type="SecureString", Value="rotated", Overwrite=True)
    assert json.loads(secrets.get("crm")) == {"Authorization": "Bearer t"}
    assert len(reads) == 1
    clock.now += 301
    assert secrets.get("crm") == "rotated"
    assert len(reads) == 2
    with pytest.raises(KeyError):
        secrets.get("absent")
    with pytest.raises(KeyError):  # a miss is not cached
        secrets.get("absent")
    assert len(reads) == 4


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
        "ATP_API_KEY_PARAMETER": f"/atp/{USER}/exchange-api-key",
        "ATP_TABLE": TABLE,
        "ATP_BUCKET": BUCKET,
        "ATP_KMS_KEY_ID": "alias/atp-construct",
        "ATP_KID": "kms-1",
        "ATP_PARAMETER_PREFIX": f"/atp/{USER}/gateway/",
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
    ssm = aws_env["ssm"]
    ssm.put_parameter(Name=f"/atp/{USER}/exchange-api-key", Type="SecureString", Value="test-key")
    ssm.put_parameter(Name=f"/atp/{USER}/gateway/crm", Type="SecureString", Value=CRM_TOKEN)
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
    # Committed with a system signature made by KMS (the fake Exchange verified it);
    # its context names the caller's Task, and it lists no dependency (§5.1, §8.5).
    committed = exchange.sketch(construct.system_id, use)
    assert committed["dependencies"] == [] and "invoked_by" in committed["atp_metadata"]["context"]
    assert services.crm_calls[-1].headers["authorization"] == f"Bearer {CRM_TOKEN}"
    stored = aws_env["s3"].head_object(Bucket=BUCKET, Key=f"proofs/{use}")
    assert stored["ObjectLockMode"] == "COMPLIANCE"
    assert {s["MessageType"] for s in fake_kms.signs} >= {"RAW"}
    assert [u["task_id"] for u in construct.kv.get(f"task:{opened.task_id}").value["uses"]] == [use]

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


def rest_event(
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    domain: str = "acme.aiquilibria.net",
) -> dict:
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
            "domainName": domain,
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
    assert exchange.sketch(construct.system_id, use) is not None
    assert [u["task_id"] for u in construct.task_record(opened.task_id)["uses"]] == [use]

    # Another Construct's path never reaches this one.
    outside = rest_event("POST", "/crm-eu/x", headers, body)
    refused = await aws.handle_lambda_event(outside, app, path_prefix="/gateway")
    assert refused["statusCode"] == 404


async def test_a_delete_marker_does_not_hide_a_hosted_constructs_proof(
    aws_env, router, exchange, services, agent, clock, monkeypatch
):
    """An administrator's delete without a version id leaves the locked version and
    lays a delete marker over it. The Construct recorded the version it wrote and
    reads by it, so the Challenge is still answered with the Proof."""
    monkeypatch.setattr(aws, "_app", None)
    app = await aws.app_from_env(
        hosted_env(), clients=aws_clients(aws_env, FakeKms()), function_arn=FUNCTION_ARN
    )
    construct = app.construct
    opened = await construct.open_task(
        agent_target(agent),
        {"q": "contacts"},
        [Grant("/crm/contacts/read", [["==", ".region", "EU"]])],
        deadline=datetime.now(UTC) + timedelta(minutes=10),
    )
    headers, body = agent.signed_http(
        construct.did, opened.delegations, "/crm/contacts/read", {"region": "EU"}, new_task_id()
    )
    event = rest_event("POST", "/gateway/crm/contacts/read", headers, body)
    answer = await aws.handle_lambda_event(event, app, path_prefix="/gateway")
    assert answer["statusCode"] == 200, answer
    use = json.loads(answer["body"])["atp_metadata"]["responder_task_id"]

    s3, key = aws_env["s3"], f"proofs/gateway/{use}"
    stored = s3.get_object(Bucket=BUCKET, Key=key)
    proof, version = stored["Body"].read(), stored["VersionId"]
    # The Construct's record of the Proof names the version S3 wrote.
    assert construct.kv.get(f"proof:{use}").value["version"] == version

    assert administrator().delete_object(Bucket=BUCKET, Key=key)["DeleteMarker"] is True
    with pytest.raises(s3.exceptions.NoSuchKey):
        s3.get_object(Bucket=BUCKET, Key=key)
    reads: list[dict[str, Any]] = []
    s3.meta.events.register(
        "before-parameter-build.s3.GetObject", lambda params, **kw: reads.append(dict(params))
    )

    async def challenged() -> dict[str, Any]:
        challenger = await Participant("auditor", "agent").register()
        request = challenger.client.challenge_request(use, construct.did)
        event = rest_event(
            "POST", "/gateway", {"content-type": "application/json"}, json.dumps(request).encode()
        )
        answer = await aws.handle_lambda_event(event, app, path_prefix="/gateway")
        assert answer["statusCode"] == 200, answer
        raw = answer["body"]
        body = base64.b64decode(raw) if answer.get("isBase64Encoded") else raw
        return json.loads(body)

    assert (await challenged())["result"] == json.loads(proof)
    assert reads == [{"Bucket": BUCKET, "Key": key, "VersionId": version}]
    # Nothing lists the bucket or its versions: the role may not.
    assert await construct.proofs.get_record(use) == json.loads(proof)
    assert construct.proofs.stored_bytes(use) == proof


async def test_a_hosted_proof_recorded_without_a_version_is_read_by_key(aws_env):
    """Records written before versions were recorded: a plain GetObject, as before."""
    clock = Clock(datetime.now(UTC).timestamp())
    s3 = aws_env["s3"]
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
    data = proof.model_dump_json().encode()
    key = store.key(proof.task_id)
    store.objects.put(key, data, retain_until=proof.expires_at)
    kv.put(
        store.index_key(proof.task_id),
        {"key": key, "expires_at": proof.expires_at.timestamp()},
        expect=None,
    )
    reads: list[dict[str, Any]] = []
    s3.meta.events.register(
        "before-parameter-build.s3.GetObject", lambda params, **kw: reads.append(dict(params))
    )
    assert await store.get_record(proof.task_id) == json.loads(data)
    assert store.stored_bytes(proof.task_id) == data
    assert reads == [{"Bucket": BUCKET, "Key": key}] * 2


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
    # The registration carried the Construct's hosted address as its url (spec §4.5).
    assert system["url"] == "https://acme.aiquilibria.net/gateway"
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


def test_a_hosted_construct_without_a_url_does_not_register(aws_env, router, exchange, monkeypatch):
    """Spec §4.5: a registration MUST include url. Without ATP_CONSTRUCT_URL and a
    function URL, nothing is sent to the Exchange."""
    monkeypatch.setattr(aws, "_app", None)
    monkeypatch.setattr(aws, "_registration", None)
    env = env_for()
    del env["ATP_CONSTRUCT_URL"]
    with pytest.raises(RuntimeError, match="no url to register"):
        asyncio.run(
            aws.app_from_env(
                env, clients=aws_clients(aws_env, FakeKms()), function_arn=FUNCTION_ARN
            )
        )
    assert exchange.systems == {}


# ---------------------------------------------------------------------------
# Key change (reassignment to another user's key)
# ---------------------------------------------------------------------------

NEW_KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/22222222-2222-2222-2222-222222222222"


def test_kid_derived_from_the_key_when_unset(aws_env, router, exchange, monkeypatch):
    monkeypatch.setattr(aws, "_app", None)
    fake_kms = FakeKms()
    env = hosted_env()
    del env["ATP_KID"]
    app = asyncio.run(
        aws.app_from_env(env, clients=aws_clients(aws_env, fake_kms), function_arn=FUNCTION_ARN)
    )
    raw = fake_kms.key.public_key().public_bytes_raw()
    kid = aws.kms_kid(raw)
    assert kid.startswith("kms-") and len(kid) == 16
    assert app.construct.signer.kid == kid
    assert [k["kid"] for k in exchange.systems[app.construct.system_id]["keys"]] == [kid]


async def test_change_key_registers_the_new_key_and_retires_the_old(
    aws_env, router, exchange, services, agent, clock, monkeypatch
):
    """An owner reassigns a departed member's Construct: the runtime adds the new
    user's key (proof by the current key and the new one) and retires the current one."""
    monkeypatch.setattr(aws, "_app", None)
    monkeypatch.setattr(aws, "_registration", None)
    fake_kms = FakeKms()
    new_private = fake_kms.add(NEW_KEY_ARN)
    app = await aws.app_from_env(
        hosted_env(), clients=aws_clients(aws_env, fake_kms), function_arn=FUNCTION_ARN
    )
    construct = app.construct
    system = exchange.systems[construct.system_id]
    old_kid = construct.signer.kid
    now = datetime.now(UTC).replace(microsecond=0)

    answer = await aws.change_key(
        app,
        {"atp_construct": "change_key", "new_key_arn": NEW_KEY_ARN, "retire_old": True},
        now=now,
    )
    new_kid = aws.kms_kid(new_private.public_key().public_bytes_raw())
    assert answer["changed"] is True and answer["system_id"] == construct.system_id
    assert answer["key"]["kid"] == new_kid and answer["previous_key"]["kid"] == old_kid
    until = now + timedelta(seconds=aws.DEFAULT_RETIRE_AFTER_SECONDS)
    assert answer["retired"] == {"kid": old_kid, "valid_until": canonical_timestamp(until)}
    keys = {k["kid"]: k for k in system["keys"]}
    assert set(keys) == {old_kid, new_kid}
    assert keys[old_kid]["valid_until"] == canonical_timestamp(until)
    assert "valid_until" not in keys[new_kid]
    # The key_proof: the current key authorizes, the new key shows possession.
    proofs = [s for s in fake_kms.signs if s["Message"].startswith(b"atp-key-proof|")]
    assert [s["KeyId"] for s in proofs[-2:]] == ["alias/atp-construct", NEW_KEY_ARN]

    # This instance now signs with the new key: a served call commits with it.
    assert construct.signer.kid == new_kid and construct.signer.key_id == NEW_KEY_ARN
    assert aws.registration_result(app)["key"]["kid"] == new_kid
    opened = await construct.open_task(
        agent_target(agent),
        {"q": "contacts"},
        [Grant("/crm/contacts/read", [["==", ".region", "EU"]])],
        deadline=datetime.now(UTC) + timedelta(minutes=10),
    )
    headers, body = agent.signed_http(
        construct.did, opened.delegations, "/crm/contacts/read", {"region": "EU"}, new_task_id()
    )
    event = rest_event("POST", "/gateway/crm/contacts/read", headers, body)
    served = await aws.handle_lambda_event(event, app, path_prefix="/gateway")
    assert served["statusCode"] == 200, served
    assert fake_kms.signs[-1]["KeyId"] == NEW_KEY_ARN

    # Again with the key now in use: nothing changes.
    again = await aws.handle_lambda_event(
        {"atp_construct": "change_key", "new_key_arn": NEW_KEY_ARN}, app
    )
    assert again["changed"] is False and len(system["keys"]) == 2


async def test_change_key_without_retiring(aws_env, router, exchange, monkeypatch):
    monkeypatch.setattr(aws, "_app", None)
    monkeypatch.setattr(aws, "_registration", None)
    fake_kms = FakeKms()
    fake_kms.add(NEW_KEY_ARN)
    app = await aws.app_from_env(
        hosted_env(), clients=aws_clients(aws_env, fake_kms), function_arn=FUNCTION_ARN
    )
    answer = await aws.handle_lambda_event(
        {"atp_construct": "change_key", "new_key_arn": NEW_KEY_ARN, "retire_old": False}, app
    )
    assert answer["changed"] is True and answer["retired"] is None
    keys = exchange.systems[app.construct.system_id]["keys"]
    assert len(keys) == 2 and not any(k.get("valid_until") for k in keys)
    with pytest.raises(ValueError, match="new_key_arn"):
        await aws.handle_lambda_event({"atp_construct": "change_key"}, app)
    with pytest.raises(ValueError, match="must not be negative"):
        await aws.change_key(
            app, {"new_key_arn": "other", "retire_old": True, "retire_after_seconds": -1}
        )


async def test_change_key_from_a_key_the_stack_no_longer_names(
    aws_env, router, exchange, monkeypatch
):
    """A migration from contract v2: the stack already points at the member's key, and
    the Construct's registered key (the v2 key, kid kms-1) authorizes the change."""
    monkeypatch.setattr(aws, "_app", None)
    monkeypatch.setattr(aws, "_registration", None)
    fake_kms = FakeKms()
    old_arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"
    fake_kms.add(old_arn)
    clients = aws_clients(aws_env, fake_kms)
    # Registered with the v2 key...
    app = await aws.app_from_env(
        hosted_env(ATP_KMS_KEY_ID=old_arn), clients=clients, function_arn=FUNCTION_ARN
    )
    system_id = app.construct.system_id
    # ...then the instance after the stack update signs with the member's key.
    monkeypatch.setattr(aws, "_app", None)
    env = hosted_env(ATP_KMS_KEY_ID=NEW_KEY_ARN)
    del env["ATP_KID"]
    fake_kms.add(NEW_KEY_ARN)
    app = await aws.app_from_env(env, clients=clients, function_arn=FUNCTION_ARN)
    assert app.construct.system_id == system_id
    assert [k["kid"] for k in exchange.systems[system_id]["keys"]] == ["kms-1"]
    answer = await aws.handle_lambda_event(
        {
            "atp_construct": "change_key",
            "new_key_arn": NEW_KEY_ARN,
            "current_key_arn": old_arn,
            "current_kid": "kms-1",
            "retire_old": True,
            "retire_after_seconds": 0,
        },
        app,
    )
    assert answer["changed"] is True
    assert answer["previous_key"]["kid"] == "kms-1"
    assert answer["key"]["kid"] == app.construct.signer.kid
    keys = {k["kid"]: k for k in exchange.systems[system_id]["keys"]}
    assert set(keys) == {"kms-1", app.construct.signer.kid}
    assert keys["kms-1"]["valid_until"] == answer["retired"]["valid_until"]


COMPAT = "acme.compat.aiquilibria.net"


async def test_hosted_mcp_endpoints_and_the_lenient_domain(
    aws_env, router, exchange, services, agent, clock, monkeypatch
):
    """Per-server MCP endpoints under the base path, on the strict and the lenient domain."""
    monkeypatch.setattr(aws, "_app", None)
    app = await aws.app_from_env(
        hosted_env(ATP_CONSTRUCT_LENIENT_HOSTS=COMPAT),
        clients=aws_clients(aws_env, FakeKms()),
        function_arn=FUNCTION_ARN,
    )
    construct = app.construct
    assert construct.settings.lenient_hosts == (COMPAT,)
    cmd = "/crm/contacts/read"
    path = f"/gateway/mcp{cmd}"

    # A signed MCP call on the strict domain, under the base path.
    opened = await construct.open_task(
        agent_target(agent),
        "q",
        [Grant(cmd, [["==", ".arguments.region", "EU"]])],
        deadline=datetime.now(UTC) + timedelta(minutes=10),
    )
    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=construct.did,
        cmd=cmd,
        args=mcp_args("read", {"region": "EU"}),
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    params = mcp_tools_call_params(
        "read", {"region": "EU"}, SignedEnvelopes.of(invocation, opened.delegations)
    )
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    answer = await aws.handle_lambda_event(
        rest_event("POST", path, {}, request.encode()), app, path_prefix="/gateway"
    )
    assert answer["statusCode"] == 200 and "result" in json.loads(answer["body"]), answer
    # The same signed request on the lenient domain is refused.
    refused = await aws.handle_lambda_event(
        rest_event("POST", path, {}, request.encode(), COMPAT), app, path_prefix="/gateway"
    )
    assert refused["statusCode"] == 403

    # A lenient token, issued by the open_task event, is served on the lenient domain.
    event = {
        "atp_construct": "open_task",
        "agent": {"token": {"label": "Chat", "lenient": True}},
        "grants": [{"cmd": cmd}],
        "request": {"q": "hi"},
    }
    opened_event = await aws.handle_lambda_event(event, app)
    access = opened_event["access"]
    assert access["endpoints"] == {cmd: f"https://acme.aiquilibria.net/gateway/mcp{cmd}"}
    assert access["lenient_endpoints"] == {cmd: f"https://{COMPAT}/gateway/mcp{cmd}"}
    call = {"name": "read", "arguments": {"region": "EU"}}
    request = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call})
    headers = {"Authorization": f"Bearer {access['token']}"}
    for domain in (COMPAT, "acme.aiquilibria.net"):
        served = await aws.handle_lambda_event(
            rest_event("POST", path, headers, request.encode(), domain), app, path_prefix="/gateway"
        )
        assert served["statusCode"] == 200 and "result" in json.loads(served["body"]), served
    # Stored by hash only, under the Construct's prefix of the shared table.
    items = aws_env["dynamodb"].scan(TableName=TABLE)["Items"]
    assert access["token"] not in json.dumps(items)
    digest = "sha256:" + hashlib.sha256(access["token"].encode()).hexdigest()
    assert any(i["pk"]["S"] == f"gateway#token:{digest}" for i in items)


# ---------------------------------------------------------------------------
# Local servers are refused: they need a process on the principal's computer
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "route",
    [
        {"cmd": "/shell", "local": "shell", "cwd": "/tmp"},
        {"cmd": "/git", "stdio": {"command": "git-mcp", "cwd": "/tmp"}},
    ],
)
def test_hosted_construct_refuses_local_servers(aws_env, route):
    routes = json.dumps([{"cmd": "/m", "mcp": {"url": "https://m.test/"}}, route])
    with pytest.raises(ValueError, match="hosted Construct cannot serve") as raised:
        aws.construct_from_env(
            hosted_env(ATP_ROUTES=routes),
            clients=aws_clients(aws_env, FakeKms()),
            function_arn=FUNCTION_ARN,
        )
    assert route["cmd"] in str(raised.value) and "local server" in str(raised.value)


def test_poll_setting_comes_from_the_environment(aws_env):
    construct = aws.construct_from_env(
        hosted_env(ATP_POLL_SECONDS="0.5"),
        clients=aws_clients(aws_env, FakeKms()),
        function_arn=FUNCTION_ARN,
    )
    settings = construct.settings
    assert settings.poll_seconds == 0.5
    # No idle period, no turn deadline, no turn count: nothing stays open (§8.5).
    assert not any(name.startswith("session") for name in vars(settings))
