"""The Proof archive of local Constructs (desktop design §6), hosting side:
``ArchiveService`` on S3 and DynamoDB (moto), with uploads made by the SDK's own
client (``HttpProofArchive``) and Challenges by ``ATPClient.challenge``."""

import asyncio
import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from botocore.exceptions import ClientError

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

from atp.construct import HttpProofArchive, HttpRequest, archive_aws  # noqa: E402
from atp.construct.archive import ARCHIVE_COMMAND  # noqa: E402
from atp.construct.archive_service import (  # noqa: E402
    ArchiveService,
    ArchiveSettings,
    ExchangeReader,
    PublicExchange,
    archive_did,
)
from atp.construct.aws import DynamoKeyValueStore, S3ObjectStore  # noqa: E402
from atp.construct.lambda_runtime import Invocation  # noqa: E402
from atp.construct.ports import ConditionFailedError  # noqa: E402
from atp.core.proof import (  # noqa: E402
    build_invocation,
    build_outcome,
    build_proof,
    new_task_id,
)
from atp.core.signed_requests import (  # noqa: E402
    SignedEnvelopes,
    body_digest,
    challenge_invocation,
    delegate,
    http_headers,
    invoke,
    with_jsonrpc_params,
)

from ._world import EXCHANGE, FakeExchange, Participant  # noqa: E402

REGION = "us-east-1"
TABLE, BUCKET = "atp-org-state", "atp-org-archive"
KMS_KEY = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
HOST = "acme.hosted.test"
LENIENT_HOST = "acme.compat.hosted.test"
URL = f"https://{HOST}/archive"
DID = f"did:web:{HOST}:archive"
RETENTION_DAYS = 31
TTL = 3600
# The organization's archive credential (spec v0.3 §4.6: keys are read with one).
ARCHIVE_KEY = "archive-api-key"


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC).timestamp()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def stores(monkeypatch):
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
        # As the organization template creates it: Object Lock (hence versioned),
        # with a COMPLIANCE default retention of the deployment's retention.
        s3.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)
        s3.put_object_lock_configuration(
            Bucket=BUCKET,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": RETENTION_DAYS}},
            },
        )
        yield {"dynamodb": dynamodb, "s3": s3}


class Archive:
    """The archive under test, mounted on the test router at its hostname."""

    def __init__(self, service: ArchiveService, stores: dict[str, Any], clock: Clock):
        self.service = service
        self.stores = stores
        self.clock = clock
        self.statuses: list[int] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        response = await self.service.handle(
            HttpRequest(
                request.method,
                request.url.path,
                dict(request.headers),
                request.content,
                request.url.host,
            )
        )
        self.statuses.append(response.status)
        return httpx.Response(response.status, headers=response.headers, content=response.body)

    async def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        host: str = HOST,
    ) -> tuple[int, Any]:
        response = await self.service.handle(HttpRequest(method, path, headers or {}, body, host))
        return response.status, (json.loads(response.body) if response.body else None)

    async def put(
        self, who: Participant, task_id: str, proof: bytes, **changes: Any
    ) -> tuple[int, Any]:
        url, headers = upload(who, task_id, proof, self.clock, **changes)
        return await self.request("PUT", httpx.URL(url).path, headers, proof)

    async def challenge(
        self, challenger: Participant, target: str, task_id: str, **kw: Any
    ) -> dict[str, Any]:
        status, answer = await self.request(
            "POST", "/archive", {}, challenge(challenger, target, task_id, self.clock, **kw)
        )
        assert status == 200
        return answer

    def object(self, system_id: str, task_id: str) -> dict[str, Any]:
        return self.stores["s3"].get_object(Bucket=BUCKET, Key=f"proofs/{system_id}/{task_id}")

    def stored(self, system_id: str, task_id: str) -> bytes:
        return self.object(system_id, task_id)["Body"].read()

    def item(self, key: str) -> dict[str, Any] | None:
        return (
            self.stores["dynamodb"]
            .get_item(TableName=TABLE, Key={"pk": {"S": "archive#" + key}})
            .get("Item")
        )


def make_service(stores: dict[str, Any], clock: Clock, **kwargs: Any) -> ArchiveService:
    return ArchiveService(
        ArchiveSettings(url=URL, retention_seconds=RETENTION_DAYS * 86400),
        ExchangeReader(EXCHANGE, api_key=ARCHIVE_KEY),
        S3ObjectStore(BUCKET, client=stores["s3"], kms_key_id=KMS_KEY),
        DynamoKeyValueStore(TABLE, client=stores["dynamodb"], clock=clock, prefix="archive#"),
        clock=clock,
        **kwargs,
    )


@pytest.fixture
def archive(stores, router, exchange, clock) -> Archive:
    archive = Archive(make_service(stores, clock), stores, clock)
    router.mount(HOST, archive)
    return archive


@pytest.fixture
async def construct(exchange) -> Participant:
    """A local Construct: registered with the archive as its challenge address."""
    return await Participant("laptop", "construct", url=URL).register()


@pytest.fixture
async def local_agent(exchange) -> Participant:
    """An agent a local Construct runs: it stores its own Task Proofs in the archive."""
    return await Participant("claude-code", "agent", url=URL).register()


@pytest.fixture
async def challenger(exchange) -> Participant:
    return await Participant("reviewer", "agent", url="https://reviewer.test").register()


def make_proof(who: Participant, task_id: str, *, ttl: int = TTL, text: str = "höchst — 東京"):
    return build_proof(
        system_uri=who.system_uri,
        task_id=task_id,
        invocation=build_invocation({"q": text}, source="agent"),
        outcome=build_outcome({"answer": text}),
        ttl_seconds=ttl,
        system_type=who.system_type,
    )


def proof_bytes(who: Participant, task_id: str, **kw: Any) -> bytes:
    """A Proof as its system stored it. Not canonical JSON (indented, non-ASCII kept):
    the archive must return these bytes, not a re-serialization."""
    record = make_proof(who, task_id, **kw).model_dump(mode="json")
    return json.dumps(record, indent=1, ensure_ascii=False).encode("utf-8")


def upload(
    who: Participant,
    task_id: str,
    proof: bytes,
    clock: Clock,
    *,
    aud: str = DID,
    cmd: str = ARCHIVE_COMMAND,
    args: dict[str, Any] | None = None,
    caller_task_id: str | None = "",
    key: Any = None,
    iss: str | None = None,
    path_task_id: str | None = None,
) -> tuple[str, dict[str, str]]:
    """The upload of ``proof`` as ``HttpProofArchive`` signs it, with ``changes``."""
    signed = invoke(
        key or who.key,
        iss=iss or who.did,
        aud=aud,
        cmd=cmd,
        args=body_digest(proof) if args is None else args,
        caller_task_id=task_id if caller_task_id == "" else caller_task_id,
        now=int(clock()),
    )
    headers = {"content-type": "application/json", **http_headers(SignedEnvelopes.of(signed))}
    return f"{URL}/proofs/{path_task_id or task_id}", headers


def challenge(
    challenger: Participant,
    target: str,
    task_id: str,
    clock: Clock,
    *,
    request_id: Any = 7,
    key: Any = None,
) -> bytes:
    invocation = challenge_invocation(
        key or challenger.key,
        iss=challenger.did,
        target=target,
        task_id=task_id,
        now=int(clock()),
    )
    params = with_jsonrpc_params({"task_id": task_id}, SignedEnvelopes.of(invocation))
    return json.dumps(
        {"jsonrpc": "2.0", "method": "atp.challenge", "params": params, "id": request_id}
    ).encode()


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------


async def test_upload_by_the_sdk_client_stores_the_exact_bytes(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    client = HttpProofArchive(URL, DID, client=construct.client, signer=construct.key)
    await client.put(task_id, proof)
    assert archive.statuses == [201]
    # The bytes as uploaded, under the system and the Task, encrypted with the KMS key.
    stored = archive.object(construct.system_id, task_id)
    assert stored["Body"].read() == proof
    assert stored["ServerSideEncryption"] == "aws:kms"
    assert stored["SSEKMSKeyId"] == KMS_KEY
    assert stored["ContentType"] == "application/json"
    # Locked as a hosted Construct's Proof is: COMPLIANCE, until the Proof expires.
    assert stored["ObjectLockMode"] == "COMPLIANCE"
    expires = datetime.fromisoformat(json.loads(proof)["storage"]["expires_at"])
    kept = (stored["ObjectLockRetainUntilDate"] - expires).total_seconds()
    assert 0 <= kept < 1  # in whole seconds, never before the Proof expires
    # Its record: the Proof's expiry, digest, and version in S3, kept past the expiry.
    item = archive.item(f"proof:{construct.system_id}:{task_id}")
    record = json.loads(item["value"]["S"])
    expires_at = datetime.fromisoformat(json.loads(proof)["storage"]["expires_at"])
    assert record == {
        "key": f"proofs/{construct.system_id}/{task_id}",
        "expires_at": expires_at.timestamp(),
        "sha256": hashlib.sha256(proof).hexdigest(),
        "version": stored["VersionId"],  # what a Challenge is answered from
    }
    assert int(item["expires_at"]["N"]) > expires_at.timestamp() + 89 * 86400


async def test_upload_answer(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 201
    assert answer == {
        "stored": True,
        "created": True,
        "system_id": construct.system_id,
        "task_id": task_id,
        "digest": "sha256:" + hashlib.sha256(proof).hexdigest(),
    }


async def test_the_same_bytes_again_are_accepted(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 200 and answer["created"] is False
    assert archive.stored(construct.system_id, task_id) == proof


async def test_other_bytes_for_a_stored_task_conflict(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    other = proof_bytes(construct, task_id, text="something else")
    assert (await archive.put(construct, task_id, proof))[0] == 201
    status, answer = await archive.put(construct, task_id, other)
    assert status == 409 and answer["error"]["code"] == "conflict"
    assert archive.stored(construct.system_id, task_id) == proof


async def test_an_upload_interrupted_before_its_record_is_completed_by_a_retry(archive, construct):
    """The object was written and the instance stopped before recording it."""
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    key = f"proofs/{construct.system_id}/{task_id}"
    archive.service.objects.put(key, proof, retain_until=datetime.now(UTC) + timedelta(days=1))
    other = proof_bytes(construct, task_id, text="something else")
    assert (await archive.put(construct, task_id, other))[0] == 409
    assert archive.item(f"proof:{construct.system_id}:{task_id}") is None
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 200 and answer["created"] is False
    assert archive.item(f"proof:{construct.system_id}:{task_id}") is not None


async def test_an_agent_of_a_local_construct_stores_its_own_proofs(archive, construct, local_agent):
    """Not only Constructs: any system of the organization, for its own Proofs."""
    task_id = new_task_id()
    proof = proof_bytes(local_agent, task_id)
    assert (await archive.put(local_agent, task_id, proof))[0] == 201
    assert archive.stored(local_agent.system_id, task_id) == proof
    # Two systems may hold Proofs under one task id without meeting.
    mine = proof_bytes(construct, task_id)
    assert (await archive.put(construct, task_id, mine))[0] == 201
    assert archive.stored(construct.system_id, task_id) == mine
    assert archive.stored(local_agent.system_id, task_id) == proof


async def test_unsigned_upload_is_refused(archive, construct):
    task_id = new_task_id()
    status, answer = await archive.request(
        "PUT", f"/archive/proofs/{task_id}", {}, proof_bytes(construct, task_id)
    )
    assert status == 401 and answer["error"]["code"] == -32006


async def test_bad_signature_is_refused(archive, construct, challenger):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    # Signed with another system's key in the Construct's name.
    status, answer = await archive.put(construct, task_id, proof, key=challenger.key)
    assert status == 401 and answer["error"]["code"] == -32006
    # A tampered envelope.
    url, headers = upload(construct, task_id, proof, archive.clock)
    envelope = bytearray(base64.urlsafe_b64decode(headers["ATP-Invocation"] + "=="))
    envelope[-20] ^= 1
    headers["ATP-Invocation"] = base64.urlsafe_b64encode(bytes(envelope)).rstrip(b"=").decode()
    status, answer = await archive.request("PUT", httpx.URL(url).path, headers, proof)
    assert status == 401 and answer["error"]["code"] == -32006
    assert archive.item(f"proof:{construct.system_id}:{task_id}") is None


async def test_wrong_audience_is_refused(archive, construct, challenger):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    for aud in (challenger.did, construct.did, "did:web:other.hosted.test:archive"):
        status, answer = await archive.put(construct, task_id, proof, aud=aud)
        assert status == 401 and answer["error"]["code"] == -32006, aud
        assert "addressed to" in answer["error"]["message"]


async def test_replayed_upload_is_refused(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, archive.clock)
    path = httpx.URL(url).path
    assert (await archive.request("PUT", path, headers, proof))[0] == 201
    status, answer = await archive.request("PUT", path, headers, proof)
    assert status == 401 and "nonce" in answer["error"]["message"]
    # Another instance of the function refuses it too: nonces are in the table.
    again = Archive(make_service(archive.stores, archive.clock), archive.stores, archive.clock)
    status, answer = await again.request("PUT", path, headers, proof)
    assert status == 401 and "nonce" in answer["error"]["message"]


async def test_expired_request_is_refused(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, archive.clock)
    archive.clock.advance(400)
    status, answer = await archive.request("PUT", httpx.URL(url).path, headers, proof)
    assert status == 401 and answer["error"]["code"] == -32006


async def test_digest_mismatch_is_refused(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, archive.clock)
    status, answer = await archive.request("PUT", httpx.URL(url).path, headers, proof + b" ")
    assert status == 401 and "args" in answer["error"]["message"]
    status, _ = await archive.put(construct, task_id, proof, args={"task_id": task_id})
    assert status == 401


async def test_another_command_is_refused(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    status, answer = await archive.put(construct, task_id, proof, cmd="/atp/challenge")
    assert status == 401 and answer["error"]["code"] == -32006


async def test_delegations_are_refused(archive, construct, local_agent):
    task_id = new_task_id()
    proof = proof_bytes(local_agent, task_id)
    root = new_task_id()
    delegation = delegate(
        construct.key,
        iss=construct.did,
        aud=local_agent.did,
        cmd=ARCHIVE_COMMAND,
        exp=int(archive.clock()) + 600,
        root_task_id=root,
        issuer_task_id=root,
    )
    url, headers = upload(local_agent, task_id, proof, archive.clock)
    headers["ATP-Proofs"] = delegation.to_base64url()
    status, answer = await archive.request("PUT", httpx.URL(url).path, headers, proof)
    assert status == 401 and "delegations" in answer["error"]["message"]


async def test_task_id_mismatch_is_refused(archive, construct):
    task_id, other = new_task_id(), new_task_id()
    proof = proof_bytes(construct, task_id)
    # The path names another Task than the signed request and the body.
    status, answer = await archive.put(construct, task_id, proof, path_task_id=other)
    assert status == 400 and "caller_task_id" in answer["error"]["message"]
    # The signed request names another Task.
    status, answer = await archive.put(construct, task_id, proof, caller_task_id=other)
    assert status == 400 and "caller_task_id" in answer["error"]["message"]
    status, answer = await archive.put(construct, task_id, proof, caller_task_id=None)
    assert status == 400
    # The body is the Proof of another Task.
    status, answer = await archive.put(construct, other, proof)
    assert status == 400 and "atp_metadata.task_id" in answer["error"]["message"]
    # Not a task id at all.
    status, answer = await archive.request("PUT", "/archive/proofs/..%2Fx", {}, proof)
    assert status == 400
    assert archive.stores["s3"].list_objects_v2(Bucket=BUCKET)["KeyCount"] == 0


async def test_a_system_stores_only_its_own_proofs(archive, construct, local_agent):
    task_id = new_task_id()
    # The agent uploads a Proof that names the Construct as its system.
    status, answer = await archive.put(local_agent, task_id, proof_bytes(construct, task_id))
    assert status == 403 and answer["error"]["code"] == "not_the_uploader"
    assert archive.stores["s3"].list_objects_v2(Bucket=BUCKET)["KeyCount"] == 0


async def test_a_body_that_is_no_proof_is_refused(archive, construct):
    for body in (b"not json", b"[1]", b'{"atp_metadata": 1}', "é".encode("latin-1")):
        task_id = new_task_id()
        status, answer = await archive.put(construct, task_id, body)
        assert status == 400 and answer["error"]["code"] == "bad_request", body


async def test_a_proof_without_its_context_or_with_another_is_refused(archive, construct):
    """Spec v0.3 §5.1, §5.5: a v0.3 Proof carries its context and context_hash; one of an
    earlier draft (no context) or whose context was changed could verify against no
    commit, and the archive does not keep it."""
    for change in ("no context", "changed context", "context in v0.2.1"):
        task_id = new_task_id()
        record = make_proof(construct, task_id).model_dump(mode="json")
        if change == "no context":
            del record["atp_metadata"]["context"]
            del record["cryptography"]["context_hash"]
        elif change == "changed context":
            record["atp_metadata"]["context"] = {
                "invoked_by": {"system_uri": construct.system_uri, "task_id": new_task_id()}
            }
        else:
            record["atp_metadata"]["spec_version"] = "0.2.1"
            del record["cryptography"]["classification_hash"]
        body = json.dumps(record).encode()
        status, answer = await archive.put(construct, task_id, body)
        assert status == 400 and "context" in answer["error"]["message"], (change, answer)
    assert archive.stores["s3"].list_objects_v2(Bucket=BUCKET)["KeyCount"] == 0
    # The Proof as built, with its context: kept.
    task_id = new_task_id()
    status, _ = await archive.put(construct, task_id, proof_bytes(construct, task_id))
    assert status in (200, 201)


async def test_a_system_of_another_organization_is_refused(
    archive, construct, challenger, exchange
):
    """Registered at the same Exchange, signed correctly, but not of this
    organization: its registered url is not this archive."""
    task_id = new_task_id()
    proof = proof_bytes(challenger, task_id)
    status, answer = await archive.put(challenger, task_id, proof)
    assert status == 403 and answer["error"]["code"] == "not_a_system_of_this_organization"
    # Another organization's archive is another url.
    other = await Participant(
        "theirs", "construct", url="https://other.hosted.test/archive"
    ).register()
    status, answer = await archive.put(other, task_id, proof_bytes(other, task_id))
    assert status == 403 and answer["error"]["code"] == "not_a_system_of_this_organization"
    # A system with no url (registered before v0.3 made it REQUIRED, spec §4.5).
    bare = await Participant("bare", "agent").register()
    exchange.systems[bare.system_id]["url"] = None
    status, _ = await archive.put(bare, task_id, proof_bytes(bare, task_id))
    assert status == 403
    assert archive.stores["s3"].list_objects_v2(Bucket=BUCKET)["KeyCount"] == 0


async def test_a_removed_construct_no_longer_uploads(archive, construct, exchange):
    exchange.systems[construct.system_id]["status"] = "deprecated"
    task_id = new_task_id()
    status, answer = await archive.put(construct, task_id, proof_bytes(construct, task_id))
    assert status == 403 and "deprecated" in answer["error"]["message"]


async def test_a_system_of_another_exchange_is_refused(archive, router, construct):
    router.mount("elsewhere.test", FakeExchange("https://elsewhere.test"))
    foreign = await Participant(
        "foreign", "construct", url=URL, base="https://elsewhere.test"
    ).register()
    task_id = new_task_id()
    status, answer = await archive.put(foreign, task_id, proof_bytes(foreign, task_id))
    assert status == 403 and answer["error"]["code"] == -32004


async def test_an_unregistered_system_is_refused(archive, construct):
    task_id = new_task_id()
    ghost = construct.did.rsplit(":", 1)[0] + ":nobody"
    status, answer = await archive.put(
        construct, task_id, proof_bytes(construct, task_id), iss=ghost
    )
    assert status == 403 and answer["error"]["code"] == -32003


async def test_exchange_unreachable_is_retryable(stores, router, clock, exchange, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    archive = Archive(make_service(stores, clock), stores, clock)

    async def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    router.mount("exchange.test", down)
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 503 and answer["error"]["code"] == -32005
    router.mount("exchange.test", exchange)
    assert (await archive.put(construct, task_id, proof))[0] == 201


async def test_a_failing_store_is_retryable(archive, construct, monkeypatch):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("S3 is down")

    with monkeypatch.context() as m:
        m.setattr(archive.service.objects, "put", fail)
        status, answer = await archive.put(construct, task_id, proof)
    assert status == 503 and answer["error"]["code"] == "unavailable"
    assert (await archive.put(construct, task_id, proof))[0] == 201


async def test_oversize_proof_is_refused_with_413(stores, router, clock, exchange, construct):
    service = ArchiveService(
        ArchiveSettings(url=URL, max_proof_bytes=2048),
        ExchangeReader(EXCHANGE, api_key=ARCHIVE_KEY),
        S3ObjectStore(BUCKET, client=stores["s3"]),
        DynamoKeyValueStore(TABLE, client=stores["dynamodb"], prefix="archive#"),
        clock=clock,
    )
    archive = Archive(service, stores, clock)
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id, text="x" * 4096)
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 413 and answer["error"]["code"] == "proof_too_large"
    assert "2048 bytes" in answer["error"]["message"]
    assert stores["s3"].list_objects_v2(Bucket=BUCKET)["KeyCount"] == 0
    small = proof_bytes(construct, task_id, text="x")
    assert (await archive.put(construct, task_id, small))[0] == 201


async def test_a_proof_that_outlives_the_retention_is_refused(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id, ttl=(RETENTION_DAYS + 1) * 86400)
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 422 and answer["error"]["code"] == "beyond_retention"
    within = proof_bytes(construct, task_id, ttl=(RETENTION_DAYS - 1) * 86400)
    assert (await archive.put(construct, task_id, within))[0] == 201


async def test_an_expired_proof_is_not_replaced(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    archive.clock.advance(TTL + 60)
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 409 and "expired" in answer["error"]["message"]


async def test_a_proof_already_expired_is_refused(archive, construct):
    """Nothing is stored for it: a retention date lies ahead."""
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    archive.clock.advance(TTL + 60)
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 409 and "expired" in answer["error"]["message"]
    assert archive.item(f"proof:{construct.system_id}:{task_id}") is None
    assert "Versions" not in archive.stores["s3"].list_object_versions(Bucket=BUCKET)


# Retention: the protection of a hosted Construct's Proofs (S3 Object Lock)
# ---------------------------------------------------------------------------


def _denied(call: Any, **kwargs: Any) -> None:
    with pytest.raises(ClientError) as e:
        call(**kwargs)
    assert e.value.response["Error"]["Code"] == "AccessDenied"


async def test_a_stored_proof_is_not_deleted_before_its_retention_date(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    s3, key = archive.stores["s3"], f"proofs/{construct.system_id}/{task_id}"
    version = archive.object(construct.system_id, task_id)["VersionId"]
    # Not the version, whoever asks and with whatever they pass: COMPLIANCE.
    _denied(s3.delete_object, Bucket=BUCKET, Key=key, VersionId=version)
    _denied(
        s3.delete_object, Bucket=BUCKET, Key=key, VersionId=version, BypassGovernanceRetention=True
    )
    assert s3.get_object(Bucket=BUCKET, Key=key, VersionId=version)["Body"].read() == proof
    # A delete without a version (which the archive's role cannot make) only lays a
    # delete marker over it: the stored version stays, locked.
    s3.delete_object(Bucket=BUCKET, Key=key)
    assert s3.get_object(Bucket=BUCKET, Key=key, VersionId=version)["Body"].read() == proof
    _denied(s3.delete_object, Bucket=BUCKET, Key=key, VersionId=version)


def administrator() -> Any:
    """Another principal of the account, one that may delete: the archive's role
    cannot."""
    return boto3.client("s3", region_name=REGION)


def _reads(archive: Archive) -> list[dict[str, Any]]:
    """The parameters of every GetObject the archive makes from here on."""
    reads: list[dict[str, Any]] = []
    archive.stores["s3"].meta.events.register(
        "before-parameter-build.s3.GetObject", lambda params, **kw: reads.append(dict(params))
    )
    return reads


async def test_a_delete_marker_does_not_hide_a_proof_from_a_challenge(
    archive, construct, challenger
):
    """An administrator's delete without a version id leaves the locked version and
    lays a delete marker over it. The archive recorded the version it wrote and reads
    by it: the Challenge is answered, and uploads are answered as before."""
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    other = proof_bytes(construct, task_id, text="something else")
    assert (await archive.put(construct, task_id, proof))[0] == 201
    s3, key = archive.stores["s3"], f"proofs/{construct.system_id}/{task_id}"
    version = archive.object(construct.system_id, task_id)["VersionId"]
    record = json.loads(archive.item(f"proof:{construct.system_id}:{task_id}")["value"]["S"])
    assert record["version"] == version

    assert administrator().delete_object(Bucket=BUCKET, Key=key)["DeleteMarker"] is True
    with pytest.raises(s3.exceptions.NoSuchKey):
        s3.get_object(Bucket=BUCKET, Key=key)
    reads = _reads(archive)

    answer = await archive.service.handle(
        HttpRequest(
            "POST", "/archive", {}, challenge(challenger, construct.did, task_id, archive.clock)
        )
    )
    assert answer.status == 200
    assert answer.body == b'{"jsonrpc":"2.0","result":' + proof + b',"id":7}'
    assert reads == [{"Bucket": BUCKET, "Key": key, "VersionId": version}]

    # Uploads are answered from the record: the same bytes 200, other bytes 409, and
    # no second version is written over the marker.
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 200 and answer["created"] is False
    status, answer = await archive.put(construct, task_id, other)
    assert status == 409 and answer["error"]["code"] == "conflict"
    listed = s3.list_object_versions(Bucket=BUCKET, Prefix=key)
    assert [v["VersionId"] for v in listed["Versions"]] == [version]
    assert len(listed["DeleteMarkers"]) == 1


async def test_a_retried_upload_records_the_version_it_found(archive, construct, challenger):
    """The object was written and the instance stopped before recording it: the retry
    records the version whose bytes it compared, and a delete marker laid afterwards
    hides nothing."""
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    key = f"proofs/{construct.system_id}/{task_id}"
    version = archive.service.objects.put(
        key, proof, retain_until=datetime.now(UTC) + timedelta(days=1)
    )
    assert version
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 200 and answer["created"] is False
    record = json.loads(archive.item(f"proof:{construct.system_id}:{task_id}")["value"]["S"])
    assert record["version"] == version
    administrator().delete_object(Bucket=BUCKET, Key=key)
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["result"] == json.loads(proof)


async def test_a_proof_recorded_without_a_version_is_read_by_key(archive, construct, challenger):
    """A record written before versions were recorded: a plain GetObject, as before."""
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    other = proof_bytes(construct, task_id, text="something else")
    key = f"proofs/{construct.system_id}/{task_id}"
    expires_at = archive.clock() + TTL
    archive.service.objects.put(key, proof, retain_until=datetime.fromtimestamp(expires_at, tz=UTC))
    archive.service.kv.put(
        f"proof:{construct.system_id}:{task_id}",
        {"key": key, "expires_at": expires_at, "sha256": hashlib.sha256(proof).hexdigest()},
        expect=None,
    )
    reads = _reads(archive)
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["result"] == json.loads(proof)
    assert reads == [{"Bucket": BUCKET, "Key": key}]
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 200 and answer["created"] is False
    assert (await archive.put(construct, task_id, other))[0] == 409


async def test_a_stored_proof_is_not_overwritten_before_its_retention_date(
    archive, construct, challenger
):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    other = proof_bytes(construct, task_id, text="something else")
    assert (await archive.put(construct, task_id, proof))[0] == 201
    s3, key = archive.stores["s3"], f"proofs/{construct.system_id}/{task_id}"
    version = archive.object(construct.system_id, task_id)["VersionId"]
    # Through the archive: the same bytes are stored already, other bytes conflict.
    status, answer = await archive.put(construct, task_id, proof)
    assert status == 200 and answer["created"] is False
    status, answer = await archive.put(construct, task_id, other)
    assert status == 409 and answer["error"]["code"] == "conflict"
    # Through the object store, as the archive's role would: written once.
    with pytest.raises(ConditionFailedError):
        archive.service.objects.put(key, other, retain_until=datetime.now(UTC) + timedelta(days=1))
    # One version, the one uploaded, and a Challenge is answered with its bytes.
    versions = s3.list_object_versions(Bucket=BUCKET, Prefix=key)["Versions"]
    assert [v["VersionId"] for v in versions] == [version]
    answer = await archive.service.handle(
        HttpRequest(
            "POST", "/archive", {}, challenge(challenger, construct.did, task_id, archive.clock)
        )
    )
    assert answer.body == b'{"jsonrpc":"2.0","result":' + proof + b',"id":7}'
    # A put without If-None-Match (refused by the bucket policy, which no test double
    # applies) could only add a version: the uploaded one is kept, locked.
    s3.put_object(Bucket=BUCKET, Key=key, Body=other)
    assert s3.get_object(Bucket=BUCKET, Key=key, VersionId=version)["Body"].read() == proof
    _denied(s3.delete_object, Bucket=BUCKET, Key=key, VersionId=version)


async def test_a_proof_without_an_expiry_is_kept_for_the_whole_retention(archive, construct):
    task_id = new_task_id()
    record = make_proof(construct, task_id).model_dump(mode="json")
    del record["storage"]["expires_at"]
    proof = json.dumps(record).encode()
    status, _ = await archive.put(construct, task_id, proof)
    assert status == 201
    stored = archive.object(construct.system_id, task_id)
    assert stored["ObjectLockMode"] == "COMPLIANCE"
    kept = stored["ObjectLockRetainUntilDate"].timestamp() - archive.clock()
    assert abs(kept - RETENTION_DAYS * 86400) < 1


async def test_paths_methods_and_hosts(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, archive.clock)
    path = httpx.URL(url).path
    # Never on the lenient address, nor on any other hostname.
    for host in (LENIENT_HOST, "other.hosted.test"):
        assert (await archive.request("PUT", path, headers, proof, host=host))[0] == 404
        assert (await archive.request("POST", "/archive", {}, b"{}", host=host))[0] == 404
    assert (await archive.request("POST", path, headers, proof))[0] == 405
    assert (await archive.request("GET", "/archive"))[0] == 405
    assert (await archive.request("PUT", "/archive/proofs/a/b", headers, proof))[0] == 404
    assert (await archive.request("PUT", "/archived", headers, proof))[0] == 404
    assert (await archive.request("PUT", "/gateway/proofs/" + task_id, headers, proof))[0] == 404
    assert (await archive.request("PUT", path, headers, proof))[0] == 201


# ---------------------------------------------------------------------------
# Challenges
# ---------------------------------------------------------------------------


async def test_challenge_returns_the_stored_bytes(archive, construct, challenger):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    response = await archive.service.handle(
        HttpRequest(
            "POST", "/archive", {}, challenge(challenger, construct.did, task_id, archive.clock)
        )
    )
    assert response.status == 200
    # The result is the stored bytes, not a re-serialization of them.
    assert response.body == b'{"jsonrpc":"2.0","result":' + proof + b',"id":7}'
    assert json.loads(response.body)["result"] == json.loads(proof)


async def test_challenge_by_the_sdk_client_verifies_against_the_commit(
    archive, construct, local_agent, challenger
):
    """Store, then commit, then a Challenge at the registered url (the archive)."""
    for who in (construct, local_agent):
        task_id = new_task_id()
        proof = make_proof(who, task_id)
        raw = proof.model_dump_json().encode()
        await HttpProofArchive(URL, DID, client=who.client, signer=who.key).put(task_id, raw)
        await who.client.create_commit(who.system_id, task_id, proof.to_sketch())
        registered = await challenger.client.get_system(who.system_id)
        assert registered.url == URL
        answered, verified, message = await challenger.client.challenge(
            registered.url, task_id, target_system_id=who.system_id
        )
        assert verified, message
        assert answered.task_id == task_id


async def test_unknown_task_is_not_found(archive, construct, challenger):
    answer = await archive.challenge(challenger, construct.did, new_task_id())
    assert answer["error"]["code"] == -32001
    assert answer["id"] == 7
    # A Proof of another system under the same task id is not this system's.
    task_id = new_task_id()
    assert (await archive.put(construct, task_id, proof_bytes(construct, task_id)))[0] == 201
    other = await Participant("second", "construct", url=URL).register()
    answer = await archive.challenge(challenger, other.did, task_id)
    assert answer["error"]["code"] == -32001


async def test_expired_proof_is_told_from_unknown_by_the_archives_record(
    archive, construct, challenger
):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    archive.clock.advance(TTL - 60)
    assert "result" in await archive.challenge(challenger, construct.did, task_id)
    archive.clock.advance(120)
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32002
    # Also once the bucket's lifecycle removed the object: the record answers.
    archive.stores["s3"].delete_object(Bucket=BUCKET, Key=f"proofs/{construct.system_id}/{task_id}")
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32002
    assert (await archive.challenge(challenger, construct.did, new_task_id()))["error"][
        "code"
    ] == -32001


async def test_expired_proof_is_told_from_unknown_by_the_commit(
    archive, construct, challenger, exchange
):
    """Past the record's own lifetime, the commit at the Exchange answers: the sketch's
    timestamp plus the system's registered proof_ttl_seconds."""
    task_id = new_task_id()
    proof = make_proof(construct, task_id)
    await construct.client.create_commit(construct.system_id, task_id, proof.to_sketch())
    assert exchange.systems[construct.system_id]["proof_ttl_seconds"] == TTL
    # Committed and within its retention, but never uploaded: not found.
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32001
    archive.clock.advance(TTL + 60)
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32002
    answer = await archive.challenge(challenger, construct.did, new_task_id())
    assert answer["error"]["code"] == -32001
    # A system that does not use this archive is not answered for from its commits.
    task_id = new_task_id()
    await challenger.client.create_commit(
        challenger.system_id, task_id, make_proof(challenger, task_id).to_sketch()
    )
    answer = await archive.challenge(construct, challenger.did, task_id)
    assert answer["error"]["code"] == -32001


async def test_an_exchange_that_keeps_commits_private_reads_as_not_found(
    stores, router, clock, exchange, construct, challenger
):
    task_id = new_task_id()
    await construct.client.create_commit(
        construct.system_id, task_id, make_proof(construct, task_id).to_sketch()
    )

    async def private_commits(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/commit"):
            return httpx.Response(401, json={"error": "unauthorized"})
        return await exchange(request)

    router.mount("exchange.test", private_commits)
    archive = Archive(make_service(stores, clock), stores, clock)
    clock.advance(TTL + 60)
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32001


async def test_the_archive_reads_with_its_own_credential(archive, router, construct, challenger):
    """Spec v0.3 §4.6: every read of the Exchange carries the archive's API key, and the
    archive holds no signing key."""
    task_id = new_task_id()
    assert (await archive.put(construct, task_id, proof_bytes(construct, task_id)))[0] == 201
    await archive.challenge(challenger, construct.did, task_id)
    await archive.challenge(challenger, construct.did, new_task_id())
    sent = [r for r in router.requests if r.url.host == "exchange.test" and r.method == "GET"]
    assert sent and all(r.headers["authorization"] == f"Bearer {ARCHIVE_KEY}" for r in sent)
    assert archive.service.exchange.signing_key is None
    assert ARCHIVE_KEY not in repr(archive.service.exchange)


async def test_without_a_credential_nothing_is_verified_or_stored(
    stores, router, clock, exchange, construct, challenger
):
    """An archive without an Exchange credential, at an Exchange that requires one for
    these reads (as the AIquilibria Exchange does), refuses every upload and Challenge
    (503, -32005): it never stores or answers what it cannot verify. Its reads carry no
    credential, and the Exchange refuses them."""
    assert PublicExchange is ExchangeReader  # the former name
    service = ArchiveService(
        ArchiveSettings(url=URL, retention_seconds=RETENTION_DAYS * 86400),
        ExchangeReader(EXCHANGE),
        S3ObjectStore(BUCKET, client=stores["s3"], kms_key_id=KMS_KEY),
        DynamoKeyValueStore(TABLE, client=stores["dynamodb"], clock=clock, prefix="archive#"),
        clock=clock,
    )
    archive = Archive(service, stores, clock)
    router.mount(HOST, archive)
    before = len(router.requests)
    task_id = new_task_id()
    status, answer = await archive.put(construct, task_id, proof_bytes(construct, task_id))
    assert status == 503 and answer["error"]["code"] == -32005
    assert "credential" in answer["error"]["message"]
    assert stores["s3"].list_objects_v2(Bucket=BUCKET)["KeyCount"] == 0
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32005
    assert "cannot read" in answer["error"]["data"]["reason"]
    sent = [r for r in router.requests[before:] if r.url.host == "exchange.test"]
    assert sent and not [r for r in sent if "authorization" in r.headers]
    assert exchange.unauthorized


async def test_without_a_credential_an_open_exchange_is_read(
    stores, router, clock, exchange, construct, challenger
):
    """Whether an Exchange requires its credential for key histories and system records
    is its choice (spec §4.6, an Exchange MAY): at one that serves them openly, an
    archive without a credential verifies, stores, and answers."""
    exchange.open_reads = True
    service = ArchiveService(
        ArchiveSettings(url=URL, retention_seconds=RETENTION_DAYS * 86400),
        ExchangeReader(EXCHANGE),
        S3ObjectStore(BUCKET, client=stores["s3"], kms_key_id=KMS_KEY),
        DynamoKeyValueStore(TABLE, client=stores["dynamodb"], clock=clock, prefix="archive#"),
        clock=clock,
    )
    archive = Archive(service, stores, clock)
    router.mount(HOST, archive)
    before = len(router.requests)
    task_id = new_task_id()
    status, _ = await archive.put(construct, task_id, proof_bytes(construct, task_id))
    assert status == 201
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert "result" in answer
    sent = [r for r in router.requests[before:] if r.url.host == "exchange.test"]
    assert sent and not [r for r in sent if "authorization" in r.headers]
    assert not exchange.unauthorized


async def test_a_refused_credential_is_not_an_outage(archive, exchange, construct, challenger):
    """A key the Exchange refuses (401) refuses the upload and the Challenge, saying so."""
    exchange.api_keys = {"some-other-key"}
    task_id = new_task_id()
    status, answer = await archive.put(construct, task_id, proof_bytes(construct, task_id))
    assert status == 503 and answer["error"]["code"] == -32005
    assert "refused" in answer["error"]["message"] or "credential" in answer["error"]["message"]
    answer = await archive.challenge(challenger, construct.did, task_id)
    assert answer["error"]["code"] == -32005
    assert exchange.unauthorized


async def test_unsigned_challenge_is_denied(archive, construct):
    body = json.dumps(
        {"jsonrpc": "2.0", "method": "atp.challenge", "params": {"task_id": new_task_id()}, "id": 1}
    ).encode()
    status, answer = await archive.request("POST", "/archive", {}, body)
    assert status == 200 and answer["error"]["code"] == -32003


async def test_challenger_must_be_registered_and_its_signature_valid(
    archive, router, construct, challenger
):
    task_id = new_task_id()
    assert (await archive.put(construct, task_id, proof_bytes(construct, task_id)))[0] == 201
    # Signed with a key that is not the challenger's.
    answer = await archive.challenge(challenger, construct.did, task_id, key=construct.key)
    assert answer["error"]["code"] == -32006
    # A challenger of an Exchange the archive does not recognize.
    router.mount("elsewhere.test", FakeExchange("https://elsewhere.test"))
    foreign = await Participant("foreign", "agent", base="https://elsewhere.test").register()
    answer = await archive.challenge(foreign, construct.did, task_id)
    assert answer["error"]["code"] == -32004
    # Recognized, but the archive holds no credential for that Exchange (spec v0.3
    # §4.6, §16): its keys cannot be read, so the Challenge cannot be verified and is
    # refused, without a request to that Exchange.
    recognizing = Archive(
        make_service(
            archive.stores, archive.clock, recognized_exchanges=["https://elsewhere.test"]
        ),
        archive.stores,
        archive.clock,
    )
    before = len(router.requests)
    answer = await recognizing.challenge(foreign, construct.did, task_id)
    assert answer["error"]["code"] == -32004
    assert "credential" in answer["error"]["data"]["reason"]
    assert not [r for r in router.requests[before:] if r.url.host == "elsewhere.test"]


async def test_challenge_policy_may_bar_a_challenger(stores, router, clock, exchange, construct):
    seen: list[tuple[str, str]] = []

    def policy(system: Any, identity: dict[str, Any]) -> bool:
        seen.append((system.name, identity["did"]))
        return system.name != "barred"

    archive = Archive(make_service(stores, clock, policy=policy), stores, clock)
    task_id = new_task_id()
    assert (await archive.put(construct, task_id, proof_bytes(construct, task_id)))[0] == 201
    barred = await Participant("barred", "agent").register()
    welcome = await Participant("welcome", "agent").register()
    answer = await archive.challenge(barred, construct.did, task_id)
    assert answer["error"]["code"] == -32003
    assert "result" in await archive.challenge(welcome, construct.did, task_id)
    assert seen == [("barred", barred.did), ("welcome", welcome.did)]


async def test_replayed_challenge_is_refused(archive, construct, challenger):
    task_id = new_task_id()
    assert (await archive.put(construct, task_id, proof_bytes(construct, task_id)))[0] == 201
    body = challenge(challenger, construct.did, task_id, archive.clock)
    status, answer = await archive.request("POST", "/archive", {}, body)
    assert "result" in answer
    status, answer = await archive.request("POST", "/archive", {}, body)
    assert answer["error"]["code"] == -32006


async def test_challenge_names_its_target_in_the_signed_request(archive, construct, challenger):
    """One address for every system: the invocation's aud and sub choose the Proofs."""
    task_id = new_task_id()
    assert (await archive.put(construct, task_id, proof_bytes(construct, task_id)))[0] == 201
    # Addressed to the archive itself: it has no Proofs of its own.
    answer = await archive.challenge(challenger, DID, task_id)
    assert answer["error"]["code"] == -32001
    # Addressed to something that is no system of the organization's Exchange.
    answer = await archive.challenge(challenger, "did:web:elsewhere.test:systems:abc", task_id)
    assert answer["error"]["code"] == -32006
    # The task_id of the params must be the one signed.
    body = json.loads(challenge(challenger, construct.did, task_id, archive.clock))
    body["params"]["task_id"] = new_task_id()
    _, answer = await archive.request("POST", "/archive", {}, json.dumps(body).encode())
    assert answer["error"]["code"] == -32006


async def test_malformed_challenges(archive):
    status, answer = await archive.request("POST", "/archive", {}, b"{not json")
    assert status == 200 and answer["error"]["code"] == -32700
    _, answer = await archive.request(
        "POST", "/archive/", {}, b'{"jsonrpc":"2.0","method":"tools/list","id":3}'
    )
    assert answer["error"]["code"] == -32601 and answer["id"] == 3
    status, answer = await archive.request("POST", "/archive", {}, b" " * (65 * 1024))
    assert status == 413
    response = await archive.service.handle(
        HttpRequest("POST", "/archive", {}, b'{"jsonrpc":"2.0","method":"atp.challenge"}', HOST)
    )
    assert response.status == 204  # a notification gets no answer


async def test_did_document(archive):
    assert archive_did(URL) == DID == archive.service.settings.did
    response = await archive.service.handle(HttpRequest("GET", "/archive/did.json", {}, b"", HOST))
    assert response.status == 200
    assert response.headers["content-type"] == "application/did+json"
    document = json.loads(response.body)
    assert document["id"] == DID
    assert "verificationMethod" not in document  # the archive holds no key
    assert {s["type"]: s["serviceEndpoint"] for s in document["service"]} == {
        "ATPChallenge": URL,
        "ATPProofArchive": URL + "/proofs",
    }


# ---------------------------------------------------------------------------
# AWS binding
# ---------------------------------------------------------------------------


def test_the_function_locks_what_it_stores(stores):
    """The object store the function builds: written once, COMPLIANCE, with the key."""
    objects = archive_aws.service_from_env(ENV, clients=stores).objects
    assert isinstance(objects, S3ObjectStore) and objects.mode == "COMPLIANCE"
    until = (datetime.now(UTC) + timedelta(days=1)).replace(microsecond=0)
    objects.put("proofs/a/b", b"one", retain_until=until)
    with pytest.raises(ConditionFailedError):
        objects.put("proofs/a/b", b"two", retain_until=until)
    assert objects.get("proofs/a/b") == b"one"
    head = stores["s3"].head_object(Bucket=BUCKET, Key="proofs/a/b")
    assert head["ObjectLockMode"] == "COMPLIANCE" and head["ObjectLockRetainUntilDate"] == until
    assert head["SSEKMSKeyId"] == KMS_KEY


ENV = {
    "ATP_EXCHANGE_URL": EXCHANGE,
    "ATP_API_KEY": ARCHIVE_KEY,
    "ATP_ARCHIVE_URL": URL,
    "ATP_TABLE": TABLE,
    "ATP_BUCKET": BUCKET,
    "ATP_ARCHIVE_KMS_KEY_ID": KMS_KEY,
    "ATP_ARCHIVE_RETENTION_DAYS": "31",
}


def proxy_event(method: str, path: str, headers: dict[str, str], body: bytes, host: str = HOST):
    """API Gateway's Lambda proxy event (payload 1.0), binary media types ``*/*``."""
    return {
        "httpMethod": method,
        "path": path,
        "headers": headers,
        "multiValueHeaders": {k: [v] for k, v in headers.items()},
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
        "requestContext": {"domainName": host, "stage": "live"},
    }


async def test_function_reads_its_api_key_from_parameter_store(
    stores, router, exchange, construct, monkeypatch, caplog
):
    """The hosted archive's Exchange credential is the SecureString the Exchange writes
    at /atp/archive/exchange-api-key (ATP_API_KEY_PARAMETER). Before it exists the
    archive refuses what it cannot verify, and is built again at the next invocation;
    the key is never logged."""
    ssm = boto3.client("ssm", region_name=REGION)
    clients = {**stores, "ssm": ssm}
    name = "/atp/archive/exchange-api-key"
    env = {k: v for k, v in ENV.items() if k != "ATP_API_KEY"} | {"ATP_API_KEY_PARAMETER": name}
    service = archive_aws.service_from_env(env, clients=clients)
    assert not service.exchange.has_credential
    clock = Clock()
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, clock)
    answer = await archive_aws.handle_event(
        proxy_event("PUT", httpx.URL(url).path, headers, proof), service
    )
    assert answer["statusCode"] == 503
    ssm.put_parameter(Name=name, Value="hosted-archive-key", Type="SecureString")
    service = archive_aws.service_from_env(env, clients=clients)
    assert service.exchange.has_credential
    answer = await archive_aws.handle_event(
        proxy_event("PUT", httpx.URL(url).path, headers, proof), service
    )
    assert answer["statusCode"] == 201
    sent = [r for r in router.requests if r.url.host == "exchange.test" and r.method == "GET"]
    assert sent[-1].headers["authorization"] == "Bearer hosted-archive-key"
    assert "hosted-archive-key" not in caplog.text

    # The instance's archive is built again while it has no credential.
    built: list[bool] = []

    def from_env(*args: Any, **kwargs: Any) -> ArchiveService:
        built.append(True)
        return make_service(stores, Clock()) if len(built) > 1 else service_without_key()

    def service_without_key() -> ArchiveService:
        return ArchiveService(
            ArchiveSettings(url=URL),
            ExchangeReader(EXCHANGE),
            S3ObjectStore(BUCKET, client=stores["s3"]),
            DynamoKeyValueStore(TABLE, client=stores["dynamodb"], prefix="archive#"),
        )

    monkeypatch.setattr(archive_aws, "service_from_env", from_env)
    monkeypatch.setattr(archive_aws, "_service", None)
    assert not archive_aws._instance().exchange.has_credential
    assert archive_aws._instance().exchange.has_credential
    first = archive_aws._instance()
    assert archive_aws._instance() is first and len(built) == 2


async def test_function_reads_a_rotated_key_without_redeployment(
    stores, router, exchange, construct, local_agent, monkeypatch, caplog
):
    """The Exchange rotates the archive's key by writing the parameter, then revoking
    the previous key. A warm instance still holds the previous key; the first read the
    Exchange refuses makes it read the parameter again and answer the same invocation
    with the new key, without waiting for ATP_PARAMETER_CACHE_SECONDS or a redeployment.
    Neither key is logged."""
    ssm = boto3.client("ssm", region_name=REGION)
    name = "/atp/archive/exchange-api-key"
    env = {k: v for k, v in ENV.items() if k != "ATP_API_KEY"} | {
        "ATP_API_KEY_PARAMETER": name,
        "ATP_PARAMETER_CACHE_SECONDS": "3600",
    }
    monkeypatch.delenv("ATP_API_KEY", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(archive_aws, "_service", None)
    ssm.put_parameter(Name=name, Value="archive-key-1", Type="SecureString")
    exchange.api_keys = {"archive-key-1"}
    clock = Clock()

    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, clock)
    answer = await archive_aws._answer(proxy_event("PUT", httpx.URL(url).path, headers, proof))
    assert answer["statusCode"] == 201
    first = archive_aws._service

    # Rotation: the parameter first, then the previous key is refused.
    ssm.put_parameter(Name=name, Value="archive-key-2", Type="SecureString", Overwrite=True)
    exchange.api_keys = {"archive-key-2"}
    before = len(router.requests)
    task_id = new_task_id()
    proof = proof_bytes(local_agent, task_id)  # another uploader: its keys are read now
    url, headers = upload(local_agent, task_id, proof, clock)
    answer = await archive_aws._answer(proxy_event("PUT", httpx.URL(url).path, headers, proof))
    assert answer["statusCode"] == 201
    assert archive_aws._service is not first and first.exchange.refused
    sent = [r for r in router.requests[before:] if r.url.host == "exchange.test"]
    assert sent[0].headers["authorization"] == "Bearer archive-key-1"
    assert sent[-1].headers["authorization"] == "Bearer archive-key-2"
    assert "archive-key-1" not in caplog.text and "archive-key-2" not in caplog.text

    # A key that is revoked and not replaced is refused once more, and stays so.
    exchange.api_keys = set()
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, clock)
    monkeypatch.setattr(archive_aws, "_service", None)
    answer = await archive_aws._answer(proxy_event("PUT", httpx.URL(url).path, headers, proof))
    assert answer["statusCode"] == 503


async def test_function_from_its_environment(stores, router, exchange, construct, challenger):
    service = archive_aws.service_from_env(ENV, clients=stores)
    assert service.settings.did == DID
    assert service.settings.retention_seconds == 31 * 86400
    assert service.exchange.config.exchange_url == EXCHANGE
    clock = Clock()
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, clock)
    answer = await archive_aws.handle_event(
        proxy_event("PUT", httpx.URL(url).path, headers, proof), service
    )
    assert answer["statusCode"] == 201 and answer["isBase64Encoded"] is True
    assert json.loads(base64.b64decode(answer["body"]))["created"] is True
    item = stores["dynamodb"].get_item(
        TableName=TABLE, Key={"pk": {"S": f"archive#proof:{construct.system_id}:{task_id}"}}
    )
    assert "Item" in item
    # Every key the function writes is under archive#, which its role is confined to.
    keys = [i["pk"]["S"] for i in stores["dynamodb"].scan(TableName=TABLE)["Items"]]
    assert len(keys) == 2 and all(k.startswith("archive#") for k in keys)
    answer = await archive_aws.handle_event(
        proxy_event("POST", "/archive", {}, challenge(challenger, construct.did, task_id, clock)),
        service,
    )
    assert answer["statusCode"] == 200
    assert base64.b64decode(answer["body"]) == b'{"jsonrpc":"2.0","result":' + proof + b',"id":7}'
    # The lenient domain reaches nothing.
    answer = await archive_aws.handle_event(
        proxy_event("PUT", httpx.URL(url).path, headers, proof, host=LENIENT_HOST), service
    )
    assert answer["statusCode"] == 404
    with pytest.raises(ValueError):
        await archive_aws.handle_event({"atp_construct": "register"}, service)


class FakeRuntimeApi:
    def __init__(self, events: list[Any]):
        self.events = events
        self.responses: list[tuple[str, Any]] = []
        self.errors: list[tuple[str, BaseException]] = []

    async def next(self) -> Invocation:
        return Invocation(f"r{len(self.events)}", self.events.pop(0), None)

    async def respond(self, request_id: str, body: bytes) -> None:
        self.responses.append((request_id, json.loads(body)))

    async def error(self, request_id: str, error: BaseException) -> None:
        self.errors.append((request_id, error))


async def test_runtime_loop_answers_each_invocation_whole(stores, router, exchange, construct):
    service = archive_aws.service_from_env(ENV, clients=stores)
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    url, headers = upload(construct, task_id, proof, Clock())
    api = FakeRuntimeApi(
        [
            proxy_event("PUT", httpx.URL(url).path, headers, proof),
            {"atp_construct": "run_task"},
            proxy_event("GET", "/archive/did.json", {}, b""),
        ]
    )
    await archive_aws.run(api, service=service, invocations=3)  # type: ignore[arg-type]
    assert [r[1]["statusCode"] for r in api.responses] == [201, 200]
    assert len(api.errors) == 1 and isinstance(api.errors[0][1], ValueError)


async def test_concurrent_uploads_of_one_task(archive, construct):
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id)
    other = proof_bytes(construct, task_id, text="something else")
    results = await asyncio.gather(
        archive.put(construct, task_id, proof),
        archive.put(construct, task_id, proof),
        archive.put(construct, task_id, other),
    )
    assert sorted(r[0] for r in results) == [200, 201, 409]


# ---------------------------------------------------------------------------
# Evidence restarts retention (spec v0.3 §5.1)
# ---------------------------------------------------------------------------

EVIDENCE_TTL = 30
CRM = "/crm/contacts/read"
CRM_POLICY = [["==", ".region", "EU"], ["<=", ".limit", 100]]


@pytest.fixture(params=["local", "aws"])
def any_archive(request, router, exchange, clock, tmp_path) -> Archive:
    """The archive on a directory and SQLite (``archive_local``), and on S3 and DynamoDB."""
    if request.param == "local":
        from atp.construct.archive_local import DirectoryObjectStore
        from atp.construct.local import SQLiteKeyValueStore

        service = ArchiveService(
            ArchiveSettings(url=URL, retention_seconds=RETENTION_DAYS * 86400),
            ExchangeReader(EXCHANGE, api_key=ARCHIVE_KEY),
            DirectoryObjectStore(tmp_path / "archive", clock=clock),
            SQLiteKeyValueStore(tmp_path / "archive.db", clock=clock),
            clock=clock,
        )
        archive = Archive(service, {"kind": "local", "root": tmp_path / "archive"}, clock)
    else:
        stores = request.getfixturevalue("stores")
        archive = Archive(make_service(stores, clock), {**stores, "kind": "aws"}, clock)
    router.mount(HOST, archive)
    return archive


def stored_object(archive: Archive, system_id: str, task_id: str) -> bytes:
    if archive.stores["kind"] == "local":
        return (archive.stores["root"] / "proofs" / system_id / task_id).read_bytes()
    return archive.stored(system_id, task_id)


def object_lock(archive: Archive, system_id: str, task_id: str) -> float:
    """When the object store's lock on the stored Proof ends (seconds)."""
    if archive.stores["kind"] == "local":
        path = archive.stores["root"] / "proofs" / system_id / (task_id + ".retention")
        return float(json.loads(path.read_text())["retain_until"])
    version = archive.object(system_id, task_id)["VersionId"]
    # The lock of the version written (moto answers GetObjectRetention with 500).
    head = archive.stores["s3"].head_object(
        Bucket=BUCKET, Key=f"proofs/{system_id}/{task_id}", VersionId=version
    )
    assert head["ObjectLockMode"] == "COMPLIANCE"
    return float(head["ObjectLockRetainUntilDate"].timestamp())


def retention_put(
    who: Participant, task_id: str, until: float, clock: Clock, **changes: Any
) -> tuple[str, dict[str, str], bytes]:
    """The request of ``HttpProofArchive.retain``, as it signs it."""
    from atp.construct.archive import ARCHIVE_RETAIN_COMMAND

    text = datetime.fromtimestamp(until, tz=UTC).isoformat().replace("+00:00", "Z")
    body = json.dumps({"retain_until": text}).encode()
    url, headers = upload(
        who, task_id, body, clock, cmd=changes.pop("cmd", ARCHIVE_RETAIN_COMMAND), **changes
    )
    return url + "/retention", headers, body


async def evidence_construct(router, services, clock, tmp_path, **settings: Any):
    """A local Construct whose Proofs, kept EVIDENCE_TTL seconds, go to the archive."""
    from atp.construct import Construct, ConstructApp, Settings
    from atp.construct.local import (
        FileObjectStore,
        LocalScheduler,
        SQLiteKeyValueStore,
        StaticSecrets,
    )
    from atp.core.client import ATPClient
    from atp.core.config import ATPConfig
    from atp.core.keys import SigningKey

    from .conftest import CRM_TOKEN, make_routes

    key = SigningKey.generate()
    client = ATPClient(
        ATPConfig(
            api_key="test-key",
            exchange_url=EXCHANGE,
            signing_key=key,
            proof_ttl_seconds=EVIDENCE_TTL,
        )
    )
    scheduler = LocalScheduler(auto=False, clock=clock)
    construct = Construct(
        client=client,
        signer=key,
        kv=SQLiteKeyValueStore(tmp_path / "construct.db", clock=clock),
        objects=FileObjectStore(tmp_path / "construct-objects", clock=clock),
        secrets=StaticSecrets({"crm": CRM_TOKEN}),
        scheduler=scheduler,
        routes=make_routes(services),
        settings=Settings(hold_seconds=0.2, retry_initial=0.02, **settings),
        clock=clock,
        archive=HttpProofArchive(URL, DID, client=client, signer=key),
    )
    await construct.start("laptop-construct", url=URL)
    return construct, ConstructApp(construct), scheduler


async def test_an_omission_finding_at_the_end_of_the_window_restarts_its_evidence_retention(
    any_archive, router, services, exchange, clock, tmp_path, challenger
):
    """Spec v0.3 §5.1, §9.5: the caller's and the Construct's retention are 30 seconds,
    and the caller never commits. The omission finding becomes due when the caller's
    window ends, the moment the call's Proof (its evidence) would expire, and is filed
    then; the archive answers a Challenge for that Proof until one full window after the
    finding's recorded_at, and -32002 only after. The stored bytes are not rewritten."""
    from atp.construct import AgentTarget, Grant, HttpRequest
    from atp.core.assessment_signature import evidence_hash

    exchange.clock = clock
    agent = Participant("agent", "agent", url="https://agent.test/challenge")
    agent.config.proof_ttl_seconds = EVIDENCE_TTL
    await agent.register()
    assert exchange.systems[agent.system_id]["proof_ttl_seconds"] == EVIDENCE_TTL
    construct, app, scheduler = await evidence_construct(router, services, clock, tmp_path)

    opened = await construct.open_task(
        AgentTarget(did=agent.did, url="https://agent.test/"),
        {"q": "find EU contacts"},
        [Grant(CRM, pol=CRM_POLICY)],
        deadline=datetime.fromtimestamp(clock() + 10, tz=UTC),
    )
    never = new_task_id()  # the caller's Task: never committed
    headers, body = agent.signed_http(
        construct.did,
        opened.delegations,
        CRM,
        {"region": "EU", "limit": 10},
        never,
        now=int(clock()),
    )
    response = await app.handle(HttpRequest("POST", "/", headers, body))
    assert response.status == 200
    use = json.loads(response.body)["atp_metadata"]["responder_task_id"]
    closed = await construct.close_task(opened.task_id, None, error={"code": "e", "message": "m"})
    assert closed.omissions.pending == [never]

    system_id = construct.client.system_id
    before = stored_object(any_archive, system_id, use)
    expires_at = datetime.fromisoformat(json.loads(before)["storage"]["expires_at"]).timestamp()
    used_at = construct.task_record(opened.task_id)["uses"][0]["used_at"]
    assert used_at <= expires_at <= used_at + EVIDENCE_TTL + 5
    assert object_lock(any_archive, system_id, use) == pytest.approx(expires_at, abs=1)

    # The end of the caller's window: the finding is due, and filed.
    clock.advance(used_at + EVIDENCE_TTL - clock())
    while exchange.assessments == []:
        assert await scheduler.run_due() == 1
    [finding] = exchange.assessments
    assert (finding["assessed_task_id"], finding["assessor_task_id"]) == (never, use)
    recorded_at = datetime.fromisoformat(finding["recorded_at"].replace("Z", "+00:00"))
    recorded = recorded_at.timestamp()
    assert recorded == pytest.approx(used_at + EVIDENCE_TTL, abs=1)

    # The stored Proof is unchanged, and so its evidence_hash stays valid.
    after = stored_object(any_archive, system_id, use)
    assert after == before
    assert finding["evidence_hash"] == evidence_hash(json.loads(before))
    assert construct.proofs.stored_bytes(use) == before
    # Its lock and its record moved to one window after the finding's recorded_at.
    assert object_lock(any_archive, system_id, use) == pytest.approx(recorded + EVIDENCE_TTL, abs=1)
    if any_archive.stores["kind"] == "aws":
        item = any_archive.item(f"proof:{system_id}:{use}")
        record = json.loads(item["value"]["S"])
        assert record["expires_at"] == pytest.approx(expires_at)
        assert record["retained_until"] == pytest.approx(recorded + EVIDENCE_TTL)
        assert float(item["expires_at"]["N"]) == pytest.approx(
            recorded + EVIDENCE_TTL + any_archive.service.settings.tombstone_seconds
        )

    # Challenged afterward, the evidence is still served, exactly as stored...
    any_archive.clock.now = recorded + EVIDENCE_TTL - 1
    answer = await any_archive.service.handle(
        HttpRequest("POST", "/archive", {}, challenge(challenger, construct.did, use, clock))
    )
    assert answer.body == b'{"jsonrpc":"2.0","result":' + before + b',"id":7}'
    assert (await construct.proofs.get_record(use)) == json.loads(before)
    # ...and expires one full window after the finding's recorded_at, not before.
    any_archive.clock.now = recorded + EVIDENCE_TTL + 1
    answer = await any_archive.challenge(challenger, construct.did, use)
    assert answer["error"]["code"] == -32002


async def test_the_archive_keeps_a_proof_longer_unchanged(any_archive, construct, challenger):
    """PUT {url}/proofs/{task_id}/retention: the object's lock and the record move to
    retain_until, the stored bytes do not change, Challenges are answered until then
    and -32002 after; an earlier date changes nothing."""
    archive, clock = any_archive, any_archive.clock
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id, ttl=EVIDENCE_TTL)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    expires_at = datetime.fromisoformat(json.loads(proof)["storage"]["expires_at"]).timestamp()
    until = clock() + 3 * EVIDENCE_TTL

    url, headers, body = retention_put(construct, task_id, until, clock)
    status, answer = await archive.request("PUT", httpx.URL(url).path, headers, body)
    assert status == 200
    assert answer["task_id"] == task_id and answer["system_id"] == construct.system_id
    assert datetime.fromisoformat(answer["retain_until"].replace("Z", "+00:00")).timestamp() == (
        pytest.approx(until)
    )
    assert stored_object(archive, construct.system_id, task_id) == proof
    assert object_lock(archive, construct.system_id, task_id) == pytest.approx(until, abs=1)

    # An earlier date: answered with the end of retention as it stands.
    url, headers, body = retention_put(construct, task_id, expires_at, clock)
    status, answer = await archive.request("PUT", httpx.URL(url).path, headers, body)
    assert status == 200
    assert datetime.fromisoformat(answer["retain_until"].replace("Z", "+00:00")).timestamp() == (
        pytest.approx(until)
    )

    clock.now = expires_at + 1  # past the Proof's own storage.expires_at
    assert "result" in await archive.challenge(challenger, construct.did, task_id)
    if archive.stores["kind"] == "local":
        assert archive.service.objects.sweep() == 0  # still locked: kept
    clock.now = until + 1
    assert (await archive.challenge(challenger, construct.did, task_id))["error"]["code"] == -32002


async def test_keeping_a_proof_longer_is_refused_unless_its_uploader_asks_within_retention(
    any_archive, construct, local_agent, challenger
):
    archive, clock = any_archive, any_archive.clock
    task_id = new_task_id()
    proof = proof_bytes(construct, task_id, ttl=EVIDENCE_TTL)
    assert (await archive.put(construct, task_id, proof))[0] == 201
    path = httpx.URL(f"{URL}/proofs/{task_id}/retention").path
    until = clock() + 3 * EVIDENCE_TTL

    status, _ = await archive.request("PUT", path, {}, b'{"retain_until":"2030-01-01T00:00:00Z"}')
    assert status == 401  # unsigned
    _, headers, body = retention_put(construct, task_id, until, clock, cmd=ARCHIVE_COMMAND)
    status, _ = await archive.request("PUT", path, headers, body)
    assert status in (401, 403)  # an upload's command is not this one
    _, headers, body = retention_put(local_agent, task_id, until, clock)
    status, answer = await archive.request("PUT", path, headers, body)
    assert status == 404  # not a Proof that system stored
    other = new_task_id()
    _, headers, body = retention_put(construct, other, until, clock)
    status, _ = await archive.request(
        "PUT", httpx.URL(f"{URL}/proofs/{other}/retention").path, headers, body
    )
    assert status == 404
    beyond = clock() + RETENTION_DAYS * 86400 + 60
    _, headers, body = retention_put(construct, task_id, beyond, clock)
    status, answer = await archive.request("PUT", path, headers, body)
    assert status == 422 and answer["error"]["code"] == "beyond_retention"
    status, _ = await archive.request("POST", path, {}, b"")
    assert status == 405
    assert stored_object(archive, construct.system_id, task_id) == proof

    if archive.stores["kind"] == "local":
        # Its retention ended and the object was removed: it cannot be kept longer.
        expires_at = datetime.fromisoformat(json.loads(proof)["storage"]["expires_at"])
        clock.now = expires_at.timestamp() + 1
        assert archive.service.objects.sweep() == 1
        _, headers, body = retention_put(construct, task_id, clock() + EVIDENCE_TTL, clock)
        status, answer = await archive.request("PUT", path, headers, body)
        assert status == 409 and answer["error"]["code"] == "conflict"


# ---------------------------------------------------------------------------
# The evidence is kept until the omission check is settled (spec v0.3 §9.5)
# ---------------------------------------------------------------------------

CALLER_TTL = 90  # the caller keeps records longer than the Construct (EVIDENCE_TTL)


@pytest.mark.parametrize("commits", [False, True], ids=["never-commits", "commits-at-40"])
async def test_the_evidence_is_held_until_the_omission_check_is_settled(
    any_archive, router, services, exchange, clock, tmp_path, challenger, commits
):
    """Spec v0.3 §9.5: the Construct keeps Proofs 30 seconds, its caller 90. The finding
    on a caller Task that never commits is due at 90: the call's Proof, its evidence, is
    held in the archive past its own expiry, in steps up to each next run of the check,
    is answered on a Challenge meanwhile, backs the finding filed at 90, and then expires
    one Construct window after the finding's recorded_at. A caller that commits at 40
    listing the call settles the check at its next run (45): the Proof is held until that
    run has completed, and nothing longer."""
    from atp.construct import AgentTarget, Grant, HttpRequest
    from atp.core.assessment_signature import evidence_hash
    from atp.core.models import Dependency

    exchange.clock = clock
    agent = Participant("agent", "agent", url="https://agent.test/challenge")
    agent.config.proof_ttl_seconds = CALLER_TTL
    await agent.register()
    construct, app, scheduler = await evidence_construct(
        router,
        services,
        clock,
        tmp_path,
        omission_recheck_seconds=15,
        omission_hold_margin_seconds=2,
    )
    opened = await construct.open_task(
        AgentTarget(did=agent.did, url="https://agent.test/"),
        {"q": "find EU contacts"},
        [Grant(CRM, pol=CRM_POLICY)],
        deadline=datetime.fromtimestamp(clock() + 10, tz=UTC),
    )
    caller = new_task_id()
    headers, body = agent.signed_http(
        construct.did,
        opened.delegations,
        CRM,
        {"region": "EU", "limit": 10},
        caller,
        now=int(clock()),
    )
    response = await app.handle(HttpRequest("POST", "/", headers, body))
    assert response.status == 200
    call_task = json.loads(response.body)["atp_metadata"]["responder_task_id"]
    closed = await construct.close_task(opened.task_id, None, error={"code": "e", "message": "m"})
    assert closed.omissions.pending == [caller]
    system_id = construct.client.system_id
    stored = stored_object(any_archive, system_id, call_task)
    expires_at = datetime.fromisoformat(json.loads(stored)["storage"]["expires_at"]).timestamp()
    used_at = construct.task_record(opened.task_id)["uses"][0]["used_at"]

    async def run_until(at: float) -> None:
        clock.advance(at - clock())
        await scheduler.run_due()

    # 15: pending; held until the next run (45) plus the margin.
    await run_until(used_at + 15)
    assert object_lock(any_archive, system_id, call_task) == pytest.approx(used_at + 47, abs=1)
    # Past its own expiry, the check not settled: the archive answers with it.
    any_archive.clock.now = expires_at + 5
    answer = await any_archive.challenge(challenger, construct.did, call_task)
    assert answer.get("result") == json.loads(stored)

    if commits:
        clock.advance(used_at + 40 - clock())
        await agent.record(
            caller, "q", "r", [Dependency(system_uri=construct.system_uri, task_id=call_task)]
        )
    await run_until(used_at + 45)
    if commits:
        # Settled without a finding at 45: held until 47, nothing more.
        assert exchange.assessments == []
        assert f"omission-{opened.task_id}" not in scheduler.pending
        assert object_lock(any_archive, system_id, call_task) == pytest.approx(used_at + 47, abs=1)
        any_archive.clock.now = used_at + 48
        answer = await any_archive.challenge(challenger, construct.did, call_task)
        assert answer["error"]["code"] == -32002
        return
    # 45: still pending; the next run is at the end of the caller's window.
    assert object_lock(any_archive, system_id, call_task) == pytest.approx(used_at + 92, abs=1)

    await run_until(used_at + CALLER_TTL)
    [finding] = exchange.assessments
    assert (finding["assessed_task_id"], finding["assessor_task_id"]) == (caller, call_task)
    assert finding["evidence_hash"] == evidence_hash(json.loads(stored))
    recorded = datetime.fromisoformat(finding["recorded_at"].replace("Z", "+00:00")).timestamp()
    assert recorded == pytest.approx(used_at + CALLER_TTL, abs=1)
    assert stored_object(any_archive, system_id, call_task) == stored
    assert object_lock(any_archive, system_id, call_task) == pytest.approx(
        recorded + EVIDENCE_TTL, abs=1
    )
    any_archive.clock.now = recorded + EVIDENCE_TTL - 1
    answer = await any_archive.challenge(challenger, construct.did, call_task)
    assert answer.get("result") == json.loads(stored)
    any_archive.clock.now = recorded + EVIDENCE_TTL + 1
    answer = await any_archive.challenge(challenger, construct.did, call_task)
    assert answer["error"]["code"] == -32002
