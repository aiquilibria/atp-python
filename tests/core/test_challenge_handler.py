"""Target-side atp.challenge handling (spec v0.3 §7.5, §8.3, §10, §12.2): Challenges
are signed requests, verified before the proof store is touched."""

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import httpx
import pytest

from atp.adapters.base import MinimalAdapter
from atp.core import ATPClient, ATPConfig, ChallengeHandler, InMemoryProofStore
from atp.core.exceptions import (
    ATPCredentialRequiredError,
    ATPNetworkError,
    ATPNotFoundError,
    ATPQueryError,
)
from atp.core.hashing import hash_with_prefix
from atp.core.identity import RegisteredKey
from atp.core.keys import SigningKey
from atp.core.models import DEFAULT_CLASSIFICATION, Dependency, Proof, System
from atp.core.proof import build_invocation, build_outcome, build_proof
from atp.core.signed_requests import SignedEnvelopes, invoke, with_jsonrpc_params
from atp.core.ucan import sign_invocation
from tests.core._factory import (
    CHALLENGER_DID,
    CHALLENGER_KEY,
    EXCHANGE,
    as_challenge_target,
    signed_challenge,
)

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
CHALLENGER = {
    "system_id": "c9d8e7",
    "atp_exchange_url": EXCHANGE,
    "system_type": "agent",
    "system_name": "qa-reviewer-agent",
}
REGISTERED = System(
    system_id="c9d8e7", type="agent", name="qa-reviewer-agent", created_at=datetime.now(UTC)
)


def _request(task_id: str = TASK_ID, **kwargs) -> dict:
    kwargs.setdefault("challenger", CHALLENGER)
    return signed_challenge(task_id, **kwargs)


def _stored_proof(task_id: str = TASK_ID, ttl: timedelta = timedelta(days=90)) -> Proof:
    created = datetime(2026, 2, 7, 10, 30, 5, 900000, tzinfo=UTC)
    proof = build_proof(
        system_uri=f"{EXCHANGE}/systems/a1b2b3",
        task_id=task_id,
        invocation=build_invocation("..."),
        outcome=build_outcome("..."),
        classification=DEFAULT_CLASSIFICATION,
        dependencies=[
            Dependency(
                system_uri=f"{EXCHANGE}/systems/lab_analyzer",
                task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44",
                challenge_url="https://lab-analyzer.example.com",
            )
        ],
        timestamp=datetime(2026, 2, 7, 10, 30, 0, 123000, tzinfo=UTC),
        created_at=created,
        ttl_seconds=90 * 86400,
    )
    # Make the retention window relative to now for the test.
    proof.storage.expires_at = datetime.now(UTC) + ttl
    return proof


@pytest.fixture
def config():
    return ATPConfig(api_key="k", exchange_url=EXCHANGE)


@pytest.fixture
def exchange(config):
    client = as_challenge_target(ATPClient(config))
    client.get_system = AsyncMock(return_value=REGISTERED)
    return client


@pytest.fixture
async def store(config):
    s = InMemoryProofStore(config)
    await s.save(_stored_proof())
    yield s
    await s.stop()


@pytest.fixture
def handler(store, exchange):
    return ChallengeHandler(store, exchange)


async def test_authorized_challenge_returns_full_proof_record(handler, exchange):
    response = await handler.handle(_request())
    exchange.get_key_history.assert_awaited_once_with("c9d8e7")
    exchange.get_system.assert_not_awaited()  # no policy, no registration lookup
    assert response["jsonrpc"] == "2.0"
    assert response["id"] == 1
    assert "error" not in response
    result = response["result"]
    # The full Proof of spec §5.1 — one shape.
    assert set(result) == {
        "atp_metadata",
        "invocation",
        "outcome",
        "dependencies",
        "cryptography",
        "timestamp",
        "storage",
    }
    assert result["atp_metadata"]["task_id"] == TASK_ID
    assert result["atp_metadata"]["spec_version"] == "0.3.0"
    assert result["invocation"] == {
        "method": "query",
        "trigger": {"source": "user_api"},
        "input": {"query": "..."},
    }
    assert result["outcome"] == {
        "result": {"response": "...", "actions": []},
        "status": "success",
        "error": None,
    }
    assert result["cryptography"]["invocation_hash"] == hash_with_prefix(result["invocation"])
    assert result["cryptography"]["outcome_hash"] == hash_with_prefix(result["outcome"])
    assert result["cryptography"]["dependencies_hash"] == hash_with_prefix(result["dependencies"])
    assert result["timestamp"] == "2026-02-07T10:30:00.123Z"
    assert result["storage"]["created_at"] == "2026-02-07T10:30:05.9Z"
    assert result["storage"]["ttl_days"] == 90
    assert result["storage"]["expires_at"].endswith("Z")
    # Dependency entries carry only the §8.4 members.
    assert result["dependencies"] == [
        {
            "system_uri": f"{EXCHANGE}/systems/lab_analyzer",
            "task_id": "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44",
        }
    ]


async def test_raw_json_body_is_accepted(handler):
    response = await handler.handle(json.dumps(_request()).encode())
    assert "result" in response


async def test_unknown_task_is_32001(handler):
    response = await handler.handle(_request(task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"))
    assert response["error"]["code"] == -32001
    assert response["id"] == 1


async def test_expired_proof_is_32002(store, handler):
    expired_id = "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"
    await store.save(_stored_proof(task_id=expired_id, ttl=timedelta(seconds=-1)))
    response = await handler.handle(_request(task_id=expired_id))
    assert response["error"]["code"] == -32002


async def test_unsigned_challenge_is_32003(handler, exchange):
    request = _request()
    del request["params"]["atp_invocation"]
    response = await handler.handle(request)
    assert response["error"]["code"] == -32003
    assert "unsigned" in response["error"]["data"]["reason"]
    exchange.get_key_history.assert_not_awaited()


async def test_unregistered_challenger_is_32003(handler, exchange):
    exchange.get_key_history = AsyncMock(side_effect=ATPNotFoundError("System c9d8e7 not found"))
    response = await handler.handle(_request())
    assert response["error"]["code"] == -32003
    assert "not a registered system" in response["error"]["data"]["reason"]


async def test_unregistered_challenger_cannot_probe_task_existence(handler, exchange):
    exchange.get_key_history = AsyncMock(side_effect=ATPNotFoundError("not found"))
    known = await handler.handle(_request())
    unknown = await handler.handle(_request(task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"))
    assert known["error"] == unknown["error"]


async def test_foreign_exchange_is_32004(handler, exchange):
    response = await handler.handle(
        _request(iss="did:web:other-exchange.example.org:systems:c9d8e7")
    )
    assert response["error"]["code"] == -32004
    exchange.get_key_history.assert_not_awaited()


async def test_signature_by_an_unregistered_key_is_32006(handler):
    response = await handler.handle(_request(key=SigningKey(b"\x05" * 32)))
    assert response["error"]["code"] == -32006
    assert response["error"]["message"] == "Invalid signed request"


async def test_key_compromised_before_iat_is_32006(handler, exchange):
    exchange.get_key_history = AsyncMock(
        return_value=[
            RegisteredKey(
                "k1",
                CHALLENGER_KEY.public_key,
                compromised_since=datetime.now(UTC) - timedelta(minutes=5),
            )
        ]
    )
    response = await handler.handle(_request())
    assert response["error"]["code"] == -32006


async def test_challenge_signed_for_another_task_is_32006(handler):
    other = "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"
    response = await handler.handle(_request(signed_task_id=other))
    assert response["error"]["code"] == -32006
    assert "args" in response["error"]["data"]["reason"]


async def test_challenge_signed_for_another_target_is_32006(handler):
    response = await handler.handle(_request(target="ffffff"))
    assert response["error"]["code"] == -32006
    assert "addressed to" in response["error"]["data"]["reason"]


async def test_expired_challenge_is_32006(handler):
    response = await handler.handle(_request(now=int(time.time()) - 400))
    assert response["error"]["code"] == -32006


async def test_replayed_challenge_is_32006(handler):
    request = _request()
    assert "result" in await handler.handle(request)
    replay = await handler.handle(request)
    assert replay["error"]["code"] == -32006
    assert "nonce" in replay["error"]["data"]["reason"]


async def test_malformed_invocation_is_32006(handler):
    request = _request()
    request["params"]["atp_invocation"] = "AAAA"
    assert (await handler.handle(request))["error"]["code"] == -32006
    request["params"]["atp_invocation"] = 7
    assert (await handler.handle(request))["error"]["code"] == -32006


async def test_unregistered_target_cannot_verify(store, config):
    response = await ChallengeHandler(store, ATPClient(config)).handle(_request())
    assert response["error"]["code"] == -32603


async def test_result_is_the_record_as_stored(handler, store):
    response = await handler.handle(_request())
    assert response["result"] == await store.get_record(TASK_ID)


async def test_challenger_object_is_optional(handler):
    response = await handler.handle(_request(challenger=None))
    assert "result" in response


async def test_policy_can_bar_registered_challenger(store, exchange):
    seen = []

    async def policy(system, challenger):
        seen.append(challenger)
        return system.system_id != "c9d8e7"

    response = await ChallengeHandler(store, exchange, policy=policy).handle(_request())
    assert response["error"]["code"] == -32003
    assert "policy" in response["error"]["data"]["reason"]
    exchange.get_system.assert_awaited_once_with("c9d8e7")
    assert seen[0]["did"] == CHALLENGER_DID and seen[0]["system_name"] == "qa-reviewer-agent"


async def test_policy_can_admit_registered_challenger(store, exchange):
    handler = ChallengeHandler(store, exchange, policy=lambda system, challenger: True)
    assert "result" in await handler.handle(_request())


@pytest.mark.parametrize(
    "failure",
    [ATPNetworkError("down"), ATPQueryError("Query failed with status 502")],
    ids=["network", "exchange-error"],
)
async def test_exchange_unavailable_is_32005(handler, exchange, failure):
    exchange.get_key_history = AsyncMock(side_effect=failure)
    response = await handler.handle(_request())
    assert response["error"]["code"] == -32005
    assert "result" not in response


# -32002 vs -32001 after the Proof is gone (spec §12.2)

OTHER_TASK = "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"


async def test_expired_proof_deleted_by_store_is_still_32002(store, handler):
    await store.save(_stored_proof(task_id=OTHER_TASK, ttl=timedelta(seconds=-1)))
    first = await handler.handle(_request(task_id=OTHER_TASK))  # store deletes it here
    assert first["error"]["code"] == -32002
    assert OTHER_TASK not in await store.list()
    again = await handler.handle(_request(task_id=OTHER_TASK))  # answered from the tombstone
    assert again["error"]["code"] == -32002


def _own_commit(timestamp: datetime):
    from types import SimpleNamespace

    return SimpleNamespace(proof_sketch=SimpleNamespace(timestamp=timestamp))


async def test_absent_proof_past_its_window_at_exchange_is_32002(store, exchange):
    exchange.get_commit_by_system_and_task = AsyncMock(
        return_value=_own_commit(datetime.now(UTC) - timedelta(days=400))
    )
    handler = ChallengeHandler(store, exchange, system_id="a1b2b3")
    response = await handler.handle(_request(task_id=OTHER_TASK))
    assert response["error"]["code"] == -32002
    exchange.get_commit_by_system_and_task.assert_awaited_once_with("a1b2b3", OTHER_TASK)


async def test_absent_proof_within_its_window_is_32001(store, exchange):
    exchange.get_commit_by_system_and_task = AsyncMock(return_value=_own_commit(datetime.now(UTC)))
    handler = ChallengeHandler(store, exchange, system_id="a1b2b3")
    response = await handler.handle(_request(task_id=OTHER_TASK))
    assert response["error"]["code"] == -32001


async def test_never_committed_is_32001(store, exchange):
    # The system id comes from the client (registered as a1b2b3).
    exchange.get_commit_by_system_and_task = AsyncMock(side_effect=ATPNotFoundError("no commit"))
    response = await ChallengeHandler(store, exchange).handle(_request(task_id=OTHER_TASK))
    assert response["error"]["code"] == -32001
    exchange.get_commit_by_system_and_task.assert_awaited_once_with("a1b2b3", OTHER_TASK)


@pytest.mark.parametrize(
    ("request_obj", "code"),
    [
        (b"{not json", -32700),
        ([], -32600),
        ({"jsonrpc": "1.0", "method": "atp.challenge", "id": 1}, -32600),
        ({"jsonrpc": "2.0", "method": "atp.other", "params": {}, "id": 1}, -32601),
        ({"jsonrpc": "2.0", "method": "atp.challenge", "params": [], "id": 1}, -32602),
        ({"jsonrpc": "2.0", "method": "atp.challenge", "params": {}, "id": 1}, -32602),
    ],
)
async def test_standard_jsonrpc_errors(handler, request_obj, code):
    response = await handler.handle(request_obj)
    assert response["error"]["code"] == code


async def test_notification_gets_no_response(handler):
    req = _request()
    del req["id"]
    assert await handler.handle(req) is None


async def test_minimal_adapter_serves_challenges(config):
    adapter = MinimalAdapter(config)
    as_challenge_target(adapter.client)
    await adapter.proof_store.save(_stored_proof())
    try:
        ok = await adapter.handle_challenge(_request())
        assert ok["result"]["atp_metadata"]["task_id"] == TASK_ID
        missing = await adapter.handle_challenge(
            _request(task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44")
        )
        assert missing["error"]["code"] == -32001
        record = await adapter.on_challenge(TASK_ID)
        assert record == ok["result"]
    finally:
        await adapter.proof_store.stop()


async def test_minimal_adapter_commits_failed_task(config):
    from atp.core.models import CommitResponse

    adapter = MinimalAdapter(config)
    adapter.system_id = "a1b2b3"
    adapter.client.create_commit = AsyncMock(
        return_value=CommitResponse(
            commit_id="c1",
            system_id="a1b2b3",
            task_id=TASK_ID,
            status="confirmed",
            created_at=datetime.now(UTC),
            message="ok",
        )
    )
    try:
        result = await adapter.on_task_failed(TASK_ID, "q", "tool_error", "Calculator crashed")
        expected = {
            "status": "error",
            "error": {"code": "tool_error", "message": "Calculator crashed"},
        }
        assert result["outcome"] == expected
        record = await adapter.proof_store.get_record(TASK_ID)
        assert record["outcome"] == expected
        assert record["cryptography"]["outcome_hash"] == hash_with_prefix(expected)
        adapter.client.create_commit.assert_awaited_once()
    finally:
        await adapter.proof_store.stop()


async def test_challenger_at_a_recognized_exchange_cannot_be_verified(store, exchange):
    """Spec v0.3 §4.6, §12.2, §16: the target holds no credential for another
    Exchange, recognized or not, so it cannot read the challenger's keys there: the
    Challenge is denied (-32004) without a read, never answered unverified."""
    other_did = "did:web:other.example.org:systems:c9d8e7"
    exchange.get_public_key_history = AsyncMock(
        return_value=[RegisteredKey("k1", CHALLENGER_KEY.public_key)]
    )
    exchange.get_public_system = AsyncMock(return_value=REGISTERED)
    handler = ChallengeHandler(
        store,
        exchange,
        recognized_exchanges=["https://other.example.org"],
        policy=lambda system, identity: True,
    )
    response = await handler.handle(_request(iss=other_did))
    assert response["error"]["code"] == -32004 and "result" not in response
    assert "credential" in response["error"]["data"]["reason"]
    exchange.get_public_key_history.assert_not_awaited()
    exchange.get_public_system.assert_not_awaited()
    exchange.get_key_history.assert_not_awaited()


@pytest.mark.parametrize("credential", ["refused", "missing"])
async def test_a_target_without_a_credential_refuses_the_challenge(handler, exchange, credential):
    """A key history the target cannot read (its API key refused, or none) is a
    signature it cannot verify: refused with -32005 and a reason that names it, never
    answered."""
    exchange.get_key_history = AsyncMock(
        side_effect=ATPCredentialRequiredError(f"credential {credential}")
    )
    response = await handler.handle(_request())
    assert response["error"]["code"] == -32005 and "result" not in response
    assert "cannot read" in response["error"]["data"]["reason"]


async def test_the_challenger_keys_are_read_with_the_api_key(store):
    """The ExchangeResolver reads a challenger's key history through the client, which
    sends its API key: a 401 from the Exchange is ATPCredentialRequiredError."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(401, json={"error": "an API key is required"})

    client = as_challenge_target(ATPClient(ATPConfig(api_key="the-key", exchange_url=EXCHANGE)))
    del client.get_key_history  # the real read, not the factory's stand-in
    client._http_client = httpx.AsyncClient(
        base_url=EXCHANGE,
        transport=httpx.MockTransport(answer),
        headers={"Authorization": "Bearer the-key"},
    )
    client._client_loop = asyncio.get_running_loop()
    response = await ChallengeHandler(store, client).handle(_request())
    assert response["error"]["code"] == -32005
    assert seen and seen[0].headers["authorization"] == "Bearer the-key"
    with pytest.raises(ATPCredentialRequiredError):
        await client.get_key_history("c9d8e7")


# ---------------------------------------------------------------------------
# Only a Challenge releases a Proof (§10, §12.2): cmd, sub, aud, no delegations
# ---------------------------------------------------------------------------

TARGET_DID = "did:web:exchange.example.com:systems:a1b2b3"
OTHER_DID = "did:web:exchange.example.com:systems:5e7f9a"


def _signed(invocation, task_id: str = TASK_ID) -> dict:
    return {
        "jsonrpc": "2.0",
        "method": "atp.challenge",
        "params": with_jsonrpc_params({"task_id": task_id}, SignedEnvelopes.of(invocation)),
        "id": 1,
    }


def _invocation(**overrides):
    now = int(time.time())
    fields = {
        "iss": CHALLENGER_DID,
        "sub": TARGET_DID,
        "aud": TARGET_DID,
        "cmd": "/atp/challenge",
        "args": {"task_id": TASK_ID},
        "iat": now,
        "exp": now + 300,
    }
    fields.update(overrides)
    return sign_invocation(CHALLENGER_KEY, **fields)


async def test_signed_challenge_built_by_hand_is_served(handler):
    """The control for the refusals below: the same request with nothing changed."""
    response = await handler.handle(_signed(_invocation()))
    assert response["result"]["atp_metadata"]["task_id"] == TASK_ID


async def test_challenge_without_aud_is_served(handler):
    response = await handler.handle(_signed(_invocation(aud=None)))
    assert response["result"]["atp_metadata"]["task_id"] == TASK_ID


@pytest.mark.parametrize("cmd", ["/crm/contacts/read", "/atp", "/atp/challenge/x", "/"])
async def test_signed_request_with_another_cmd_releases_no_proof(handler, store, cmd):
    """A registered system's signature over {"task_id"} for another command is no Challenge."""
    store.get_record = AsyncMock(side_effect=AssertionError("the store must not be read"))
    response = await handler.handle(_signed(_invocation(cmd=cmd)))
    assert response["error"]["code"] == -32006
    assert "result" not in response
    assert "/atp/challenge" in response["error"]["data"]["reason"]


async def test_request_signed_with_invoke_for_another_cmd_is_32006(handler):
    invocation = invoke(
        CHALLENGER_KEY,
        iss=CHALLENGER_DID,
        aud=TARGET_DID,
        cmd="/crm/contacts/read",
        args={"task_id": TASK_ID},
    )
    response = await handler.handle(_signed(invocation))
    assert response["error"]["code"] == -32006


async def test_challenge_whose_sub_is_not_the_target_is_32006(handler):
    response = await handler.handle(_signed(_invocation(sub=OTHER_DID)))
    assert response["error"]["code"] == -32006
    assert "sub" in response["error"]["data"]["reason"]


async def test_challenge_whose_sub_is_not_the_target_and_has_no_aud_is_32006(handler):
    response = await handler.handle(_signed(_invocation(sub=OTHER_DID, aud=None)))
    assert response["error"]["code"] == -32006


async def test_challenge_whose_aud_is_not_the_target_is_32006(handler):
    response = await handler.handle(_signed(_invocation(aud=OTHER_DID)))
    assert response["error"]["code"] == -32006
    assert "addressed to" in response["error"]["data"]["reason"]


async def test_refused_request_does_not_consume_the_nonce_of_a_later_challenge(handler):
    refused = await handler.handle(_signed(_invocation(cmd="/crm/contacts/read")))
    assert refused["error"]["code"] == -32006
    served = await handler.handle(_signed(_invocation()))
    assert "result" in served


# ---------------------------------------------------------------------------
# The request body is parsed strictly (spec §5.3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        lambda body: body.replace('"jsonrpc"', '"jsonrpc":"1.0","jsonrpc"', 1),
        lambda body: body.replace('"id": 1', '"id": 1, "x": "\\ud800"', 1),
        lambda body: body.replace('"id": 1', '"id": 1, "x": 9007199254740993', 1),
    ],
    ids=["duplicate member", "lone surrogate", "integer beyond 2^53 - 1"],
)
async def test_body_that_canonical_json_refuses_is_a_parse_error(handler, mutate):
    body = json.dumps(_request())
    assert (await handler.handle(body))["result"]
    changed = mutate(json.dumps(_request()))
    response = await handler.handle(changed)
    assert response["error"]["code"] == -32700


# Evidence restarts retention (spec v0.3 §5.1, §12.2)

RETAINED_TASK = "5d1c3b2a-7e6f-4a8b-9c0d-1e2f3a4b5c6d"


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
async def test_a_retained_proof_is_answered_until_the_later_end_then_32002(
    kind, config, exchange, tmp_path
):
    from atp.core.storage import SQLiteProofStore

    store = (
        InMemoryProofStore(config)
        if kind == "memory"
        else SQLiteProofStore(config, db_path=str(tmp_path / "proofs.db"))
    )
    proof = _stored_proof(task_id=RETAINED_TASK, ttl=timedelta(seconds=-5))  # already past
    await store.save(proof)
    recorded = proof.model_dump(mode="json")
    until = datetime.now(UTC) + timedelta(seconds=0.6)
    await store.retain(RETAINED_TASK, until)
    await store.retain(RETAINED_TASK, until - timedelta(days=1))  # never shortened
    assert await store.retained_until(RETAINED_TASK) == until
    handler = ChallengeHandler(store, exchange)
    answer = await handler.handle(_request(task_id=RETAINED_TASK))
    # Answered past storage.expires_at, with the Proof as stored: not rewritten.
    assert answer["result"] == recorded
    assert answer["result"]["storage"]["expires_at"] == recorded["storage"]["expires_at"]
    await asyncio.sleep(0.8)
    answer = await handler.handle(_request(task_id=RETAINED_TASK))
    assert answer["error"]["code"] == -32002
    # The record kept of the deleted Proof has the later end.
    assert await store.expired_at(RETAINED_TASK) == until
    again = await handler.handle(_request(task_id=RETAINED_TASK))
    assert again["error"]["code"] == -32002
    if kind == "memory":
        await store.stop()


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
async def test_a_later_end_recorded_before_the_proof_is_saved_applies(kind, config, tmp_path):
    from atp.core.storage import SQLiteProofStore

    store = (
        InMemoryProofStore(config)
        if kind == "memory"
        else SQLiteProofStore(config, db_path=str(tmp_path / "proofs.db"))
    )
    until = datetime.now(UTC) + timedelta(hours=1)
    await store.retain(RETAINED_TASK, until)  # a finding filed before the Task commits
    proof = _stored_proof(task_id=RETAINED_TASK, ttl=timedelta(seconds=-5))
    await store.save(proof)
    assert await store.get_record(RETAINED_TASK) == proof.model_dump(mode="json")
    if kind == "memory":
        await store.stop()


async def test_an_absent_proof_retained_as_evidence_is_not_reported_expired(store, exchange):
    """Past its commit's window but within the later end its store recorded, a missing
    Proof is not expired (-32001: the target cannot produce what it must hold)."""
    old = datetime.now(UTC) - timedelta(days=100)
    exchange.get_commit_by_system_and_task = AsyncMock(return_value=_own_commit(old))
    handler = ChallengeHandler(store, exchange, system_id="a1b2b3")
    assert (await handler.handle(_request(task_id=OTHER_TASK)))["error"]["code"] == -32002
    await store.retain(OTHER_TASK, datetime.now(UTC) + timedelta(hours=1))
    assert (await handler.handle(_request(task_id=OTHER_TASK)))["error"]["code"] == -32001
