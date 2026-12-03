"""Target-side atp.challenge handling (spec v0.2.1 §8.3, §10, §12.2)."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from atp.adapters.base import MinimalAdapter
from atp.core import ATPClient, ATPConfig, ChallengeHandler, InMemoryProofStore
from atp.core.exceptions import ATPNetworkError, ATPQueryError
from atp.core.hashing import hash_with_prefix
from atp.core.models import (
    ATPTrustLevel,
    Dependency,
    ProofData,
    ProofDataTask,
    StoredProof,
    System,
)
from atp.core.proof import build_invocation, build_outcome

EXCHANGE = "https://exchange.example.com"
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


def _request(task_id: str = TASK_ID, challenger=CHALLENGER, **overrides) -> dict:
    params: dict = {"task_id": task_id}
    if challenger is not None:
        params["challenger"] = challenger
    req = {"jsonrpc": "2.0", "method": "atp.challenge", "params": params, "id": 1}
    req.update(overrides)
    return req


def _stored_proof(task_id: str = TASK_ID, ttl: timedelta = timedelta(days=90)) -> StoredProof:
    invocation = build_invocation("...")
    outcome = build_outcome("...")
    return StoredProof(
        proof_data=ProofData(
            task=ProofDataTask(
                system_uri=f"{EXCHANGE}/systems/a1b2b3",
                system_type="agent",
                task_id=task_id,
                invocation=invocation,
                invocation_hash=hash_with_prefix(invocation),
                outcome=outcome,
                outcome_hash=hash_with_prefix(outcome),
                timestamp=datetime(2026, 2, 7, 10, 30, 0, 123000, tzinfo=UTC),
                trust_level=ATPTrustLevel.VERIFIED,
            ),
            dependencies=[
                Dependency(
                    system_uri=f"{EXCHANGE}/systems/lab_analyzer",
                    task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44",
                    challenge_url="https://lab-analyzer.example.com",
                )
            ],
        ),
        created_at=datetime(2026, 2, 7, 10, 30, 5, 900000, tzinfo=UTC),
        expires_at=datetime.now(UTC) + ttl,
    )


@pytest.fixture
def config():
    return ATPConfig(api_key="k", exchange_url=EXCHANGE)


@pytest.fixture
def exchange(config):
    client = ATPClient(config)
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
    exchange.get_system.assert_awaited_once_with("c9d8e7")
    assert response["jsonrpc"] == "2.0"
    assert response["id"] == 1
    assert "error" not in response
    result = response["result"]
    assert set(result) == {"proof_data", "created_at", "expires_at"}
    task = result["proof_data"]["task"]
    assert "trust_level" not in task
    assert set(task) == {
        "system_uri",
        "system_type",
        "task_id",
        "invocation",
        "invocation_hash",
        "outcome",
        "outcome_hash",
        "timestamp",
    }
    assert task["invocation"]["trigger"] == {"source": "user_api"}
    assert task["outcome"] == {
        "result": {"response": "...", "actions": []},
        "status": "success",
        "error": None,
    }
    assert task["timestamp"] == "2026-02-07T10:30:00.123Z"
    assert result["created_at"] == "2026-02-07T10:30:05.9Z"
    assert result["expires_at"].endswith("Z")
    # Dependency entries carry only the §8.4 members.
    assert result["proof_data"]["dependencies"] == [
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


@pytest.mark.parametrize(
    "challenger",
    [None, {}, {"system_id": ""}, "c9d8e7"],
    ids=["absent", "empty", "blank-system-id", "not-an-object"],
)
async def test_missing_identity_is_32003(handler, exchange, challenger):
    response = await handler.handle(_request(challenger=challenger))
    assert response["error"]["code"] == -32003
    exchange.get_system.assert_not_awaited()


async def test_unregistered_challenger_is_32003(handler, exchange):
    exchange.get_system = AsyncMock(side_effect=ATPQueryError("System c9d8e7 not found"))
    response = await handler.handle(_request())
    assert response["error"]["code"] == -32003
    assert "not registered" in response["error"]["data"]["reason"]


async def test_unregistered_challenger_cannot_probe_task_existence(handler, exchange):
    exchange.get_system = AsyncMock(side_effect=ATPQueryError("not found"))
    known = await handler.handle(_request())
    unknown = await handler.handle(_request(task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"))
    assert known["error"] == unknown["error"]


async def test_foreign_exchange_is_32003(handler, exchange):
    challenger = {**CHALLENGER, "atp_exchange_url": "https://other-exchange.example.org"}
    response = await handler.handle(_request(challenger=challenger))
    assert response["error"]["code"] == -32003
    exchange.get_system.assert_not_awaited()


async def test_exchange_url_trailing_slash_is_tolerated(handler):
    challenger = {**CHALLENGER, "atp_exchange_url": EXCHANGE + "/"}
    response = await handler.handle(_request(challenger=challenger))
    assert "result" in response


async def test_policy_can_bar_registered_challenger(store, exchange):
    async def policy(system, challenger):
        return system.system_id != "c9d8e7"

    response = await ChallengeHandler(store, exchange, policy=policy).handle(_request())
    assert response["error"]["code"] == -32003
    assert "policy" in response["error"]["data"]["reason"]


async def test_exchange_unavailable_is_internal_error(handler, exchange):
    exchange.get_system = AsyncMock(side_effect=ATPNetworkError("down"))
    response = await handler.handle(_request())
    assert response["error"]["code"] == -32603
    assert "result" not in response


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
    adapter.client.get_system = AsyncMock(return_value=REGISTERED)
    await adapter.proof_store.save(_stored_proof())
    try:
        ok = await adapter.handle_challenge(_request())
        assert "trust_level" not in ok["result"]["proof_data"]["task"]
        missing = await adapter.handle_challenge(
            _request(task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44")
        )
        assert missing["error"]["code"] == -32001
        record = await adapter.on_challenge(TASK_ID)
        assert "trust_level" not in record["proof_data"]["task"]
    finally:
        await adapter.proof_store.stop()
