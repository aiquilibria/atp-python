"""Response context and inline verification (spec v0.2.1 §7.3, §8.2 step 4)."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPNetworkError
from atp.core.proof import build_invocation, build_outcome, build_proof, build_response_context

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
SYSTEM_URI = "https://exchange.example.com/systems/a1b2b3"


def _proof(**outcome_extras):
    outcome = build_outcome("Diagnosis: stable")
    outcome["result"].update(outcome_extras)
    return build_proof(
        system_uri=SYSTEM_URI,
        task_id=TASK_ID,
        invocation=build_invocation("q"),
        outcome=outcome,
        ttl_seconds=3600,
    )


def _client(proof) -> ATPClient:
    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    commit = SimpleNamespace(proof_sketch=proof.to_sketch())
    client.get_commit_by_system_and_task = AsyncMock(return_value=commit)
    client.get_commit = AsyncMock(return_value=commit)
    return client


def test_response_context_carries_recorded_outcome():
    proof = _proof(artifacts={"chart": "c1"})
    context = build_response_context(proof)
    assert context == {
        "atp_metadata": {"responder_system_uri": SYSTEM_URI, "responder_task_id": TASK_ID},
        "outcome": proof.outcome,
    }
    # Extra members travel with the outcome — it is the recorded object.
    assert context["outcome"]["result"]["artifacts"] == {"chart": "c1"}


async def test_inline_verification_of_received_outcome():
    proof = _proof(artifacts={"chart": "c1"})
    client = _client(proof)
    verified, _, dependency = await client.verify_response_context(build_response_context(proof))
    assert verified
    client.get_commit_by_system_and_task.assert_awaited_once_with("a1b2b3", TASK_ID)
    entry = dependency.to_proof_entry()
    assert entry["system_uri"] == SYSTEM_URI and entry["task_id"] == TASK_ID
    assert entry["evaluations"][0]["evaluation_type"] == "integrity"
    assert entry["evaluations"][0]["evaluation_result"] == "verified"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o["result"].update(response="Diagnosis: critical"),
        lambda o: o["result"].pop("artifacts"),  # a verifier must not drop members
        lambda o: o["result"].update(extra=None),  # nor may a responder add them
    ],
    ids=["changed", "member-removed", "member-added"],
)
async def test_altered_outcome_is_compromised(mutate):
    proof = _proof(artifacts={"chart": "c1"})
    context = build_response_context(proof)
    context["outcome"] = {**context["outcome"], "result": dict(context["outcome"]["result"])}
    mutate(context["outcome"])
    verified, message, dependency = await _client(proof).verify_response_context(context)
    assert not verified
    assert "outcome hash" in message.lower()
    assert dependency.evaluations[0].evaluation_result == "compromised"


async def test_response_without_recorded_outcome_is_not_verified():
    proof = _proof()
    context = build_response_context(proof)
    context["result"] = context.pop("outcome")["result"]  # domain payload only
    verified, _, _ = await _client(proof).verify_response_context(context)
    assert not verified


async def test_exchange_unreachable_gives_no_verdict():
    proof = _proof()
    client = _client(proof)
    client.get_commit_by_system_and_task = AsyncMock(side_effect=ATPNetworkError("down"))
    verified, _, dependency = await client.verify_response_context(build_response_context(proof))
    assert not verified and dependency is None


async def test_verify_response_hashes_the_outcome_object_and_rejects_text():
    proof = _proof()
    client = _client(proof)
    assert await client.verify_response("commit-1", proof.outcome)
    with pytest.raises(TypeError, match="outcome object"):
        await client.verify_response("commit-1", "Diagnosis: stable")


@pytest.mark.parametrize(
    "bind",
    [
        lambda c: {"content": [], "_meta": {"_atp_task_id": TASK_ID, "atp/response": c}},
        lambda c: {"kind": "message", "parts": [], "metadata": {"atp/response": c}},
        lambda c: {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [], "_meta": {"atp/response": c}},
        },
    ],
    ids=["mcp-call-tool-result", "a2a-reply", "json-rpc-envelope"],
)
async def test_response_binding_of_mcp_and_a2a(bind):
    """§7.5 response binding: _meta["atp/response"] and metadata["atp/response"]."""
    from atp.core.proof import response_context_of

    proof = _proof()
    context = build_response_context(proof)
    assert response_context_of(bind(context)) == context
    verified, _, _ = await _client(proof).verify_response_context(bind(context))
    assert verified
    assert response_context_of({"_meta": {"atp/response": "x"}}) is None
