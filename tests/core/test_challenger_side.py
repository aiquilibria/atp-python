"""Challenger side of atp.challenge (spec v0.2.1 §12.2): one Proof shape, error codes,
and the "cannot produce a committed Proof" condition."""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPChallengeError, ATPNetworkError, ATPNotFoundError
from atp.core.identity import RegisteredKey, StaticResolver
from atp.core.models import Proof, System
from atp.core.signed_requests import RequestVerifier, from_jsonrpc_params
from tests.conftest import TEST_SIGNING_KEY
from tests.core._factory import make_proof, sketch_of

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
TARGET = "a1b2b3"
CALLER_TASK = "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"
X = "did:web:exchange.example.com:systems:"


def _client() -> ATPClient:
    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    client._registered_systems = {"me": "c9d8e7"}
    client._system_uris = {"c9d8e7": "https://exchange.example.com/systems/c9d8e7"}
    client.get_system = AsyncMock(side_effect=_system)
    client.report_assessment = AsyncMock()
    return client


def _system(system_id: str, ttl: int | None = 90 * 86400) -> System:
    return System(
        system_id=system_id,
        type="agent",
        name=system_id,
        created_at=datetime.now(UTC),
        proof_ttl_seconds=ttl,
    )


def _commit(proof: dict | None = None, timestamp: datetime | None = None):
    if proof is not None:
        return SimpleNamespace(
            proof_sketch=sketch_of(proof), status=SimpleNamespace(value="confirmed")
        )
    return SimpleNamespace(
        proof_sketch=SimpleNamespace(
            atp_metadata=SimpleNamespace(task_id=TASK_ID),
            cryptography=SimpleNamespace(),
            timestamp=timestamp or datetime.now(UTC),
        ),
        status=SimpleNamespace(value="confirmed"),
    )


def _agent_answers(body: dict):
    """Patch the agent-facing HTTP client to answer every POST with ``body``."""
    real = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=body))
    return patch(
        "atp.core.client.httpx.AsyncClient",
        lambda **kwargs: real(transport=transport, **kwargs),
    )


# ---------------------------------------------------------------------------
# committed_within_retention
# ---------------------------------------------------------------------------


async def test_within_retention_when_committed_recently():
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_commit())
    assert await client.committed_within_retention(TARGET, TASK_ID) is True


async def test_not_within_retention_after_window():
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(
        return_value=_commit(timestamp=datetime.now(UTC) - timedelta(days=91))
    )
    assert await client.committed_within_retention(TARGET, TASK_ID) is False


async def test_not_within_retention_when_never_committed():
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(side_effect=ATPNotFoundError("none"))
    assert await client.committed_within_retention(TARGET, TASK_ID) is False


async def test_undetermined_without_registered_ttl_or_exchange():
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_commit())
    client.get_system = AsyncMock(return_value=_system(TARGET, ttl=None))
    assert await client.committed_within_retention(TARGET, TASK_ID) is None
    client.get_commit_by_system_and_task = AsyncMock(side_effect=ATPNetworkError("down"))
    assert await client.committed_within_retention(TARGET, TASK_ID) is None


# ---------------------------------------------------------------------------
# challenge()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("code", [-32001, -32002])
async def test_missing_committed_proof_is_reported_not_assessed(code):
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_commit())
    body = {"jsonrpc": "2.0", "error": {"code": code, "message": "gone"}, "id": 1}
    with _agent_answers(body), pytest.raises(ATPChallengeError) as info:
        await client.challenge("https://agent.example.com", TASK_ID, target_system_id=TARGET)
    assert info.value.code == code
    assert info.value.unproducible is True
    client.report_assessment.assert_not_awaited()  # a reported condition only


async def test_error_without_target_system_leaves_condition_undetermined():
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock()
    body = {"jsonrpc": "2.0", "error": {"code": -32001, "message": "nf"}, "id": 1}
    with _agent_answers(body), pytest.raises(ATPChallengeError) as info:
        await client.challenge("https://agent.example.com", TASK_ID, target_did=f"{X}{TARGET}")
    assert info.value.unproducible is None
    client.get_commit_by_system_and_task.assert_not_awaited()


@pytest.mark.parametrize("code", [-32003, -32004, -32005])
async def test_denials_carry_their_code(code):
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock()
    body = {"jsonrpc": "2.0", "error": {"code": code, "message": "no"}, "id": 1}
    with _agent_answers(body), pytest.raises(ATPChallengeError) as info:
        await client.challenge("https://agent.example.com", TASK_ID, target_system_id=TARGET)
    assert info.value.code == code
    assert info.value.unproducible is None
    client.get_commit_by_system_and_task.assert_not_awaited()


async def test_challenge_returns_full_proof_and_reports_verdict():
    proof = make_proof(task_id=TASK_ID, system_uri=f"https://exchange.example.com/systems/{TARGET}")
    raw = proof.model_dump(mode="json")
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_commit(raw))
    with _agent_answers({"jsonrpc": "2.0", "result": raw, "id": 1}):
        received, verified, _ = await client.challenge(
            "https://agent.example.com", TASK_ID, target_system_id=TARGET
        )
    assert isinstance(received, Proof)
    assert verified
    assert received.model_dump(mode="json") == raw
    client.report_assessment.assert_awaited_once()
    # §9.3: the evidence is the Proof the Challenge returned, as received.
    assert client.report_assessment.call_args.kwargs["evidence"] == raw


async def test_exchange_unreachable_during_verification_reports_nothing():
    raw = make_proof(task_id=TASK_ID).model_dump(mode="json")
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(side_effect=ATPNetworkError("down"))
    with _agent_answers({"jsonrpc": "2.0", "result": raw, "id": 1}):
        _, verified, _ = await client.challenge(
            "https://agent.example.com", TASK_ID, target_system_id=TARGET
        )
    assert not verified
    client.report_assessment.assert_not_awaited()


# ---------------------------------------------------------------------------
# The Challenge is a signed request (§7.5, §10, §12.2)
# ---------------------------------------------------------------------------


async def test_challenge_is_signed_for_its_target():
    sent = []
    real = httpx.AsyncClient

    def answer(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"jsonrpc": "2.0", "error": {"code": -32001}, "id": 1})

    transport = httpx.MockTransport(answer)
    client = _client()
    with patch("atp.core.client.httpx.AsyncClient", lambda **kw: real(transport=transport, **kw)):
        with pytest.raises(ATPChallengeError):
            await client.challenge(
                "https://agent.example.com",
                TASK_ID,
                assessor_task_id=CALLER_TASK,
                target_did=X + TARGET,
            )
    params = sent[0]["params"]
    assert sent[0]["method"] == "atp.challenge" and params["task_id"] == TASK_ID
    assert "challenger" not in params  # the invocation's iss identifies the challenger
    resolver = StaticResolver({X + "c9d8e7": [RegisteredKey("k1", TEST_SIGNING_KEY.public_key)]})
    verified = await RequestVerifier(resolver, X + TARGET).verify(
        from_jsonrpc_params(params), args={"task_id": TASK_ID}
    )
    inv = verified.invocation
    assert inv.iss == X + "c9d8e7" and inv.sub == X + TARGET and inv.cmd == "/atp/challenge"
    assert inv.prf == [] and inv.exp - inv.iat == 300
    assert verified.caller_task_id == CALLER_TASK


async def test_challenge_needs_its_target():
    with pytest.raises(ValueError, match="target"):
        await _client().challenge("https://agent.example.com", TASK_ID)


async def test_challenge_needs_a_registered_system():
    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    with pytest.raises(RuntimeError, match="register_system"):
        await client.challenge("https://agent.example.com", TASK_ID, target_system_id=TARGET)


async def test_challenge_and_verify_signs_for_the_dependency():
    from atp.core.utils import challenge_and_verify, pre_challenge_dependencies

    sent = []
    real = httpx.AsyncClient

    def answer(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"jsonrpc": "2.0", "error": {"code": -32001}, "id": 1})

    transport = httpx.MockTransport(answer)
    client = _client()
    with patch("httpx.AsyncClient", lambda **kw: real(transport=transport, **kw)):
        _, verified, message = await challenge_and_verify(
            client,
            "https://agent.example.com",
            TASK_ID,
            target_system_uri=f"https://exchange.example.com/systems/{TARGET}",
            caller_task_id=CALLER_TASK,
        )
        assert not verified and "Challenge failed" in message
        _, verified, message = await challenge_and_verify(
            client, "https://agent.example.com", TASK_ID
        )
        assert not verified and "System URI" in message
        found: list = []
        await pre_challenge_dependencies(
            client,
            found,
            [{"task_id": TASK_ID, "challenge_url": "https://agent.example.com"}],
        )
    assert len(sent) == 1 and found == []
    signed = from_jsonrpc_params(sent[0]["params"])
    resolver = StaticResolver({X + "c9d8e7": [RegisteredKey("k1", TEST_SIGNING_KEY.public_key)]})
    verified_request = await RequestVerifier(resolver, X + TARGET).verify(
        signed, args={"task_id": TASK_ID}
    )
    assert verified_request.caller_task_id == CALLER_TASK


# ---------------------------------------------------------------------------
# The evidence of a finding (spec v0.3 §5.1, §12.2)
# ---------------------------------------------------------------------------


def _finding(recorded_at: datetime, evidence: str = "sha256:" + "a" * 64, task_id=TASK_ID):
    """An assessment as read from the Exchange that cites TASK_ID's Proof as evidence."""
    return {
        "assessor_system_id": TARGET,
        "assessor_task_id": task_id,
        "evidence_hash": evidence,
        "recorded_at": recorded_at.isoformat().replace("+00:00", "Z"),
    }


@pytest.mark.parametrize(
    "recorded_ago, expected",
    [
        (5, True),  # the finding restarted the window: it ends in 5 s
        (15, False),  # restarted, and ended 5 s ago
        (None, False),  # the commitment alone: ended 10 s ago (lenient)
    ],
)
async def test_the_window_counts_the_finding_that_reached_the_task(recorded_ago, expected):
    """Retention 10 s; committed 20 s ago. A challenger that holds a finding citing the
    Proof counts its recorded_at; one that does not counts the commitment alone."""
    now = datetime.now(UTC)
    client = _client()
    client.get_system = AsyncMock(return_value=_system(TARGET, ttl=10))
    client.get_commit_by_system_and_task = AsyncMock(
        return_value=_commit(timestamp=now - timedelta(seconds=20))
    )
    findings = [_finding(now - timedelta(seconds=recorded_ago))] if recorded_ago else None
    assert await client.committed_within_retention(TARGET, TASK_ID, findings=findings) is expected
    body = {"jsonrpc": "2.0", "error": {"code": -32002, "message": "expired"}, "id": 1}
    with _agent_answers(body), pytest.raises(ATPChallengeError) as info:
        await client.challenge(
            "https://agent.example.com",
            TASK_ID,
            target_system_id=None if findings else TARGET,
            target_did=f"{X}{TARGET}",
            findings=findings,
        )
    assert info.value.unproducible is expected


async def test_a_finding_on_another_task_is_not_counted():
    now = datetime.now(UTC)
    client = _client()
    client.get_system = AsyncMock(return_value=_system(TARGET, ttl=10))
    client.get_commit_by_system_and_task = AsyncMock(
        return_value=_commit(timestamp=now - timedelta(seconds=20))
    )
    other = _finding(now, task_id=CALLER_TASK)
    assert await client.committed_within_retention(TARGET, TASK_ID, findings=[other]) is False


@pytest.mark.parametrize("recorded_ago, expected", [(5, True), (15, False)])
async def test_no_answer_within_the_window_is_unproducible(recorded_ago, expected):
    now = datetime.now(UTC)
    client = _client()
    client.get_system = AsyncMock(return_value=_system(TARGET, ttl=10))
    client.get_commit_by_system_and_task = AsyncMock(
        return_value=_commit(timestamp=now - timedelta(seconds=20))
    )
    real = httpx.AsyncClient

    def refuse(request):
        raise httpx.ConnectError("connection refused", request=request)

    transport = httpx.MockTransport(refuse)
    with (
        patch(
            "atp.core.client.httpx.AsyncClient",
            lambda **kwargs: real(transport=transport, **kwargs),
        ),
        pytest.raises(ATPNetworkError) as info,
    ):
        await client.challenge(
            "https://agent.example.com",
            TASK_ID,
            target_did=f"{X}{TARGET}",
            findings=[_finding(now - timedelta(seconds=recorded_ago))],
        )
    assert info.value.unproducible is expected


async def test_the_proof_returned_must_be_the_evidence():
    """The finding's evidence_hash is the hash of the Proof as stored: a Proof that
    verifies against its commitment but hashes otherwise is not the evidence."""
    from atp.core.assessment_signature import evidence_hash

    proof = make_proof(task_id=TASK_ID, system_uri=f"https://exchange.example.com/systems/{TARGET}")
    raw = proof.model_dump(mode="json")
    now = datetime.now(UTC)
    for evidence, expected in [(evidence_hash(raw), True), ("sha256:" + "0" * 64, False)]:
        client = _client()
        client.get_commit_by_system_and_task = AsyncMock(return_value=_commit(raw))
        with _agent_answers({"jsonrpc": "2.0", "result": raw, "id": 1}):
            _, verified, message = await client.challenge(
                "https://agent.example.com",
                TASK_ID,
                target_did=f"{X}{TARGET}",
                findings=[_finding(now, evidence)],
            )
        assert verified is expected, message
