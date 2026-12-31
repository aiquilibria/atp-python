"""Challenger side of atp.challenge (spec v0.2.1 §12.2): one Proof shape, error codes,
and the "cannot produce a committed Proof" condition."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPChallengeError, ATPNetworkError, ATPNotFoundError
from atp.core.models import Proof, System
from tests.core._factory import make_proof

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
TARGET = "a1b2b3"


def _client() -> ATPClient:
    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    client._registered_systems = {"me": "c9d8e7"}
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
    crypto = (proof or {}).get("cryptography", {})
    return SimpleNamespace(
        proof_sketch=SimpleNamespace(
            atp_metadata=SimpleNamespace(task_id=TASK_ID),
            cryptography=SimpleNamespace(**crypto),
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
        await client.challenge("https://agent.example.com", TASK_ID)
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
        received, verified, _ = await client.challenge("https://agent.example.com", TASK_ID)
    assert isinstance(received, Proof)
    assert verified
    assert received.model_dump(mode="json") == raw
    client.report_assessment.assert_awaited_once()


async def test_exchange_unreachable_during_verification_reports_nothing():
    raw = make_proof(task_id=TASK_ID).model_dump(mode="json")
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(side_effect=ATPNetworkError("down"))
    with _agent_answers({"jsonrpc": "2.0", "result": raw, "id": 1}):
        _, verified, _ = await client.challenge("https://agent.example.com", TASK_ID)
    assert not verified
    client.report_assessment.assert_not_awaited()
