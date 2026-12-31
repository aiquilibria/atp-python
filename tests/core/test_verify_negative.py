"""Negative-path verification tests: the challenge-verify flow must reject
records tampered after commitment and proofs that diverge from their
committed sketch.

These exercise the record-integrity boundary: a record modified after the
fact fails hash verification (locally, before any Exchange round-trip); a
disclosed proof inconsistent with the committed sketch fails Exchange
consistency; and an intact record verifies — including one that faithfully
records a wrong answer, whose correctness is Quality's concern, not
Integrity's.

Verification hashes the received JSON exactly as received (spec v0.2.1 §5.1):
an extra member is covered by the hash, and nothing is normalized.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.hashing import compute_dependencies_hash, hash_with_prefix
from atp.core.models import Dependency
from tests.core._factory import make_proof

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"


def _received_proof(response_text: str = "4", dependencies=None) -> dict:
    """The full Proof as a challenger receives it: raw JSON."""
    return make_proof(
        task_id=TASK_ID,
        response=response_text,
        system_uri="http://localhost:8080/systems/sys_test",
        dependencies=dependencies,
    ).model_dump(mode="json")


def _client() -> ATPClient:
    return ATPClient(ATPConfig(api_key="test-key", exchange_url="http://localhost:8080"))


def _mock_commit(proof: dict, status: str = "confirmed", **hash_overrides):
    crypto = {**proof["cryptography"], **hash_overrides}
    return SimpleNamespace(
        proof_sketch=SimpleNamespace(
            atp_metadata=SimpleNamespace(task_id=proof["atp_metadata"]["task_id"]),
            cryptography=SimpleNamespace(**crypto),
        ),
        status=SimpleNamespace(value=status),
    )


def _no_network(client: ATPClient) -> None:
    client.get_commit_by_system_and_task = AsyncMock(
        side_effect=AssertionError("local mismatch must short-circuit")
    )


@pytest.mark.asyncio
async def test_tampered_outcome_fails_before_any_network_call():
    proof = _received_proof()
    proof["outcome"]["result"]["response"] = "5"  # tamper after commit
    client = _client()
    _no_network(client)
    _, verified, message = await client._verify(proof)
    assert not verified
    assert "outcome hash mismatch" in message.lower()


@pytest.mark.asyncio
async def test_tampered_invocation_fails_before_any_network_call():
    proof = _received_proof()
    proof["invocation"]["input"]["query"] = "What is 3+3?"
    client = _client()
    _no_network(client)
    _, verified, message = await client._verify(proof)
    assert not verified
    assert "invocation hash mismatch" in message.lower()


@pytest.mark.asyncio
async def test_added_member_is_covered_by_the_hash():
    # Verifiers must not drop unknown members; an added one changes the hash.
    proof = _received_proof()
    proof["outcome"]["result"]["artifacts"] = {"injected": True}
    client = _client()
    _no_network(client)
    _, verified, message = await client._verify(proof)
    assert not verified
    assert "outcome hash mismatch" in message.lower()


@pytest.mark.asyncio
async def test_extra_members_recorded_at_creation_verify():
    proof = _received_proof()
    proof["outcome"]["result"]["artifacts"] = {"chart": "c1"}
    proof["invocation"]["trigger"]["source"] = "my-scheduler"  # free string
    proof["cryptography"]["outcome_hash"] = hash_with_prefix(proof["outcome"])
    proof["cryptography"]["invocation_hash"] = hash_with_prefix(proof["invocation"])
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_mock_commit(proof))
    _, verified, _ = await client._verify(proof)
    assert verified


@pytest.mark.asyncio
async def test_disclosed_proof_must_match_committed_sketch():
    proof = _received_proof()
    client = _client()
    # Internally consistent proof, but the Exchange holds a different sketch:
    # the disclosed record is not the committed one.
    client.get_commit_by_system_and_task = AsyncMock(
        return_value=_mock_commit(proof, outcome_hash="sha256:" + "0" * 64)
    )
    _, verified, message = await client._verify(proof)
    assert not verified
    assert "doesn't match atp exchange" in message.lower()


@pytest.mark.asyncio
async def test_intact_record_verifies_even_when_the_answer_is_wrong():
    # Faithfully recorded wrong answer: Integrity verifies the account,
    # not the arithmetic.
    proof = _received_proof(response_text="5")
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_mock_commit(proof))
    _, verified, _ = await client._verify(proof)
    assert verified


DEP = Dependency(
    system_uri="http://localhost:8080/systems/lab_analyzer",
    task_id="0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44",
)


@pytest.mark.asyncio
async def test_disclosed_dependencies_must_match_committed_sketch():
    proof = _received_proof(dependencies=[DEP])
    client = _client()
    # The sketch committed no dependencies; the disclosed proof declares one.
    client.get_commit_by_system_and_task = AsyncMock(
        return_value=_mock_commit(proof, dependencies_hash=compute_dependencies_hash([]))
    )
    _, verified, message = await client._verify(proof)
    assert not verified
    assert "dependencies hash" in message.lower()


@pytest.mark.asyncio
async def test_tampered_dependencies_fail_locally():
    proof = _received_proof(dependencies=[DEP])
    proof["dependencies"][0]["task_id"] = "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"
    client = _client()
    _no_network(client)
    _, verified, message = await client._verify(proof)
    assert not verified
    assert "dependencies hash mismatch" in message.lower()


@pytest.mark.asyncio
async def test_matching_dependencies_verify():
    proof = _received_proof(dependencies=[DEP])
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(return_value=_mock_commit(proof))
    _, verified, _ = await client._verify(proof)
    assert verified


@pytest.mark.asyncio
async def test_exchange_unreachable_is_not_a_verdict():
    proof = _received_proof()
    client = _client()
    client.get_commit_by_system_and_task = AsyncMock(side_effect=RuntimeError("down"))
    verified, message, definite = await client._verify_raw(proof)
    assert not verified and not definite
    assert "failed to verify" in message.lower()
