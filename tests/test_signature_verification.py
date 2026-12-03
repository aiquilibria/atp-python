"""Commit countersignature verification against the spec v0.2.1 vectors (§5.5, §11.4).

Signatures are reproduced from the vectors' Ed25519 seed with ``cryptography`` and
verified with the SDK (PyNaCl), so the check is real end to end — no mocks.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import base58
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from atp.core import ATPClient, ATPConfig
from atp.core.countersignature import countersignature_message, verify_countersignature
from atp.core.hashing import compute_proof_hash
from atp.core.models import (
    ATPMetadata,
    Commit,
    CommitResponse,
    CommitStatus,
    Cryptography,
    ProofSketch,
)

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "vectors_v0.2.1.json").read_text(encoding="utf-8")
)
CS = VECTORS["countersignature"]
CASES = CS["cases"]
PUBLIC_KEY = CS["public_key_hex"]
PROOF_HASH_CASES = {c["proof_hash"]: c for c in VECTORS["proof_hash"]}

# A different, valid Ed25519 key for the wrong-key negative case.
OTHER_PUBLIC_KEY = (
    Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))).public_key().public_bytes_raw().hex()
)


def _flip_hex(s: str) -> str:
    return ("0" if s[0] != "0" else "1") + s[1:]


def _verify(case: dict, **overrides) -> bool:
    args = {
        "commit_id": case["commit_id"],
        "task_id": case["task_id"],
        "system_id": case["system_id"],
        "proof_hash": case["proof_hash"],
        "cataloged_at": case["cataloged_at"],
        "signature": case["signature"],
        "public_key": PUBLIC_KEY,
    }
    args.update(overrides)
    return verify_countersignature(**args)


# ---------------------------------------------------------------------------
# Vector reproduction
# ---------------------------------------------------------------------------


def test_public_key_from_seed():
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(CS["private_key_seed_hex"]))
    assert key.public_key().public_bytes_raw().hex() == PUBLIC_KEY
    assert CS["algorithm"] == "Ed25519"


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_message_and_signature_reproduce(case):
    message = countersignature_message(
        case["commit_id"],
        case["task_id"],
        case["system_id"],
        case["proof_hash"],
        case["cataloged_at"],
    )
    assert message == case["message"]
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(CS["private_key_seed_hex"]))
    assert base58.b58encode(key.sign(message.encode("utf-8"))).decode() == case["signature"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_signature_verifies(case):
    assert _verify(case)


# ---------------------------------------------------------------------------
# Negative cases (vectors["countersignature"]["negative"])
# ---------------------------------------------------------------------------

NEGATIVE = {n["mutate"]: n for n in CS["negative"]}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_tampered_proof_hash_is_invalid(case):
    assert NEGATIVE["proof_hash"]["expect"] == "invalid"
    assert not _verify(case, proof_hash=_flip_hex(case["proof_hash"]))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_tampered_cataloged_at_is_invalid(case):
    assert NEGATIVE["cataloged_at"]["expect"] == "invalid"
    assert not _verify(case, cataloged_at="2026-02-07T10:30:01Z")


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_reformatted_cataloged_at_is_invalid(case):
    # Same instant, different spelling: the signature covers the exact string.
    respelled = datetime.fromisoformat(case["cataloged_at"].replace("Z", "+00:00")).isoformat()
    assert not _verify(case, cataloged_at=respelled)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_wrong_public_key_is_invalid(case):
    assert NEGATIVE["public_key"]["expect"] == "invalid"
    assert not _verify(case, public_key=OTHER_PUBLIC_KEY)


@pytest.mark.parametrize(
    "overrides",
    [
        {"signature": "not-base58-0OIl"},
        {"signature": base58.b58encode(b"short").decode()},
        {"public_key": "zz" * 32},
        {"public_key": PUBLIC_KEY[:-2]},
    ],
)
def test_malformed_encodings_are_invalid(overrides):
    assert not _verify(CASES[0], **overrides)


# ---------------------------------------------------------------------------
# ATPClient.verify_signature over Commit / CommitResponse
# ---------------------------------------------------------------------------


def _client() -> ATPClient:
    return ATPClient(ATPConfig(api_key="test-key", exchange_url="https://exchange.example.com"))


def _api_commit(case: dict) -> dict:
    """An Exchange GET /commits/{id} body whose sketch reproduces the vector proof_hash."""
    ph = PROOF_HASH_CASES[case["proof_hash"]]
    return {
        "id": case["commit_id"],
        "system_id": case["system_id"],
        "task_id": case["task_id"],
        "proof_sketch": {
            "atp_metadata": {
                "spec_version": "0.2.1",
                "spec_uri": "https://agenttrustprotocol.org/spec/v0.2",
                "system_uri": ph["system_uri"],
                "system_type": "agent",
                "task_id": ph["task_id"],
            },
            "dependencies": [],
            "cryptography": {
                "algorithm": "SHA-256",
                "invocation_hash": ph["invocation_hash"],
                "outcome_hash": ph["outcome_hash"],
                "dependencies_hash": ph["dependencies_hash"],
            },
            "timestamp": ph["timestamp"],
        },
        "status": "confirmed",
        "signature": case["signature"],
        "cataloged_at": case["cataloged_at"],
        "created_at": case["cataloged_at"],
    }


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_commit_proof_hash_matches_vector(case):
    commit = Commit.from_api_response(_api_commit(case))
    assert compute_proof_hash(commit.proof_sketch) == case["proof_hash"]
    assert commit.cataloged_at_raw == case["cataloged_at"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_client_verifies_commit(case):
    commit = Commit.from_api_response(_api_commit(case))
    assert _client().verify_signature(commit, PUBLIC_KEY)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_client_rejects_wrong_key(case):
    commit = Commit.from_api_response(_api_commit(case))
    assert not _client().verify_signature(commit, OTHER_PUBLIC_KEY)


def test_client_rejects_tampered_sketch():
    body = _api_commit(CASES[0])
    body["proof_sketch"]["cryptography"]["outcome_hash"] = "sha256:" + "0" * 64
    assert not _client().verify_signature(Commit.from_api_response(body), PUBLIC_KEY)


def test_client_falls_back_to_canonical_cataloged_at():
    # A Commit built in code (no raw string) uses the canonical form, not isoformat().
    commit = Commit.from_api_response(_api_commit(CASES[0])).model_copy(
        update={"cataloged_at_raw": None}
    )
    assert commit.cataloged_at == datetime(2026, 2, 7, 10, 30, 0, 410000, tzinfo=UTC)
    assert _client().verify_signature(commit, PUBLIC_KEY)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_client_verifies_commit_response(case):
    receipt = CommitResponse(
        commit_id=case["commit_id"],
        system_id=case["system_id"],
        task_id=case["task_id"],
        status="confirmed",
        signature=case["signature"],
        cataloged_at=datetime.fromisoformat(case["cataloged_at"]),
        cataloged_at_raw=case["cataloged_at"],
        created_at=datetime.fromisoformat(case["cataloged_at"]),
        message="ok",
        proof_hash=case["proof_hash"],
    )
    assert _client().verify_signature(receipt, PUBLIC_KEY)
    assert not _client().verify_signature(receipt, OTHER_PUBLIC_KEY)


def test_commit_response_without_proof_hash_is_rejected():
    receipt = CommitResponse(
        commit_id=CASES[0]["commit_id"],
        system_id="a1b2b3",
        task_id=CASES[0]["task_id"],
        status="confirmed",
        signature=CASES[0]["signature"],
        cataloged_at_raw=CASES[0]["cataloged_at"],
        created_at=datetime.now(UTC),
        message="ok",
    )
    with pytest.raises(ValueError, match="proof_hash"):
        _client().verify_signature(receipt, PUBLIC_KEY)


def test_missing_signature_or_key_is_an_error():
    commit = Commit.from_api_response(_api_commit(CASES[0]))
    with pytest.raises(ValueError, match="public key"):
        _client().verify_signature(commit, None)
    with pytest.raises(ValueError, match="signature"):
        _client().verify_signature(commit.model_copy(update={"signature": None}), PUBLIC_KEY)


# ---------------------------------------------------------------------------
# Model structure
# ---------------------------------------------------------------------------


def _make_proof_sketch() -> ProofSketch:
    return ProofSketch(
        atp_metadata=ATPMetadata(
            system_uri="http://localhost:8080/systems/sys_test",
            system_type="agent",
            task_id=str(uuid4()),
        ),
        cryptography=Cryptography(
            invocation_hash="sha256:" + "a" * 64,
            outcome_hash="sha256:" + "b" * 64,
            dependencies_hash="sha256:" + "c" * 64,
        ),
        timestamp=datetime.now(UTC),
    )


def test_commit_without_signature():
    commit = Commit(
        id=uuid4(),
        system_id="sys_test",
        task_id=uuid4(),
        proof_sketch=_make_proof_sketch(),
        status=CommitStatus.CONFIRMED,
        created_at=datetime.now(UTC),
    )
    assert commit.signature is None
    assert commit.cataloged_at is None
    assert not hasattr(commit, "blocktime")


def test_commit_status_enum():
    assert CommitStatus.CONFIRMED == "confirmed"
    assert CommitStatus.FAILED == "failed"
    assert not hasattr(CommitStatus, "PENDING"), "commits are always confirmed immediately"


def test_commit_from_api_response_accepts_string_sketch():
    body = _api_commit(CASES[0])
    body["proof_sketch"] = json.dumps(body["proof_sketch"])
    commit = Commit.from_api_response(body)
    assert isinstance(commit.id, UUID)
    assert isinstance(commit.task_id, UUID)
    assert commit.status == CommitStatus.CONFIRMED
    assert commit.proof_sketch.atp_metadata.system_type == "agent"
