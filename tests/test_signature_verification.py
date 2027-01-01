"""Commit countersignature verification (spec v0.3 §11.4).

The Exchange countersigns with ML-DSA-65 and publishes its keys at ``/exchange/keys``.
The commits reuse the v0.2.1 vectors' identifiers and ``proof_hash`` cases (§5.5 is
unchanged); signatures are made here with a fixed-seed ML-DSA-65 key and verified with
the SDK, so the check is real end to end — no mocks.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.countersignature import countersignature_message, verify_countersignature
from atp.core.hashing import compute_proof_hash
from atp.core.identity import RegisteredKey, parse_key_list
from atp.core.keys import ML_DSA_87, SigningKey, b64url_encode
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
CASES = VECTORS["countersignature"]["cases"]
PROOF_HASH_CASES = {c["proof_hash"]: c for c in VECTORS["proof_hash"]}

KID = "exchange-2026-12"
EXCHANGE_KEY = SigningKey(bytes(range(32)), kid=KID)
OTHER_KEY = SigningKey(bytes(range(1, 33)), kid=KID)
VALID_FROM = datetime(2026, 1, 1, tzinfo=UTC)


def _keys(key: SigningKey = EXCHANGE_KEY, **validity) -> list[RegisteredKey]:
    entry = {**key.public_key.to_jwk(key.kid), "valid_from": "2026-01-01T00:00:00Z", **validity}
    return parse_key_list({"keys": [entry]})


KEYS = _keys()
OTHER_KEYS = _keys(OTHER_KEY)


def _sign(case: dict, key: SigningKey = EXCHANGE_KEY) -> dict:
    message = countersignature_message(
        case["commit_id"],
        case["task_id"],
        case["system_id"],
        case["proof_hash"],
        case["cataloged_at"],
    )
    return {"alg": key.alg, "kid": key.kid, "sig": b64url_encode(key.sign(message.encode()))}


SIGNATURES = {c["cataloged_at"]: _sign(c) for c in CASES}


def _flip_hex(s: str) -> str:
    return ("0" if s[0] != "0" else "1") + s[1:]


def _verify(case: dict, **overrides) -> bool:
    args = {
        "commit_id": case["commit_id"],
        "task_id": case["task_id"],
        "system_id": case["system_id"],
        "proof_hash": case["proof_hash"],
        "cataloged_at": case["cataloged_at"],
        "signature": SIGNATURES[case["cataloged_at"]],
        "exchange_keys": KEYS,
    }
    args.update(overrides)
    return verify_countersignature(**args)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_message_matches_vector(case):
    message = countersignature_message(
        case["commit_id"],
        case["task_id"],
        case["system_id"],
        case["proof_hash"],
        case["cataloged_at"],
    )
    assert message == case["message"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_signature_verifies(case):
    assert _verify(case)


# ---------------------------------------------------------------------------
# Negative cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_tampered_proof_hash_is_invalid(case):
    assert not _verify(case, proof_hash=_flip_hex(case["proof_hash"]))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_tampered_cataloged_at_is_invalid(case):
    assert not _verify(case, cataloged_at="2026-02-07T10:30:01Z")


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_reformatted_cataloged_at_is_invalid(case):
    # Same instant, different spelling: the signature covers the exact string.
    respelled = datetime.fromisoformat(case["cataloged_at"].replace("Z", "+00:00")).isoformat()
    assert not _verify(case, cataloged_at=respelled)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_wrong_key_is_invalid(case):
    assert not _verify(case, exchange_keys=OTHER_KEYS)


def test_unknown_kid_is_invalid():
    signature = {**SIGNATURES[CASES[0]["cataloged_at"]], "kid": "exchange-2025-01"}
    assert not _verify(CASES[0], signature=signature)


def test_key_outside_its_validity_period_is_invalid():
    case = CASES[0]
    assert not _verify(case, exchange_keys=_keys(valid_from="2026-03-01T00:00:00Z"))
    assert not _verify(case, exchange_keys=_keys(valid_until="2026-02-01T00:00:00Z"))
    assert _verify(case, exchange_keys=_keys(valid_until="2026-03-01T00:00:00Z"))


def test_other_algorithms_are_invalid():
    # §11.4: the Exchange signs with ML-DSA-65; a valid ML-DSA-87 signature is refused.
    key87 = SigningKey(bytes(range(32)), alg=ML_DSA_87, kid=KID)
    case = CASES[0]
    assert not _verify(case, signature=_sign(case, key87), exchange_keys=_keys(key87))


def test_v0_2_ed25519_signature_does_not_verify():
    # §13.3: v0.2 Ed25519 countersignatures do not carry over to v0.3.
    assert not _verify(CASES[0], signature=CASES[0]["signature"])


@pytest.mark.parametrize(
    "signature",
    [
        None,
        {"alg": "ML-DSA-65", "kid": KID},
        {"alg": "ML-DSA-65", "kid": KID, "sig": "not base64url!"},
        {"alg": "ML-DSA-65", "kid": KID, "sig": b64url_encode(b"short")},
        {"alg": "Ed25519", "kid": KID, "sig": b64url_encode(bytes(64))},
    ],
)
def test_malformed_signatures_are_invalid(signature):
    assert not _verify(CASES[0], signature=signature)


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
        "signature": SIGNATURES[case["cataloged_at"]],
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
    assert _client().verify_signature(commit, KEYS)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_client_rejects_wrong_key(case):
    commit = Commit.from_api_response(_api_commit(case))
    assert not _client().verify_signature(commit, OTHER_KEYS)


def test_client_rejects_tampered_sketch():
    body = _api_commit(CASES[0])
    body["proof_sketch"]["cryptography"]["outcome_hash"] = "sha256:" + "0" * 64
    assert not _client().verify_signature(Commit.from_api_response(body), KEYS)


def test_client_falls_back_to_canonical_cataloged_at():
    # A Commit built in code (no raw string) uses the canonical form, not isoformat().
    commit = Commit.from_api_response(_api_commit(CASES[0])).model_copy(
        update={"cataloged_at_raw": None}
    )
    assert commit.cataloged_at == datetime(2026, 2, 7, 10, 30, 0, 410000, tzinfo=UTC)
    assert _client().verify_signature(commit, KEYS)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["cataloged_at"])
def test_client_verifies_commit_response(case):
    receipt = CommitResponse(
        commit_id=case["commit_id"],
        system_id=case["system_id"],
        task_id=case["task_id"],
        status="confirmed",
        signature=SIGNATURES[case["cataloged_at"]],
        cataloged_at=datetime.fromisoformat(case["cataloged_at"]),
        cataloged_at_raw=case["cataloged_at"],
        created_at=datetime.fromisoformat(case["cataloged_at"]),
        message="ok",
        proof_hash=case["proof_hash"],
    )
    assert _client().verify_signature(receipt, KEYS)
    assert not _client().verify_signature(receipt, OTHER_KEYS)


def test_commit_response_without_proof_hash_is_rejected():
    receipt = CommitResponse(
        commit_id=CASES[0]["commit_id"],
        system_id="a1b2b3",
        task_id=CASES[0]["task_id"],
        status="confirmed",
        signature=SIGNATURES[CASES[0]["cataloged_at"]],
        cataloged_at_raw=CASES[0]["cataloged_at"],
        created_at=datetime.now(UTC),
        message="ok",
    )
    with pytest.raises(ValueError, match="proof_hash"):
        _client().verify_signature(receipt, KEYS)


def test_missing_signature_is_an_error():
    commit = Commit.from_api_response(_api_commit(CASES[0]))
    with pytest.raises(ValueError, match="signature"):
        _client().verify_signature(commit.model_copy(update={"signature": None}), KEYS)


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
