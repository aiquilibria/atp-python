"""ATP v0.3.0 (draft) Exchange vectors (spec §4.5, §4.6, §5.5, §9.3, §11.4, §11.6).

``tests/vectors/vectors_v0.3.0_exchange.json`` is copied verbatim from the specification
repository (``test-vectors/vectors_v0.3.0_exchange.json``; copied 2026-12-25 at spec
commit 4509e84, with ``context_hash`` in the v0.3 ``proof_hash``, the context cases of
§5.1 and §9.2, and the token-access shape of §8.5, SHA-256
d84a89a7c238c3c09af2ea68682cbb544e7d36347924e127dfb1642868c5b4b2), where
``test-vectors/generate_v0.3.0_exchange.py`` produces it independently of this SDK
(dilithium-py, deterministic ML-DSA). Refresh it from there; do not edit it by hand.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from atp.core.assessment_signature import (
    assessment_signature_message,
    evidence_hash,
    verify_assessment_signature,
)
from atp.core.countersignature import (
    commit_signature_message,
    countersignature_message,
    verify_commit_signature,
    verify_countersignature,
)
from atp.core.hashing import (
    JSONTextError,
    canonical_json,
    compute_classification_hash,
    compute_context_hash,
    compute_proof_hash,
    compute_sha256,
    hash_with_prefix,
    parse_json,
    proof_hash_formula,
)
from atp.core.identity import (
    did_document_url,
    did_from_system_uri,
    key_proof_message,
    keys_valid_at,
    parse_did_document,
    parse_key_list,
    registration_keys,
    verify_key_proof,
)
from atp.core.keys import SigningKey, VerifyingKey, b64url_decode, b64url_encode
from atp.core.models import sketch_from_record
from atp.core.verification import check_sketch, verify_proof

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "vectors_v0.3.0_exchange.json").read_text(encoding="utf-8")
)
SYSTEM = VECTORS["system"]
CS = VECTORS["countersignature"]
EXCHANGE_KEYS = parse_key_list(CS["exchange_keys_response"])
SYSTEM_KEY = VECTORS["registration"]["system_key"]


def test_vectors_target_spec_v0_3_0():
    assert VECTORS["spec_version"] == "0.3.0"


# ---------------------------------------------------------------------------
# Countersignature and /exchange/keys (§11.4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("entry", [CS["key"], *CS["previous_keys"]], ids=lambda e: e["kid"])
def test_exchange_keys_from_seed(entry):
    key = SigningKey(bytes.fromhex(entry["seed_hex"]), kid=entry["kid"])
    jwk = {k: v for k, v in entry["jwk"].items() if k in ("kty", "alg", "pub", "kid")}
    assert key.to_jwk() == jwk


def test_exchange_keys_response_is_a_jwk_set_with_retired_keys():
    by_kid = {k.kid: k for k in EXCHANGE_KEYS}
    assert set(by_kid) == {CS["key"]["kid"], *(k["kid"] for k in CS["previous_keys"])}
    retired = by_kid[CS["previous_keys"][0]["kid"]]
    assert retired.valid_until is not None
    assert not retired.valid_at(retired.valid_until)
    assert retired.valid_at(retired.valid_until.replace(day=1, month=11))


def _verify(case: dict, **overrides) -> bool:
    args = {
        "commit_id": case["commit_id"],
        "task_id": case["task_id"],
        "system_id": case["system_id"],
        "proof_hash": case["proof_hash"],
        "cataloged_at": case["cataloged_at"],
        "signature": case["signature"],
        "exchange_keys": EXCHANGE_KEYS,
    }
    args.update(overrides)
    return verify_countersignature(**args)


@pytest.mark.parametrize("case", CS["cases"], ids=lambda c: c["cataloged_at"])
def test_countersignatures_verify(case):
    message = countersignature_message(
        case["commit_id"],
        case["task_id"],
        case["system_id"],
        case["proof_hash"],
        case["cataloged_at"],
    )
    assert message == case["message"]
    assert _verify(case)


def test_retired_key_verifies_only_within_its_period():
    case = next(c for c in CS["cases"] if c["signature"]["kid"] != CS["key"]["kid"])
    assert _verify(case)
    # The same signature presented as made after the key's retirement fails.
    assert not _verify(case, cataloged_at="2026-12-07T10:30:00Z")


NEGATIVE = {n["mutate"]: n for n in CS["negative"]}


@pytest.mark.parametrize("case", CS["cases"], ids=lambda c: c["cataloged_at"])
def test_countersignature_negatives(case):
    assert all(n["expect"] == "invalid" for n in CS["negative"])
    flipped = ("0" if case["proof_hash"][0] != "0" else "1") + case["proof_hash"][1:]
    assert not _verify(case, proof_hash=flipped)
    assert not _verify(case, cataloged_at=case["cataloged_at"][:11] + "07:59:59Z")
    other = parse_key_list(
        [
            {
                "kty": "AKP",
                "alg": "ML-DSA-65",
                "pub": NEGATIVE["public_key"]["public_key"],
                "kid": case["signature"]["kid"],
            }
        ]
    )
    assert not _verify(case, exchange_keys=other)
    sig = case["signature"]
    truncated = {**sig, "sig": b64url_encode(b64url_decode(sig["sig"])[:-1])}
    assert not _verify(case, signature=truncated)


# ---------------------------------------------------------------------------
# Registration and key change (§4.5, §4.6)
# ---------------------------------------------------------------------------


def test_system_key_from_seed():
    key = SigningKey(bytes.fromhex(SYSTEM_KEY["seed_hex"]), kid=SYSTEM_KEY["kid"])
    assert key.public_key == VerifyingKey.from_jwk(SYSTEM_KEY["jwk"])


def test_registration_key_proof():
    reg = VECTORS["registration"]
    request = {**reg["request_without_key_proof"], "key_proof": reg["key_proof"]}
    assert key_proof_message(request).decode() == reg["message"]
    assert reg["message"] == "atp-key-proof|" + reg["canonical"]
    assert verify_key_proof(request, registration_keys(request))


def _change_keys() -> dict[str, VerifyingKey]:
    change = VECTORS["key_change"]
    return {
        SYSTEM_KEY["kid"]: VerifyingKey.from_jwk(SYSTEM_KEY["jwk"]),
        change["new_key"]["kid"]: VerifyingKey.from_jwk(change["new_key"]["jwk"]),
    }


def test_key_change_key_proof():
    change = VECTORS["key_change"]
    request = {**change["request_without_key_proof"], "key_proof": change["key_proof"]}
    assert key_proof_message(request).decode() == change["message"]
    assert verify_key_proof(request, _change_keys())


@pytest.mark.parametrize("case", VECTORS["key_change"]["negative"], ids=lambda c: c["name"])
def test_key_change_negatives(case):
    change = VECTORS["key_change"]
    request = {
        **case.get("request_without_key_proof", change["request_without_key_proof"]),
        "key_proof": case.get("key_proof", change["key_proof"]),
    }
    assert case["expect"] == "invalid"
    assert not verify_key_proof(request, _change_keys())


def test_key_history_after_the_change():
    change = VECTORS["key_change"]
    history = parse_key_list(change["key_history_after"])
    by_kid = {k.kid: k for k in history}
    retire = change["request_without_key_proof"]["retire"][0]
    old = by_kid[retire["kid"]]
    assert old.valid_until == datetime.fromisoformat(retire["valid_until"].replace("Z", "+00:00"))
    new_kid = change["new_key"]["kid"]
    assert by_kid[new_kid].key == VerifyingKey.from_jwk(change["new_key"]["jwk"])
    during = datetime(2026, 12, 5, tzinfo=UTC)
    after = datetime(2026, 12, 11, tzinfo=UTC)
    assert {k.kid for k in keys_valid_at(history, during)} == {retire["kid"], new_kid}
    assert {k.kid for k in keys_valid_at(history, after)} == {new_kid}


# ---------------------------------------------------------------------------
# did:web (§4.6)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", VECTORS["did"]["cases"], ids=lambda c: c["did"])
def test_did_cases(case):
    assert did_from_system_uri(case["system_uri"]) == case["did"]
    assert did_document_url(case["did"]) == case["document_url"]


def test_did_document():
    keys = parse_did_document(VECTORS["did"]["document"], SYSTEM["did"])
    assert [(k.kid, k.key) for k in keys] == [("k1", VerifyingKey.from_jwk(SYSTEM_KEY["jwk"]))]


# ---------------------------------------------------------------------------
# System commit signature (§5.5, §11.6)
# ---------------------------------------------------------------------------

SCS = VECTORS["system_commit_signature"]
HISTORY = parse_key_list([{**SYSTEM_KEY["jwk"], "kid": SYSTEM_KEY["kid"]}])
AT = datetime(2026, 12, 7, tzinfo=UTC)


def test_commit_signature_verifies():
    inputs = SCS["proof_hash_inputs"]
    assert (
        compute_proof_hash(
            inputs["system_uri"],
            inputs["task_id"],
            inputs["invocation_hash"],
            inputs["outcome_hash"],
            inputs["dependencies_hash"],
            inputs["timestamp"],
            inputs["classification_hash"],
            inputs["context_hash"],
        )
        == SCS["proof_hash"]
    )
    assert compute_classification_hash(inputs["classification"]) == inputs["classification_hash"]
    assert compute_context_hash(inputs["context"]) == inputs["context_hash"]
    assert commit_signature_message(SCS["proof_hash"]).decode() == SCS["message"]
    assert verify_commit_signature(
        SCS["system_signature"], SCS["proof_hash"], HISTORY, AT, did=SYSTEM["did"]
    )


@pytest.mark.parametrize("case", SCS["negative"], ids=lambda c: c["name"])
def test_commit_signature_negatives(case):
    assert case["expect"] in ("invalid", "rejected")
    assert not verify_commit_signature(
        case["system_signature"], SCS["proof_hash"], HISTORY, AT, did=SYSTEM["did"]
    )


# ---------------------------------------------------------------------------
# Signed assessments (§9.3)
# ---------------------------------------------------------------------------

AS = VECTORS["assessment_signature"]
ASSESSOR = AS["assessor"]
ASSESSOR_HISTORY = parse_key_list([{**ASSESSOR["key"]["jwk"], "kid": ASSESSOR["key"]["kid"]}])
RECEIVED = datetime(2026, 12, 7, 11, 0, 2, tzinfo=UTC)


def test_assessor_key_from_seed():
    key = SigningKey(bytes.fromhex(ASSESSOR["key"]["seed_hex"]), kid=ASSESSOR["key"]["kid"])
    assert key.public_key == VerifyingKey.from_jwk(ASSESSOR["key"]["jwk"])


@pytest.mark.parametrize("case", AS["cases"], ids=lambda c: c["name"])
def test_assessment_signature_verifies(case):
    unsigned = case["request_without_signature"]
    assert canonical_json(unsigned) == case["canonical"]
    assert assessment_signature_message(unsigned).decode() == case["message"]
    request = case["request"]
    assert request == {**unsigned, "assessor_signature": case["assessor_signature"]}
    assert assessment_signature_message(request).decode() == case["message"]
    assert verify_assessment_signature(
        request, request["assessor_signature"], ASSESSOR_HISTORY, RECEIVED, did=ASSESSOR["did"]
    )
    if "evidence_record" in case:
        assert evidence_hash(case["evidence_record"]) == unsigned["evidence_hash"]


def test_assessment_signature_of_a_seeded_key_verifies_for_any_signer():
    """A signature by the SDK over a vector request verifies (ML-DSA is hedged here)."""
    from atp.core.assessment_signature import sign_assessment

    key = SigningKey(bytes.fromhex(ASSESSOR["key"]["seed_hex"]), kid=ASSESSOR["key"]["kid"])
    unsigned = AS["cases"][0]["request_without_signature"]
    signature = sign_assessment(key, ASSESSOR["did"], unsigned)
    assert signature["kid"] == AS["cases"][0]["assessor_signature"]["kid"]
    assert verify_assessment_signature(
        unsigned, signature, ASSESSOR_HISTORY, RECEIVED, did=ASSESSOR["did"]
    )


@pytest.mark.parametrize("case", AS["negative"], ids=lambda c: c["name"])
def test_assessment_signature_negatives(case):
    assert case["expect"] in ("invalid", "rejected")
    request = case["request"]
    assert not verify_assessment_signature(
        request, request.get("assessor_signature"), ASSESSOR_HISTORY, RECEIVED, did=ASSESSOR["did"]
    )


KV = AS["key_validity"]


@pytest.mark.parametrize("case", KV["cases"], ids=lambda c: f"{c['kid']}-{c['expect']}")
def test_assessment_key_validity_at_receipt(case):
    history = parse_key_list(KV["key_history"])
    received = datetime.fromisoformat(KV["received_at"].replace("Z", "+00:00"))
    for kid, seed in KV["seeds_hex"].items():
        [entry] = [k for k in history if k.kid == kid]
        assert SigningKey(bytes.fromhex(seed), kid=kid).public_key == entry.key
    request = case["request"]
    accepted = verify_assessment_signature(
        request, request["assessor_signature"], history, received, did=ASSESSOR["did"]
    )
    assert accepted == (case["expect"] == "accepted"), case["reason"]


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@pytest.mark.parametrize("case", AS["cases"], ids=lambda c: c["name"])
def test_assessment_read_verifies_over_signed_request(case):
    read = case["read"]
    assert read["signed_request"] == case["request_without_signature"]
    assert read["assessor_signature"] == case["assessor_signature"]
    assert read.get("evidence_hash") == case["request_without_signature"].get("evidence_hash")
    assert verify_assessment_signature(
        read["signed_request"],
        read["assessor_signature"],
        ASSESSOR_HISTORY,
        _at(read["recorded_at"]),
        did=ASSESSOR["did"],
    )


@pytest.mark.parametrize(
    "case", KV["reads"]["cases"], ids=lambda c: f"{c['kid']}-{c['expect']}-{c['reason'][:24]}"
)
def test_assessment_reads_judge_the_key_at_recorded_at(case):
    read = case["read"]
    accepted = verify_assessment_signature(
        read["signed_request"],
        read["assessor_signature"],
        parse_key_list(KV["key_history"]),
        _at(read["recorded_at"]),
        did=ASSESSOR["did"],
    )
    assert accepted == (case["expect"] == "accepted"), case["reason"]


# ---------------------------------------------------------------------------
# proof_hash with classification_hash and context_hash; the formula spec_version
# selects (§5.5)
# ---------------------------------------------------------------------------

PH = VECTORS["proof_hash"]
FORMULA = {"v0.3": "v0.3", "v0.2.1": "v0.2.1", None: None}


@pytest.mark.parametrize("case", PH["selection"]["cases"], ids=lambda c: repr(c["spec_version"]))
def test_formula_selection(case):
    assert proof_hash_formula(case["spec_version"]) == FORMULA[case["formula"]]


@pytest.mark.parametrize("case", PH["cases"], ids=lambda c: c["name"])
def test_proof_hash_cases(case):
    proof = case["proof"]
    crypto, meta = proof["cryptography"], proof["atp_metadata"]
    assert proof_hash_formula(meta["spec_version"]) == case["formula"]
    if case["formula"] == "v0.3":
        assert canonical_json(meta["classification"]) == case["classification_canonical"]
        assert compute_classification_hash(meta["classification"]) == case["classification_hash"]
        assert crypto["classification_hash"] == case["classification_hash"]
        assert canonical_json(meta["context"]) == case["context_canonical"]
        assert compute_context_hash(meta["context"]) == case["context_hash"]
        assert crypto["context_hash"] == case["context_hash"]
        assert case["message"].endswith(
            "|" + case["classification_hash"] + "|" + case["context_hash"]
        )
    else:
        assert "classification_hash" not in crypto
        assert "context_hash" not in crypto and "context" not in meta
        assert case["message"].endswith("Z")
    # By parts.
    assert (
        compute_proof_hash(
            meta["system_uri"],
            meta["task_id"],
            crypto["invocation_hash"],
            crypto["outcome_hash"],
            crypto["dependencies_hash"],
            proof["timestamp"],
            crypto.get("classification_hash"),
            crypto.get("context_hash"),
            spec_version=meta["spec_version"],
        )
        == case["proof_hash"]
    )
    assert compute_sha256(case["message"]) == case["proof_hash"]
    # From the sketch as an Exchange serves it: classification and context are hashed
    # as received, and serialize again as received.
    sketch = sketch_from_record(proof)
    assert compute_proof_hash(sketch) == case["proof_hash"]
    assert check_sketch(sketch)[0]
    dumped = sketch.model_dump(mode="json")
    assert dumped["atp_metadata"]["classification"] == meta["classification"]
    assert dumped["atp_metadata"].get("context") == meta.get("context")
    assert dumped["cryptography"] == crypto


def _accepts(proof: dict, proof_hash: str) -> bool:
    """What a reader of a commit checks (§5.5): formula, classification_hash, proof_hash."""
    try:
        sketch = sketch_from_record(proof)
    except ValueError:
        return False
    if not check_sketch(sketch)[0]:
        return False
    try:
        return compute_proof_hash(sketch) == proof_hash
    except ValueError:
        return False


@pytest.mark.parametrize("case", PH["negative"]["cases"], ids=lambda c: c["name"])
def test_proof_hash_negatives(case):
    assert case["expect"] == "rejected"
    assert case["reason"] in NEGATIVE_REASONS, case["reason"]
    if case["reason"] == "classification_member":
        # The closed member set of §6.1 is the Exchange's check at commit; a reader
        # hashes the classification as received, and these cases' hashes are consistent.
        assert _accepts(case["proof"], case["proof_hash"])
        return
    assert not _accepts(case["proof"], case["proof_hash"])


NEGATIVE_REASONS = {
    "classification_hash_mismatch",
    "proof_hash_mismatch",
    "classification_hash_missing",
    "classification_hash_not_allowed",
    "classification_member",
    "context_hash_mismatch",
    "context_missing",
    "context_hash_missing",
    "context_not_allowed",
    "context_member",
    "hash_format",
    "spec_version",
}


def test_every_negative_reason_is_exercised():
    reasons = {c["reason"] for c in PH["negative"]["cases"]}
    assert reasons == NEGATIVE_REASONS


def test_earlier_draft_v0_3_formula_is_refused():
    """The message of earlier drafts of v0.3, ending at classification_hash, is retired."""
    case = PH["cases"][0]
    proof = case["proof"]
    crypto, meta = proof["cryptography"], proof["atp_metadata"]
    earlier = compute_sha256(case["message"].rsplit("|", 1)[0])
    assert earlier != case["proof_hash"]
    assert not _accepts(proof, earlier)
    with pytest.raises(ValueError):
        compute_proof_hash(
            meta["system_uri"],
            meta["task_id"],
            crypto["invocation_hash"],
            crypto["outcome_hash"],
            crypto["dependencies_hash"],
            proof["timestamp"],
            crypto["classification_hash"],
        )


def test_proof_hash_positive_control():
    first = PH["cases"][0]
    assert _accepts(first["proof"], first["proof_hash"])


@pytest.mark.parametrize("case", PH["integrity"]["cases"], ids=lambda c: c["name"])
def test_integrity_cases(case):
    try:
        sketch = sketch_from_record(case["sketch"])
    except ValueError:
        ok = False
    else:
        ok, _ = verify_proof(case["proof"], sketch)
    assert ("verified" if ok else "compromised") == case["expect"]


# ---------------------------------------------------------------------------
# Canonical JSON takes I-JSON input (§5.3); evidence_hash of any JSON value (§9.3)
# ---------------------------------------------------------------------------

CJ = VECTORS["canonical_json"]


@pytest.mark.parametrize("case", CJ["accepted"], ids=lambda c: c["name"])
def test_canonical_json_accepted(case):
    assert canonical_json(parse_json(case["text"])) == case["canonical"]


@pytest.mark.parametrize("case", CJ["refused"], ids=lambda c: c["name"])
def test_canonical_json_refused(case):
    with pytest.raises(JSONTextError):
        parse_json(case["text"])
    with pytest.raises(JSONTextError):
        parse_json(case["text"].encode("utf-8"))


@pytest.mark.parametrize(
    "case", VECTORS["assessment_signature"]["evidence_hash"]["cases"], ids=lambda c: c["name"]
)
def test_evidence_hash_cases(case):
    assert canonical_json(case["record"]) == case["canonical"]
    assert evidence_hash(case["record"]) == case["evidence_hash"]
    assert hash_with_prefix(case["record"]) == case["evidence_hash"]
