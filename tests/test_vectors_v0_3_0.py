"""ATP v0.3.0 (draft) identity and delegation vectors (spec §4.5, §4.6, §7.5, §7.6, §9.4,
§11.6, §13.3).

``tests/vectors/vectors_v0.3.0.json`` is copied verbatim from the specification
repository (``test-vectors/vectors_v0.3.0.json``; copied 2026-12-25 at spec commit 4509e84, SHA-256
ba04ec9faba9ab93b9c5773b368a7461a6690aeebbf9acdc91f8b59b8a77f058), where ``test-vectors/generate_v0.3.0.py``
produces it with implementations independent of this SDK (dilithium-py for
deterministic ML-DSA, dag-cbor and multiformats for DAG-CBOR and CIDs). Refresh it from
there; do not edit it by hand.
"""

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from atp.core.countersignature import commit_signature_message, verify_commit_signature
from atp.core.dagcbor import CID, decode, encode
from atp.core.identity import (
    StaticResolver,
    key_proof_message,
    parse_key_entry,
    registration_keys,
    verify_key_proof,
)
from atp.core.keys import SigningKey, VerifyingKey
from atp.core.signed_requests import (
    DelegationChainError,
    RequestVerifier,
    SignedEnvelopes,
    SignedRequestError,
)
from atp.core.ucan import decode_token, sign_delegation, sign_invocation, varsig_header

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "vectors_v0.3.0.json").read_text(encoding="utf-8")
)
KEYS = VECTORS["keys"]
UCAN = VECTORS["ucan"]


def test_vectors_target_spec_v0_3_0():
    assert VECTORS["spec_version"] == "0.3.0"


# ---------------------------------------------------------------------------
# Keys (§4.6, §13.3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(KEYS))
def test_key_from_seed_and_jwk(name):
    entry = KEYS[name]
    key = SigningKey(bytes.fromhex(entry["seed_hex"]), kid=entry["kid"])
    assert key.to_jwk() == entry["jwk"]
    assert key.to_jwk(private=True) == entry["jwk_private"]
    assert SigningKey.from_jwk(entry["jwk_private"]).public_key == key.public_key
    assert VerifyingKey.from_jwk(entry["jwk"]) == key.public_key


# ---------------------------------------------------------------------------
# Registration key_proof (§4.5) and system commit signature (§11.6)
# ---------------------------------------------------------------------------


def test_registration_key_proof():
    reg = VECTORS["registration"]
    request = {**reg["request_without_key_proof"], "key_proof": reg["key_proof"]}
    assert key_proof_message(request).decode() == reg["message"]
    assert reg["message"] == "atp-key-proof|" + reg["canonical"]
    assert verify_key_proof(request, registration_keys(request))
    tampered = {**request, "url": "https://elsewhere.example.com"}
    assert not verify_key_proof(tampered, registration_keys(request))


def test_key_change_key_proof():
    change = VECTORS["key_change"]
    request = {**change["request_without_key_proof"], "key_proof": change["key_proof"]}
    assert key_proof_message(request).decode() == change["message"]
    keys = {
        "k1": VerifyingKey.from_jwk(KEYS["agent"]["jwk"]),
        "k2": VerifyingKey.from_jwk(change["new_key"]["jwk"]),
    }
    assert verify_key_proof(request, keys)
    assert not verify_key_proof({**request, "retire": []}, keys)


def test_system_commit_signature():
    case = VECTORS["system_commit_signature"]
    assert commit_signature_message(case["proof_hash"]).decode() == case["message"]
    keys = [parse_key_entry(KEYS["agent"]["jwk"])]
    at = datetime(2026, 12, 7, tzinfo=UTC)
    signature = case["system_signature"]
    assert verify_commit_signature(signature, case["proof_hash"], keys, at, did=case["system_did"])
    assert not verify_commit_signature(signature, "0" * 64, keys, at, did=case["system_did"])
    other = "did:web:exchange.example.com:systems:c9d8e7"
    assert not verify_commit_signature(signature, case["proof_hash"], keys, at, did=other)


# ---------------------------------------------------------------------------
# UCAN tokens (§7.5, §7.6)
# ---------------------------------------------------------------------------


def test_varsig_headers():
    varsig = VECTORS["conventions"]["varsig"]
    assert varsig_header("ML-DSA-65").hex() == varsig["ML-DSA-65"]
    assert varsig_header("ML-DSA-87").hex() == varsig["ML-DSA-87"]


def _dag_json(value):
    if isinstance(value, bytes):
        return {"/": {"bytes": base64.b64encode(value).rstrip(b"=").decode()}}
    if isinstance(value, CID):
        return {"/": str(value)}
    if isinstance(value, list):
        return [_dag_json(v) for v in value]
    if isinstance(value, dict):
        return {k: _dag_json(v) for k, v in value.items()}
    return value


TOKENS = [
    ("root", UCAN["delegations"][0], "construct"),
    ("onward", UCAN["delegations"][1], "agent"),
    ("call", UCAN["invocation"], "subagent"),
    ("challenge", UCAN["challenge"], "agent"),
]


@pytest.mark.parametrize("name,vector,signer", TOKENS, ids=[t[0] for t in TOKENS])
def test_token_bytes_cid_and_signature(name, vector, signer):
    token = decode_token(vector["envelope"])
    assert token.envelope.hex() == vector["envelope_hex"]
    assert encode(decode(token.envelope)) == token.envelope
    assert str(token.cid) == vector["cid"]
    assert token.signed_bytes.hex() == vector["sig_payload_hex"]
    assert token.tag == vector["tag"]
    assert _dag_json(token.payload) == vector["payload"]
    signer_key = VerifyingKey.from_jwk(KEYS[signer]["jwk"])
    assert token.verify_signature(signer_key)
    assert not token.verify_signature(VerifyingKey.from_jwk(KEYS["exchange"]["jwk"]))


def test_sdk_encodes_the_same_signed_bytes():
    """The SDK's builders produce byte-identical SigPayloads (signatures are hedged)."""
    seeds = {n: bytes.fromhex(k["seed_hex"]) for n, k in KEYS.items()}
    for vector, signer in (
        (UCAN["delegations"][0], "construct"),
        (UCAN["delegations"][1], "agent"),
    ):
        p = decode_token(vector["envelope"]).payload
        d = sign_delegation(
            SigningKey(seeds[signer]),
            iss=p["iss"],
            aud=p["aud"],
            sub=p["sub"],
            cmd=p["cmd"],
            pol=p["pol"],
            exp=p["exp"],
            meta=p.get("meta"),
            nonce=p["nonce"],
        )
        assert d.signed_bytes.hex() == vector["sig_payload_hex"]
    p = decode_token(UCAN["invocation"]["envelope"]).payload
    inv = sign_invocation(
        SigningKey(seeds["subagent"]),
        iss=p["iss"],
        sub=p["sub"],
        aud=p.get("aud"),
        cmd=p["cmd"],
        args=p["args"],
        prf=p["prf"],
        iat=p["iat"],
        exp=p["exp"],
        meta=p["meta"],
        nonce=p["nonce"],
    )
    assert inv.signed_bytes.hex() == UCAN["invocation"]["sig_payload_hex"]


# ---------------------------------------------------------------------------
# Verification (§7.5 receiver checks, §9.4)
# ---------------------------------------------------------------------------


def _resolver(patch: dict | None = None) -> StaticResolver:
    registry = {**UCAN["registry"], **(patch or {})}
    return StaticResolver(
        {did: [parse_key_entry(k) for k in entry["keys"]] for did, entry in registry.items()},
        {did: entry["type"] for did, entry in registry.items()},
    )


def _verifier(receiver: str, now: int, patch: dict | None = None) -> RequestVerifier:
    return RequestVerifier(_resolver(patch), receiver, clock=lambda: now)


async def test_delegated_call_verifies():
    inv = UCAN["invocation"]
    signed = SignedEnvelopes(inv["envelope"], [d["envelope"] for d in UCAN["delegations"]])
    verified = await _verifier(UCAN["receiver"], UCAN["now"]).verify(signed, args=inv["args"])
    assert [str(d.cid) for d in verified.chain] == [d["cid"] for d in UCAN["delegations"]]
    assert verified.caller_task_id == "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"


async def test_challenge_verifies():
    ch = UCAN["challenge"]
    verified = await _verifier(ch["receiver"], UCAN["now"]).verify(ch["envelope"], args=ch["args"])
    assert verified.chain == []


@pytest.mark.parametrize("case", VECTORS["negative"], ids=lambda c: c["name"])
async def test_negative_cases(case):
    # Every negative case tests a MUST (conventions.requirement): the SDK refuses each,
    # with no setting that accepts one (check3_lifetime_over_300_seconds among them).
    assert "requirement" not in case
    verifier = _verifier(case["receiver"], case["now"], case.get("registry_patch"))
    signed = SignedEnvelopes(case["invocation"], case["delegations"])
    if case.get("replay"):
        await verifier.verify(signed, args=case["args"])
    with pytest.raises(SignedRequestError) as info:
        await verifier.verify(signed, args=case["args"])
    expect = case["expect"]
    if "step" in expect:
        assert isinstance(info.value, DelegationChainError)
        assert info.value.step == expect["step"], str(info.value)
    if "check" in expect:
        assert info.value.check == expect["check"], str(info.value)
    if "code" in expect:
        assert info.value.code == expect["code"]
