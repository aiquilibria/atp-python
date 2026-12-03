"""UCAN 1.0 envelopes, varsig headers, delegations, and invocations (spec v0.3 §7.5, §7.6)."""

import pytest

from atp.core.dagcbor import CID, decode, encode
from atp.core.keys import ML_DSA_87, SigningKey
from atp.core.ucan import (
    DELEGATION_TAG,
    INVOCATION_TAG,
    UCANError,
    command_covers,
    decode_delegation,
    decode_invocation,
    decode_token,
    parse_varsig_header,
    sign_delegation,
    sign_invocation,
    validate_command,
    varsig_header,
)

KEY = SigningKey(bytes(range(32)))
C = "did:web:exchange.example.com:systems:c0ffee"
A = "did:web:exchange.example.com:systems:a1b2b3"


def _delegation(**overrides):
    fields = dict(
        iss=C,
        aud=A,
        sub=C,
        cmd="/crm/contacts/read",
        pol=[["==", ".region", "EU"]],
        exp=1796400000,
        meta={"atp": {"root_task_id": "r", "issuer_task_id": "r"}},
        nonce=b"\x01" * 12,
    )
    fields.update(overrides)
    return sign_delegation(KEY, **fields)


def test_varsig_headers():
    assert varsig_header("ML-DSA-65").hex() == "3401912471"
    assert varsig_header("ML-DSA-87").hex() == "3401922471"
    assert parse_varsig_header(bytes.fromhex("3401912471")) == "ML-DSA-65"
    for bad in ("3401ed01ed011371", "3401902471", "3401912472", "340191247100", "3501912471"):
        with pytest.raises(UCANError):
            parse_varsig_header(bytes.fromhex(bad))


def test_delegation_envelope_shape():
    d = _delegation()
    value = decode(d.envelope)
    assert isinstance(value, list) and len(value) == 2
    signature, sig_payload = value
    assert signature == d.signature and len(signature) == 3309
    assert set(sig_payload) == {"h", DELEGATION_TAG}
    assert sig_payload["h"] == bytes.fromhex("3401912471")
    assert KEY.public_key.verify(signature, encode(sig_payload))
    assert d.verify_signature(KEY.public_key)
    assert str(d.cid).startswith("zdpu")


def test_decode_round_trip():
    d = _delegation()
    again = decode_token(d.to_base64url())
    assert again.envelope == d.envelope and again.cid == d.cid
    assert again.payload == d.payload
    assert again.verify_signature(KEY.public_key)
    assert decode_delegation(d.envelope).aud == A


def test_tampered_envelope_fails_signature():
    d = _delegation()
    value = decode(d.envelope)
    value[1][DELEGATION_TAG]["cmd"] = "/crm"
    tampered = decode_delegation(encode(value))
    assert not tampered.verify_signature(KEY.public_key)
    assert not d.verify_signature(SigningKey.generate().public_key)
    assert not d.verify_signature(SigningKey.generate(alg=ML_DSA_87).public_key)


def test_invocation_omits_aud_equal_to_sub():
    inv = sign_invocation(
        KEY, iss=A, sub=C, aud=C, cmd="/atp/challenge", args={"task_id": "t"}, exp=2, iat=1
    )
    assert "aud" not in inv.payload and inv.aud == C
    inv2 = sign_invocation(KEY, iss=A, sub=C, aud=A, cmd="/x", args={}, exp=None)
    assert inv2.payload["aud"] == A
    decoded = decode_invocation(inv.envelope)
    assert decoded.prf == [] and decoded.iat == 1 and decoded.args == {"task_id": "t"}


def test_invocation_prf_are_links():
    d = _delegation()
    inv = sign_invocation(KEY, iss=A, sub=C, cmd="/crm/contacts/read", args={}, prf=[d.cid], exp=2)
    raw = decode(inv.envelope)[1][INVOCATION_TAG]["prf"]
    assert raw == [d.cid] and isinstance(raw[0], CID)


def _resigned(tag, payload):
    sig_payload = {"h": varsig_header("ML-DSA-65"), tag: payload}
    return encode([KEY.sign(encode(sig_payload)), sig_payload])


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(extra=1),
        lambda p: p.pop("nonce"),
        lambda p: p.update(nonce="text"),
        lambda p: p.update(cmd="/Crm"),
        lambda p: p.update(cmd="/crm/"),
        lambda p: p.update(pol=[["~", ".a", 1]]),
        lambda p: p.update(exp=2**53),
        lambda p: p.update(exp=1.5),
        lambda p: p.update(iss="not-a-did"),
        lambda p: p.update(nbf=None),
    ],
)
def test_malformed_delegations_are_rejected(mutate):
    payload = dict(_delegation().payload)
    mutate(payload)
    with pytest.raises(UCANError):
        decode_delegation(_resigned(DELEGATION_TAG, payload))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(aud=p["sub"]),
        lambda p: p.update(meta={}),
        lambda p: p.update(prf=["zdpu…"]),
        lambda p: p.update(args=[]),
        lambda p: p.pop("prf"),
    ],
)
def test_malformed_invocations_are_rejected(mutate):
    inv = sign_invocation(KEY, iss=A, sub=C, cmd="/x", args={}, exp=2, meta={"atp": {}})
    payload = dict(inv.payload)
    mutate(payload)
    with pytest.raises(UCANError):
        decode_invocation(_resigned(INVOCATION_TAG, payload))


def test_malformed_envelopes_are_rejected():
    d = _delegation()
    sig, sp = decode(d.envelope)
    for bad in (
        encode([sig]),
        encode([sig, sp, 1]),
        encode(["x", sp]),
        encode([sig, {"h": sp["h"]}]),
        encode([sig, {**sp, "ucan/other@1.0.0": {}}]),
        encode([sig, {"h": sp["h"], "ucan/dlg@1.0.0-rc.1": sp[DELEGATION_TAG]}]),
        d.envelope + b"\x00",
    ):
        with pytest.raises(UCANError):
            decode_token(bad)
    with pytest.raises(UCANError):
        decode_invocation(d.envelope)
    with pytest.raises(UCANError):
        decode_token("not base64url!")


def test_commands():
    for ok in ("/", "/crm", "/crm/contacts/read", "/ほげ/ふが"):
        assert validate_command(ok) == ok
    for bad in ("", "crm", "/crm/", "/Crm", "/a//b", None):
        with pytest.raises(UCANError):
            validate_command(bad)
    assert command_covers("/", "/anything")
    assert command_covers("/crypto", "/crypto/sign")
    assert command_covers("/crypto", "/crypto")
    assert not command_covers("/crypto", "/cryptocurrency")
    assert not command_covers("/crypto/sign", "/crypto")
