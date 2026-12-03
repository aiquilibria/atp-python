"""Content parts (spec v0.3 §5.6)."""

import hashlib

import pytest

from atp.core.hashing import hash_with_prefix
from atp.core.keys import SigningKey
from atp.core.parts import (
    PART_TYPES,
    PartError,
    a2a_message_part,
    delegation_part,
    delegations_of,
    http_request_part,
    invocation_part,
    invocations_of,
    mcp_tools_call_part,
    oauth_authorization_details_part,
    validate_part,
    validate_parts,
)
from atp.core.proof import build_invocation
from atp.core.ucan import sign_delegation, sign_invocation

KEY = SigningKey(bytes(range(32)))
C = "did:web:exchange.example.com:systems:c0ffee"
A = "did:web:exchange.example.com:systems:a1b2b3"
D = sign_delegation(KEY, iss=C, aud=A, sub=C, cmd="/crm", exp=2**40)
INV = sign_invocation(KEY, iss=A, sub=C, cmd="/crm", args={}, prf=[D.cid], exp=2**40)


def test_part_types():
    assert PART_TYPES == (
        "ucan/delegation",
        "ucan/invocation",
        "mcp/tools-call",
        "a2a/message",
        "http/request",
        "oauth/authorization-details",
    )


def test_builders():
    assert delegation_part(D) == {"type": "ucan/delegation", "data": D.to_base64url()}
    assert invocation_part(INV)["data"] == INV.to_base64url()
    assert (
        mcp_tools_call_part({"name": "lookup", "arguments": {"id": 1}})["type"] == "mcp/tools-call"
    )
    message = {
        "kind": "message",
        "messageId": "m1",
        "role": "user",
        "parts": [{"kind": "text", "text": "hi"}],
    }
    assert a2a_message_part(message)["data"] == message
    http = http_request_part(
        "POST", "https://svc.example.com/x", {"content-type": "application/json"}, b"{}"
    )
    assert http["data"]["body_digest"] == "sha256:" + hashlib.sha256(b"{}").hexdigest()
    oauth = oauth_authorization_details_part(
        [{"type": "payment_initiation", "actions": ["initiate"]}]
    )
    assert oauth["data"][0]["type"] == "payment_initiation"


def test_ucan_parts_decode():
    parts = [delegation_part(D), invocation_part(INV)]
    assert [d.cid for d in delegations_of(parts)] == [D.cid]
    assert [i.cid for i in invocations_of(parts)] == [INV.cid]


@pytest.mark.parametrize(
    "part",
    [
        "not an object",
        {"data": 1},
        {"type": "ucan/delegation"},
        {"type": "ucan/delegation", "data": INV.to_base64url()},
        {"type": "ucan/invocation", "data": "AAAA"},
        {"type": "mcp/tools-call", "data": {"arguments": {}}},
        {"type": "mcp/tools-call", "data": {"name": "x", "arguments": []}},
        {"type": "a2a/message", "data": {"role": "system", "parts": [], "messageId": "m"}},
        {"type": "http/request", "data": {"method": "GET"}},
        {"type": "http/request", "data": {"method": "GET", "url": "u", "body": "x"}},
        {"type": "http/request", "data": {"method": "GET", "url": "u", "body_digest": "md5:x"}},
        {"type": "oauth/authorization-details", "data": [{"actions": []}]},
        {"type": "oauth/authorization-details", "data": []},
    ],
)
def test_malformed_parts(part):
    with pytest.raises(PartError):
        validate_part(part)


def test_unknown_part_types_are_rejected_unless_skipped():
    unknown = {"type": "acme/widget", "data": {}}
    with pytest.raises(PartError, match="not understood"):
        validate_parts([unknown])
    validate_parts([unknown], skip=["acme/widget"])


def test_parts_are_recorded_in_order_and_hashed():
    parts = [delegation_part(D), mcp_tools_call_part({"name": "lookup"})]
    invocation = build_invocation("q", source="construct", parts=parts)
    assert invocation["input"]["parts"] == parts
    swapped = build_invocation("q", source="construct", parts=parts[::-1])
    assert hash_with_prefix(invocation) != hash_with_prefix(swapped)
    with pytest.raises(PartError):
        build_invocation("q", parts=[{"type": "acme/widget", "data": 1}])
