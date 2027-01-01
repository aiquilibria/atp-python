"""Signed requests and delegation chains (spec v0.3 §7.5, §7.6, §9.4, §13.4), with the
delegation chain of Appendix A: Construct c0ffee → agent a1b2b3 → subagent 5e7f9a."""

from datetime import UTC, datetime

import pytest

from atp.core.exceptions import ATPError
from atp.core.identity import RegisteredKey, StaticResolver
from atp.core.keys import SigningKey
from atp.core.signed_requests import (
    DelegationChainError,
    InvalidSignedRequestError,
    IssuerResolutionUnavailableError,
    RequestVerifier,
    SignedEnvelopes,
    UnrecognizedIssuerExchangeError,
    UnregisteredIssuerError,
    body_digest,
    challenge_invocation,
    delegate,
    from_http_headers,
    from_jsonrpc_params,
    from_mcp_tools_call,
    from_meta,
    http_headers,
    invoke,
    mcp_args,
    mcp_tools_call_params,
    verify_chain,
    with_jsonrpc_params,
    with_meta,
)
from atp.core.ucan import sign_delegation, sign_invocation

X = "did:web:exchange.example.com:systems:"
CONSTRUCT, AGENT, SUBAGENT = X + "c0ffee", X + "a1b2b3", X + "5e7f9a"
R = "9b2e6f40-1c3d-4e5f-8a7b-6c5d4e3f2a10"
A_TASK = "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"
S_TASK = "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"
NOW = 1796385000
CMD = "/crm/contacts/read"
ARGS = {"query": "account:4411", "limit": 20, "region": "EU", "fields": ["name", "email"]}

KEYS = {did: SigningKey(bytes([i]) * 32) for i, did in enumerate((CONSTRUCT, AGENT, SUBAGENT))}
VALID_FROM = datetime(2026, 1, 1, tzinfo=UTC)


def _resolver(**overrides) -> StaticResolver:
    keys = {
        did: [RegisteredKey("k1", key.public_key, valid_from=VALID_FROM)]
        for did, key in KEYS.items()
    }
    keys.update(overrides)
    return StaticResolver(keys, {CONSTRUCT: "construct", AGENT: "agent", SUBAGENT: "agent"})


def _root(**overrides):
    fields = dict(
        iss=CONSTRUCT,
        aud=AGENT,
        cmd=CMD,
        pol=[
            ["==", ".region", "EU"],
            ["<=", ".limit", 100],
            ["all", ".fields", ["!=", ".", "ssn"]],
        ],
        exp=1796400000,
        root_task_id=R,
        max_depth=2,
    )
    fields.update(overrides)
    return delegate(KEYS[CONSTRUCT], **fields)


def _onward(root, **overrides):
    fields = dict(
        iss=AGENT,
        aud=SUBAGENT,
        cmd=CMD,
        pol=[["<=", ".limit", 20], ["like", ".query", "account:*"]],
        exp=1796390000,
        root_task_id=R,
        issuer_task_id=A_TASK,
        chain=[root],
    )
    fields.update(overrides)
    return delegate(KEYS[AGENT], **fields)


def _chain():
    root = _root()
    return [root, _onward(root)]


def _call(chain, args=ARGS, **overrides):
    fields = dict(
        iss=SUBAGENT,
        aud=CONSTRUCT,
        cmd=CMD,
        args=args,
        chain=chain,
        caller_task_id=S_TASK,
        now=NOW,
    )
    fields.update(overrides)
    return invoke(KEYS[SUBAGENT], **fields)


def _verifier(resolver=None, **kwargs) -> RequestVerifier:
    return RequestVerifier(resolver or _resolver(), CONSTRUCT, clock=lambda: NOW + 5, **kwargs)


# ---------------------------------------------------------------------------
# Builders (§7.6)
# ---------------------------------------------------------------------------


def test_construct_delegation_fields():
    root = _root()
    assert root.iss == root.sub == CONSTRUCT and root.aud == AGENT
    assert root.atp_meta == {"root_task_id": R, "issuer_task_id": R, "max_depth": 2}


def test_onward_delegation_fields():
    root, onward = _chain()
    assert onward.iss == AGENT and onward.aud == SUBAGENT and onward.sub == CONSTRUCT
    assert onward.atp_meta == {"root_task_id": R, "issuer_task_id": A_TASK}


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"cmd": "/crm"}, "not within"),
        ({"exp": 1796400001}, "no later"),
        ({"iss": SUBAGENT}, "audience"),
        ({"root_task_id": A_TASK}, "unchanged"),
        ({"issuer_task_id": None}, "holder's Task"),
        ({"max_depth": 3}, "Construct's delegation only"),
    ],
)
def test_onward_delegation_must_narrow(overrides, message):
    with pytest.raises(ValueError, match=message):
        _onward(_root(), **overrides)


def test_onward_delegation_beyond_max_depth_is_refused():
    root = _root(max_depth=1)
    with pytest.raises(ValueError, match="max_depth"):
        _onward(root)


def test_invocation_fields():
    chain = _chain()
    inv = _call(chain)
    assert inv.sub == CONSTRUCT and inv.aud == CONSTRUCT and "aud" not in inv.payload
    assert inv.prf == [d.cid for d in chain]
    assert inv.atp_meta == {"caller_task_id": S_TASK, "root_task_id": R}
    assert inv.iat == NOW and inv.exp == NOW + 300


# ---------------------------------------------------------------------------
# A delegated call (§7.5 checks, §9.4)
# ---------------------------------------------------------------------------


async def test_valid_delegated_call():
    chain = _chain()
    inv = _call(chain)
    verified = await _verifier().verify(SignedEnvelopes.of(inv, chain), args=ARGS)
    assert verified.chain == chain
    assert verified.caller_task_id == S_TASK and verified.root_task_id == R


async def test_delegations_verified_on_receipt():
    chain = _chain()
    verifier = RequestVerifier(_resolver(), SUBAGENT, clock=lambda: NOW)
    assert await verifier.verify_delegations([d.envelope for d in chain]) == chain
    with pytest.raises(DelegationChainError) as e:
        await RequestVerifier(_resolver(), AGENT, clock=lambda: NOW).verify_delegations(chain)
    assert e.value.step == 3


async def _fails(signed, step=None, check=None, error=DelegationChainError, **kwargs):
    kwargs.setdefault("args", ARGS)
    verifier = kwargs.pop("verifier", None) or _verifier()
    with pytest.raises(error) as e:
        await verifier.verify(signed, **kwargs)
    if step is not None:
        assert e.value.step == step
    if check is not None:
        assert e.value.check == check
    return e.value


async def test_step_1_delegation_signed_by_another_key():
    root = _root()
    forged = delegate(
        SigningKey(b"\x09" * 32),
        iss=AGENT,
        aud=SUBAGENT,
        cmd=CMD,
        exp=1796390000,
        root_task_id=R,
        issuer_task_id=A_TASK,
        chain=[root],
    )
    chain = [root, forged]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=1)


async def test_step_1_delegation_key_not_valid_at_iat():
    chain = _chain()
    resolver = _resolver(
        **{
            AGENT: [
                RegisteredKey(
                    "k1",
                    KEYS[AGENT].public_key,
                    valid_from=VALID_FROM,
                    compromised_since=datetime.fromtimestamp(NOW - 10, tz=UTC),
                )
            ]
        }
    )
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=1, verifier=_verifier(resolver))


async def test_step_2_root_not_a_construct():
    resolver = _resolver()
    resolver._types[CONSTRUCT] = "agent"
    chain = _chain()
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=2, verifier=_verifier(resolver))


async def test_step_2_root_issuer_is_not_its_subject():
    root = sign_delegation(
        KEYS[CONSTRUCT],
        iss=CONSTRUCT,
        aud=AGENT,
        sub=AGENT,
        cmd=CMD,
        exp=1796400000,
        meta={"atp": {"root_task_id": R, "issuer_task_id": R}},
    )
    chain = [root, _onward(root)]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=2)


async def test_step_3_links_do_not_connect():
    root = _root(aud=X + "dead00")
    onward = sign_delegation(
        KEYS[AGENT],
        iss=AGENT,
        aud=SUBAGENT,
        sub=CONSTRUCT,
        cmd=CMD,
        exp=1796390000,
        meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK}},
    )
    chain = [root, onward]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=3)


async def test_step_3_last_audience_is_not_the_caller():
    chain = _chain()
    inv = invoke(
        KEYS[AGENT],
        iss=AGENT,
        aud=CONSTRUCT,
        cmd=CMD,
        args=ARGS,
        chain=chain,
        now=NOW,
        caller_task_id=A_TASK,
    )
    await _fails(SignedEnvelopes.of(inv, chain), step=3)


async def test_step_4_command_outside_the_chain():
    chain = _chain()
    await _fails(SignedEnvelopes.of(_call(chain, cmd="/crm/contacts/write"), chain), step=4)


async def test_step_4_onward_delegation_widens():
    root = _root(cmd="/crm/contacts/read")
    onward = sign_delegation(
        KEYS[AGENT],
        iss=AGENT,
        aud=SUBAGENT,
        sub=CONSTRUCT,
        cmd="/crm",
        exp=1796390000,
        meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK}},
    )
    chain = [root, onward]
    await _fails(SignedEnvelopes.of(_call(chain, cmd="/crm/contacts/read"), chain), step=4)


async def test_step_5_invocation_after_expiry():
    root = _root(exp=NOW - 1)
    onward = sign_delegation(
        KEYS[AGENT],
        iss=AGENT,
        aud=SUBAGENT,
        sub=CONSTRUCT,
        cmd=CMD,
        exp=NOW - 1,
        meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK}},
    )
    chain = [root, onward]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=5)


async def test_step_5_onward_outlives_parent():
    root = _root(exp=1796390000)
    onward = sign_delegation(
        KEYS[AGENT],
        iss=AGENT,
        aud=SUBAGENT,
        sub=CONSTRUCT,
        cmd=CMD,
        exp=1796400000,
        meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK}},
    )
    chain = [root, onward]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=5)


@pytest.mark.parametrize(
    "args",
    [
        {**ARGS, "limit": 50},  # within the Construct's 100, not the agent's 20
        {**ARGS, "region": "US"},
        {**ARGS, "fields": ["name", "ssn"]},
        {**ARGS, "query": "user:1"},
    ],
)
async def test_step_6_policy(args):
    chain = _chain()
    await _fails(SignedEnvelopes.of(_call(chain, args=args), chain), step=6, args=args)


async def test_step_7_root_task_differs():
    chain = _chain()
    inv = _call(chain, root_task_id=A_TASK)
    await _fails(SignedEnvelopes.of(inv, chain), step=7)


async def test_step_7_issuer_task_of_root():
    root = sign_delegation(
        KEYS[CONSTRUCT],
        iss=CONSTRUCT,
        aud=AGENT,
        sub=CONSTRUCT,
        cmd=CMD,
        exp=1796400000,
        meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK}},
    )
    chain = [root, _onward(root)]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=7)


async def test_step_8_depth():
    root = _root(max_depth=1)
    onward = sign_delegation(
        KEYS[AGENT],
        iss=AGENT,
        aud=SUBAGENT,
        sub=CONSTRUCT,
        cmd=CMD,
        exp=1796390000,
        meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK}},
    )
    chain = [root, onward]
    await _fails(SignedEnvelopes.of(_call(chain), chain), step=8)


async def test_missing_delegation():
    chain = _chain()
    await _fails(SignedEnvelopes.of(_call(chain), chain[:1]), step=1)


async def test_request_without_delegations_defers_authority_to_the_receiver():
    """§7.5 check 6: checks 1-5 pass; who may invoke it is the receiver's rule."""
    inv = invoke(KEYS[SUBAGENT], iss=SUBAGENT, aud=CONSTRUCT, cmd=CMD, args=ARGS, now=NOW)
    verified = await _verifier().verify(SignedEnvelopes.of(inv), args=ARGS)
    assert verified.chain == [] and verified.invocation.iss == SUBAGENT
    # Checks 1-5 still apply (-32006).
    other = invoke(KEYS[SUBAGENT], iss=SUBAGENT, aud=CONSTRUCT, cmd=CMD, args=ARGS, now=NOW)
    error = await _fails(SignedEnvelopes.of(other), args={"x": 1}, error=InvalidSignedRequestError)
    assert error.code == -32006


async def test_chain_refusals_are_32007_and_check_failures_32006():
    chain = _chain()
    us = {**ARGS, "region": "US"}
    error = await _fails(SignedEnvelopes.of(_call(chain, args=us), chain), args=us)
    assert (error.step, error.code) == (6, -32007)
    inv = invoke(KEYS[AGENT], iss=SUBAGENT, aud=CONSTRUCT, cmd=CMD, args=ARGS, now=NOW)
    error = await _fails(
        SignedEnvelopes.of(inv), error=InvalidSignedRequestError, check="signature"
    )
    assert error.code == -32006


# ---------------------------------------------------------------------------
# Receiver checks 1–5 (§7.5)
# ---------------------------------------------------------------------------


async def test_check_1_signature():
    chain = _chain()
    inv = _call(chain)
    resolver = _resolver(**{SUBAGENT: [RegisteredKey("k1", SigningKey.generate().public_key)]})
    await _fails(
        SignedEnvelopes.of(inv, chain),
        error=InvalidSignedRequestError,
        check="signature",
        verifier=_verifier(resolver),
    )


async def test_check_1_key_retired_before_iat():
    chain = _chain()
    resolver = _resolver(
        **{
            SUBAGENT: [
                RegisteredKey(
                    "k1",
                    KEYS[SUBAGENT].public_key,
                    valid_until=datetime.fromtimestamp(NOW - 1, tz=UTC),
                )
            ]
        }
    )
    await _fails(
        SignedEnvelopes.of(_call(chain), chain),
        error=InvalidSignedRequestError,
        check="signature",
        verifier=_verifier(resolver),
    )


async def test_check_1_unregistered_sender_is_32003():
    inv = challenge_invocation(
        SigningKey(b"\x07" * 32), iss=X + "ffffff", target=CONSTRUCT, task_id=R, now=NOW
    )
    error = await _fails(inv, error=UnregisteredIssuerError, args={"task_id": R})
    assert error.code == -32003


async def test_check_1_resolution_errors_map_to_codes():
    class Down:
        async def key_history(self, did):
            raise ATPError("exchange unreachable")

        async def system_type(self, did):
            raise ATPError("exchange unreachable")

    inv = challenge_invocation(KEYS[AGENT], iss=AGENT, target=CONSTRUCT, task_id=R, now=NOW)
    error = await _fails(
        inv,
        error=IssuerResolutionUnavailableError,
        args={"task_id": R},
        verifier=RequestVerifier(Down(), CONSTRUCT, clock=lambda: NOW),
    )
    assert error.code == -32005

    from atp.core.exceptions import ATPUnrecognizedExchangeError

    class Foreign(Down):
        async def key_history(self, did):
            raise ATPUnrecognizedExchangeError("elsewhere")

    error = await _fails(
        inv,
        error=UnrecognizedIssuerExchangeError,
        args={"task_id": R},
        verifier=RequestVerifier(Foreign(), CONSTRUCT, clock=lambda: NOW),
    )
    assert error.code == -32004


async def test_check_2_audience():
    chain = _chain()
    inv = _call(chain)
    verifier = RequestVerifier(_resolver(), AGENT, clock=lambda: NOW)
    await _fails(
        SignedEnvelopes.of(inv, chain),
        error=InvalidSignedRequestError,
        check="audience",
        verifier=verifier,
    )


@pytest.mark.parametrize("clock", [NOW - 61, NOW + 300 + 61])
async def test_check_3_time_window(clock):
    chain = _chain()
    verifier = RequestVerifier(_resolver(), CONSTRUCT, clock=lambda: clock)
    await _fails(
        SignedEnvelopes.of(_call(chain), chain),
        error=InvalidSignedRequestError,
        check="time",
        verifier=verifier,
    )


@pytest.mark.parametrize("clock", [NOW - 60, NOW + 300 + 60])
async def test_check_3_skew_allowed(clock):
    chain = _chain()
    verifier = RequestVerifier(_resolver(), CONSTRUCT, clock=lambda: clock)
    await verifier.verify(SignedEnvelopes.of(_call(chain), chain), args=ARGS)


def _lived(chain, seconds: int):
    """A request signed (below the sender API, which refuses it) with exp - iat = seconds."""
    return sign_invocation(
        KEYS[SUBAGENT],
        iss=SUBAGENT,
        sub=CONSTRUCT,
        aud=CONSTRUCT,
        cmd=CMD,
        args=ARGS,
        prf=[d.cid for d in chain],
        iat=NOW,
        exp=NOW + seconds,
        meta={"atp": {"caller_task_id": S_TASK, "root_task_id": R}},
    )


async def test_check_3_lifetime_and_iat_required():
    chain = _chain()
    # A receiver MUST refuse exp more than 300 seconds after iat (§7.5 check 3, §13.4).
    for seconds in (301, 600):
        long = _lived(chain, seconds)
        await _fails(SignedEnvelopes.of(long, chain), error=InvalidSignedRequestError, check="time")
    await _verifier().verify(SignedEnvelopes.of(_lived(chain, 300), chain), args=ARGS)
    no_iat = sign_invocation(
        KEYS[SUBAGENT], iss=SUBAGENT, sub=CONSTRUCT, cmd=CMD, args=ARGS, exp=NOW + 10
    )
    await _fails(no_iat, error=InvalidSignedRequestError, check="time")
    with pytest.raises(ValueError):
        RequestVerifier(_resolver(), CONSTRUCT, max_skew=61)


async def test_check_4_replay():
    chain = _chain()
    signed = SignedEnvelopes.of(_call(chain), chain)
    verifier = _verifier()
    await verifier.verify(signed, args=ARGS)
    await _fails(signed, error=InvalidSignedRequestError, check="nonce", verifier=verifier)
    # A rejected request does not consume its nonce.
    fresh = SignedEnvelopes.of(_call(chain), chain)
    await _fails(
        fresh, error=InvalidSignedRequestError, args={**ARGS, "limit": 1}, verifier=verifier
    )
    await verifier.verify(fresh, args=ARGS)


async def test_replay_cache_forgets_after_expiry():
    chain = _chain()
    signed = SignedEnvelopes.of(_call(chain), chain)
    now = [NOW]
    verifier = RequestVerifier(_resolver(), CONSTRUCT, clock=lambda: now[0])
    await verifier.verify(signed, args=ARGS)
    assert len(verifier.replay_cache) == 1
    now[0] = NOW + 300 + 61
    assert not verifier.replay_cache.seen(SUBAGENT, _call(chain).nonce, now[0])
    assert len(verifier.replay_cache) == 0


async def test_check_5_args():
    chain = _chain()
    signed = SignedEnvelopes.of(_call(chain), chain)
    await _fails(signed, error=InvalidSignedRequestError, check="args", args={**ARGS, "limit": 19})
    await _fails(signed, error=InvalidSignedRequestError, check="args", args={**ARGS, "x": 1})
    await _fails(signed, error=InvalidSignedRequestError, check="args", args=None)


async def test_check_5_body_digest():
    body = b'{"query": "account:4411"}'
    root = _root(pol=[])
    chain = [root]
    inv = invoke(
        KEYS[AGENT],
        iss=AGENT,
        aud=CONSTRUCT,
        cmd=CMD,
        args=body_digest(body),
        chain=chain,
        now=NOW,
        caller_task_id=A_TASK,
    )
    assert inv.args == {"digest": "sha256:" + __import__("hashlib").sha256(body).hexdigest()}
    await _verifier().verify(SignedEnvelopes.of(inv, chain), body=body)
    await _fails(
        SignedEnvelopes.of(inv, chain), error=InvalidSignedRequestError, check="args", body=b"x"
    )


async def test_malformed_invocation():
    await _fails("AAAA", error=InvalidSignedRequestError, check="format")
    await _fails(_root().envelope, error=InvalidSignedRequestError, check="format")


# ---------------------------------------------------------------------------
# Challenges (§10, §12.2)
# ---------------------------------------------------------------------------


async def test_signed_challenge():
    inv = challenge_invocation(KEYS[AGENT], iss=AGENT, target=CONSTRUCT, task_id=R, now=NOW)
    assert inv.cmd == "/atp/challenge" and inv.sub == CONSTRUCT and inv.prf == []
    assert inv.args == {"task_id": R}
    verified = await _verifier().verify(inv, args={"task_id": R})
    assert verified.chain == []


async def test_challenge_with_delegations_or_other_subject_is_refused():
    chain = _chain()
    inv = invoke(
        KEYS[AGENT],
        iss=AGENT,
        aud=CONSTRUCT,
        cmd="/atp/challenge",
        args={"task_id": R},
        chain=chain,
        now=NOW,
        caller_task_id=A_TASK,
    )
    await _fails(
        SignedEnvelopes.of(inv, chain),
        error=InvalidSignedRequestError,
        check="authority",
        args={"task_id": R},
    )
    other = sign_invocation(
        KEYS[AGENT],
        iss=AGENT,
        sub=AGENT,
        aud=CONSTRUCT,
        cmd="/atp/challenge",
        args={"task_id": R},
        iat=NOW,
        exp=NOW + 60,
    )
    await _fails(other, error=InvalidSignedRequestError, check="authority", args={"task_id": R})


# ---------------------------------------------------------------------------
# Transport bindings (§7.5)
# ---------------------------------------------------------------------------


def test_transport_bindings_round_trip():
    chain = _chain()
    signed = SignedEnvelopes.of(_call(chain), chain)
    headers = http_headers(signed)
    assert headers["ATP-Proofs"] == ",".join(d.to_base64url() for d in chain)
    assert from_http_headers({k.lower(): v for k, v in headers.items()}) == signed
    params = with_jsonrpc_params({"task_id": R}, signed)
    assert params["atp_invocation"] == signed.invocation and params["task_id"] == R
    assert from_jsonrpc_params(params) == signed
    meta = with_meta({"progressToken": 1}, signed)
    assert set(meta) == {"progressToken", "atp/invocation", "atp/proofs"}
    assert from_meta(meta) == signed
    assert from_http_headers({}) is None and from_jsonrpc_params({}) is None
    assert from_meta(None) is None
    challenge = SignedEnvelopes.of(
        challenge_invocation(KEYS[AGENT], iss=AGENT, target=CONSTRUCT, task_id=R)
    )
    assert "ATP-Proofs" not in http_headers(challenge)
    assert "atp_proofs" not in with_jsonrpc_params({}, challenge)
    with pytest.raises(InvalidSignedRequestError):
        from_jsonrpc_params({"atp_invocation": 5})


async def test_delegated_call_requires_caller_task_id():
    chain = _chain()
    with pytest.raises(ValueError, match="caller_task_id"):
        invoke(KEYS[SUBAGENT], iss=SUBAGENT, aud=CONSTRUCT, cmd=CMD, args=ARGS, chain=chain)
    unbound = sign_invocation(
        KEYS[SUBAGENT],
        iss=SUBAGENT,
        sub=CONSTRUCT,
        cmd=CMD,
        args=ARGS,
        prf=[d.cid for d in chain],
        iat=NOW,
        exp=NOW + 60,
        meta={"atp": {"root_task_id": R, "caller_task_id": "task-1"}},
    )
    await _fails(
        SignedEnvelopes.of(unbound, chain), error=InvalidSignedRequestError, check="caller_task_id"
    )


async def test_chain_rooted_in_a_construct_at_another_recognized_exchange():
    """§9.4 step 2 on another Exchange: the receiver holds no credential for it (spec
    v0.3 §4.6, §16), so it can neither read the Construct's key history nor confirm it
    is a registered Construct. The request is refused (-32004), never accepted
    unverified, and nothing is read there."""
    from unittest.mock import AsyncMock

    from atp.core import ATPClient, ATPConfig
    from atp.core.identity import ExchangeResolver

    other = "did:web:other.example.org:systems:c0ffee"
    construct_key = KEYS[CONSTRUCT]
    root = delegate(construct_key, iss=other, aud=AGENT, cmd=CMD, exp=1796400000, root_task_id=R)
    inv = invoke(
        KEYS[AGENT],
        iss=AGENT,
        aud=other,
        cmd=CMD,
        args={"q": 1},
        chain=[root],
        caller_task_id=A_TASK,
        now=NOW,
    )
    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    client._system_uris = {"a1b2b3": "https://exchange.example.com/systems/a1b2b3"}
    client.get_key_history = AsyncMock(return_value=[RegisteredKey("k1", KEYS[AGENT].public_key)])
    client.get_system = AsyncMock()
    client.get_public_key_history = AsyncMock()
    client.get_public_system = AsyncMock()
    resolver = ExchangeResolver(client, recognized_exchanges=["https://other.example.org"])
    verifier = RequestVerifier(resolver, other, clock=lambda: NOW)
    with pytest.raises(UnrecognizedIssuerExchangeError) as refused:
        await verifier.verify(SignedEnvelopes.of(inv, [root]), args={"q": 1})
    assert refused.value.code == -32004 and "credential" in str(refused.value)
    client.get_public_system.assert_not_awaited()
    client.get_public_key_history.assert_not_awaited()
    client.get_system.assert_not_awaited()


async def test_a_receiver_whose_credential_is_refused_refuses_the_request():
    """A key history the receiver cannot read at its own Exchange (no credential, or a
    refused one, spec v0.3 §4.6) is a signature it cannot verify: refused with
    IssuerKeysUnreadableError (-32005), and a chain whose root's record cannot be
    read is refused too."""
    from unittest.mock import AsyncMock

    from atp.core import ATPClient, ATPConfig
    from atp.core.exceptions import ATPCredentialRequiredError
    from atp.core.identity import ExchangeResolver
    from atp.core.signed_requests import IssuerKeysUnreadableError

    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    client.get_key_history = AsyncMock(side_effect=ATPCredentialRequiredError("401"))
    client.get_system = AsyncMock(side_effect=ATPCredentialRequiredError("401"))
    resolver = ExchangeResolver(client)
    inv = invoke(KEYS[AGENT], iss=AGENT, aud=CONSTRUCT, cmd=CMD, args={"q": 1}, chain=[], now=NOW)
    with pytest.raises(IssuerKeysUnreadableError) as refused:
        await RequestVerifier(resolver, CONSTRUCT, clock=lambda: NOW).verify(
            SignedEnvelopes.of(inv), args={"q": 1}
        )
    assert refused.value.code == -32005
    root = delegate(
        KEYS[CONSTRUCT], iss=CONSTRUCT, aud=AGENT, cmd=CMD, exp=1796400000, root_task_id=R
    )
    with pytest.raises(IssuerKeysUnreadableError):
        await verify_chain(resolver, [root], at=NOW, holder=AGENT)


# ---------------------------------------------------------------------------
# The MCP binding (§7.5): cmd the endpoint's, args {"name", "arguments"}
# ---------------------------------------------------------------------------


def _mcp_call(name, arguments, *, cmd="/", chain=(), iss=SUBAGENT, aud=CONSTRUCT):
    invocation = invoke(
        KEYS[iss],
        iss=iss,
        aud=aud,
        cmd=cmd,
        args=mcp_args(name, arguments),
        chain=list(chain),
        caller_task_id=S_TASK,
        now=NOW,
    )
    return mcp_tools_call_params(
        name, arguments, SignedEnvelopes.of(invocation, chain), {"progressToken": 1}
    )


def test_mcp_binding_builders():
    assert mcp_args("getContact", None) == {"name": "getContact", "arguments": {}}
    params = _mcp_call("crm.getContact", {"id": 7})
    assert params["name"] == "crm.getContact" and params["arguments"] == {"id": 7}
    assert params["_meta"]["progressToken"] == 1
    signed, args = from_mcp_tools_call(params)
    assert signed is not None and args == {"name": "crm.getContact", "arguments": {"id": 7}}
    signed, args = from_mcp_tools_call({"name": "x"})
    assert signed is None and args == {"name": "x", "arguments": {}}
    for bad in (None, {"arguments": {}}, {"name": ""}, {"name": "x", "arguments": [1]}):
        with pytest.raises(InvalidSignedRequestError):
            from_mcp_tools_call(bad)


async def test_mcp_binding_round_trip_for_a_system_without_commands():
    """A Toolbox's MCP endpoint: cmd "/", the tool name under the signature."""
    params = _mcp_call("getContact", {"id": 7}, iss=AGENT, aud=SUBAGENT)
    verifier = RequestVerifier(_resolver(), SUBAGENT, clock=lambda: NOW + 5)
    verified = await verifier.verify_mcp_tools_call(params)
    assert verified.invocation.args == {"name": "getContact", "arguments": {"id": 7}}
    assert verified.chain == []

    # Another tool name than the one signed: check 5.
    params = _mcp_call("getContact", {"id": 7}, iss=AGENT, aud=SUBAGENT)
    with pytest.raises(InvalidSignedRequestError) as e:
        await verifier.verify_mcp_tools_call({**params, "name": "deleteContact"})
    assert e.value.check == "args" and e.value.code == -32006
    # Other arguments: check 5.
    params = _mcp_call("getContact", {"id": 7}, iss=AGENT, aud=SUBAGENT)
    with pytest.raises(InvalidSignedRequestError):
        await verifier.verify_mcp_tools_call({**params, "arguments": {"id": 8}})
    # Another cmd than the endpoint's: check 5, and the nonce is not spent.
    params = _mcp_call("getContact", {"id": 7}, cmd="/crm", iss=AGENT, aud=SUBAGENT)
    with pytest.raises(InvalidSignedRequestError, match="command of the endpoint"):
        await verifier.verify_mcp_tools_call(params)
    assert (await verifier.verify_mcp_tools_call(params, cmd="/crm")).invocation.cmd == "/crm"
    # Unsigned.
    with pytest.raises(InvalidSignedRequestError, match="unsigned"):
        await verifier.verify_mcp_tools_call({"name": "getContact", "arguments": {}})


async def test_mcp_binding_policies_constrain_name_and_arguments():
    pol = [["like", ".name", "contacts.*"], ["==", ".arguments.region", "EU"]]
    root = _root(cmd="/crm", pol=pol)
    for name, arguments, allowed in (
        ("contacts.read", {"region": "EU"}, True),
        ("contacts.read", {"region": "US"}, False),
        ("deals.list", {"region": "EU"}, False),
    ):
        params = _mcp_call(name, arguments, cmd="/crm", chain=[root], iss=AGENT)
        verifier = _verifier()
        if allowed:
            verified = await verifier.verify_mcp_tools_call(params, cmd="/crm")
            assert verified.chain == [root]
        else:
            with pytest.raises(DelegationChainError) as e:
                await verifier.verify_mcp_tools_call(params, cmd="/crm")
            assert e.value.step == 6


@pytest.mark.parametrize("lifetime", [301, 600, 3600, 0, -1])
def test_a_sender_does_not_issue_a_request_living_over_300_seconds(lifetime):
    """§7.5 check 3: a sender MUST NOT issue a request whose exp is more than 300
    seconds after its iat."""
    with pytest.raises(ValueError):
        _call(_chain(), lifetime=lifetime)


def test_the_default_and_longest_lifetime_is_300_seconds():
    chain = _chain()
    for request in (_call(chain), _call(chain, lifetime=300)):
        assert request.exp - request.iat == 300
    assert _call(chain, lifetime=30).exp - NOW == 30
    challenge = challenge_invocation(
        KEYS[SUBAGENT], iss=SUBAGENT, target=CONSTRUCT, task_id=S_TASK, now=NOW
    )
    assert challenge.exp - challenge.iat == 300


@pytest.mark.parametrize("max_lifetime", [None, 301, 3600, 0])
def test_no_receiver_setting_accepts_a_request_living_over_300_seconds(max_lifetime):
    with pytest.raises(ValueError, match="max_lifetime"):
        RequestVerifier(_resolver(), CONSTRUCT, max_lifetime=max_lifetime)


async def test_a_stricter_receiver_may_accept_less():
    chain = _chain()
    with pytest.raises(InvalidSignedRequestError) as caught:
        await _verifier(max_lifetime=60).verify(SignedEnvelopes.of(_call(chain), chain), args=ARGS)
    assert caught.value.check == "time"
    await _verifier(max_lifetime=60).verify(
        SignedEnvelopes.of(_call(chain, lifetime=60), chain), args=ARGS
    )
