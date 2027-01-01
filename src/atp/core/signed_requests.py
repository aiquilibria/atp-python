"""
Signed requests and delegation chains — spec v0.3 §7.5, §7.6, §9.4, §10, §13.4

A signed request carries a UCAN 1.0 invocation signed with a registered key of its
sender. Two kinds MUST be signed: ``atp.challenge`` requests and requests that
exercise a delegated capability; other requests MAY be.

=================  ==================================================================
``iss``            DID of the sender
``aud``            DID of the receiver (UCAN omits it on the wire when equal to ``sub``)
``sub``            the Construct for a delegated capability; the receiver for a Challenge
``cmd``            ``/atp/challenge``, or the delegated command; for MCP, the command
                   of the endpoint called (``/`` unless the system defines its own)
``args``           the request parameters (for an MCP ``tools/call``, exactly
                   ``{"name": …, "arguments": …}``: ``mcp_args``), or
                   ``{"digest": "sha256:…"}`` of a body
``prf``            CIDs of the delegation chain, root first; empty for a Challenge
``nonce/iat/exp``  replay protection; ``exp`` no more than 300 s after ``iat``
``meta.atp``       ``{"caller_task_id": …, "root_task_id": …}``
=================  ==================================================================

``RequestVerifier`` performs the receiver checks of §7.5 — (1) signature with a key
of ``iss`` valid at ``iat``, (2) ``aud``, (3) time window with at most 60 s of skew,
(4) nonce replay, (5) ``args`` against the request as received, (6) authority: for a
delegated capability, the chain verification of §9.4 steps 1–8; for ``atp.challenge``,
the rule of §10; for any other request without delegations, nothing further — the
receiver applies its usual rules for who may invoke it, and the signature establishes
only who is calling. A request failing checks 1–5 is refused with -32006, one whose
chain does not permit it with -32007 (HTTP 401 and 403).

A delegation chain ``D_1 … D_n`` is valid for an invocation ``I`` when:

1. each ``D_i`` is signed by a key of its ``iss`` valid at its issuance;
2. ``D_1.iss = D_1.sub`` is a registered Construct, and every ``D_i.sub = I.sub``;
3. ``D_i.aud = D_(i+1).iss`` and ``D_n.aud = I.iss``;
4. each ``D_(i+1).cmd`` is ``D_i.cmd`` or a sub-path, and ``I.cmd`` is within ``D_n.cmd``;
5. ``I.iat`` lies within every ``D_i``'s ``nbf``/``exp``, and ``D_(i+1).exp ≤ D_i.exp``;
6. ``I.args`` satisfies every ``D_i.pol``;
7. every ``D_i.meta.atp.root_task_id`` is ``I.meta.atp.root_task_id``, and
   ``D_1.meta.atp.issuer_task_id`` is that Task;
8. ``n`` does not exceed ``D_1.meta.atp.max_depth`` when present.

UCAN delegations carry no issuance time, so step 1 checks each delegation's key at
the time the chain is exercised: the invocation's ``iat`` (or, for a chain verified
on receipt, the time of receipt).
"""

import hashlib
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from atp.core.dagcbor import DagCborError, encode
from atp.core.exceptions import (
    ATPCredentialRequiredError,
    ATPError,
    ATPNotFoundError,
    ATPUnrecognizedExchangeError,
)
from atp.core.identity import KeyResolver, resolve_keys_valid_at, same_principal, split_did_url
from atp.core.keys import Signer
from atp.core.policy import PolicyError, evaluate
from atp.core.proof import is_valid_task_id
from atp.core.ucan import (
    Delegation,
    Invocation,
    Token,
    UCANError,
    command_covers,
    decode_delegation,
    decode_invocation,
    sign_delegation,
    sign_invocation,
)

CHALLENGE_COMMAND = "/atp/challenge"

MAX_CLOCK_SKEW = 60  # seconds (§7.5 check 3)
# Seconds: exp MUST be no more than this after iat (§7.5 check 3, §13.4). A sender MUST
# NOT issue a longer-lived request and a receiver MUST refuse one.
MAX_REQUEST_LIFETIME = 300

CONSTRUCT = "construct"

# JSON-RPC error codes (§12.2)
CHALLENGE_DENIED = -32003
EXCHANGE_NOT_RECOGNIZED = -32004
VALIDATION_UNAVAILABLE = -32005
INVALID_SIGNED_REQUEST = -32006
DELEGATED_CALL_REFUSED = -32007


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class SignedRequestError(ATPError):
    """A signed request failed a receiver check. ``code`` is its JSON-RPC error code."""

    code = INVALID_SIGNED_REQUEST

    def __init__(self, message: str, *, check: str | None = None):
        super().__init__(message)
        self.check = check


class InvalidSignedRequestError(SignedRequestError):
    """Signature, key validity, audience, time window, nonce, or args check failed (-32006)."""


class DelegationChainError(SignedRequestError):
    """
    A step of the delegation chain verification failed (§9.4); ``step`` is 1–8. The
    chain does not permit the call: refused with -32007 (§7.5, §12.2).
    """

    code = DELEGATED_CALL_REFUSED

    def __init__(self, step: int, message: str):
        super().__init__(f"§9.4 step {step}: {message}", check="authority")
        self.step = step


class UnregisteredIssuerError(SignedRequestError):
    """``iss`` does not resolve to a registered system (-32003)."""

    code = CHALLENGE_DENIED


class UnrecognizedIssuerExchangeError(SignedRequestError):
    """``iss`` is a system of an Exchange this receiver does not recognize (-32004)."""

    code = EXCHANGE_NOT_RECOGNIZED


class IssuerResolutionUnavailableError(SignedRequestError):
    """The Exchange could not be reached to resolve ``iss`` (-32005, transient)."""

    code = VALIDATION_UNAVAILABLE


class IssuerKeysUnreadableError(IssuerResolutionUnavailableError):
    """
    The receiver cannot read the keys or record of ``iss`` at its Exchange: it holds
    no Exchange credential where the Exchange requires one, or the Exchange refused
    it (an Exchange MAY require its credential for these reads, spec v0.3 §4.6). A key the
    receiver cannot read is a signature it cannot verify, so the request is refused
    (-32005); unlike an unreachable Exchange, a retry does not help until the
    receiver's credential is fixed.
    """


# ---------------------------------------------------------------------------
# Building delegations and invocations
# ---------------------------------------------------------------------------


def _atp_meta(**members: Any) -> dict[str, Any]:
    return {"atp": {k: v for k, v in members.items() if v is not None}}


def delegate(
    key: Signer,
    *,
    iss: str,
    aud: str,
    cmd: str,
    exp: int,
    root_task_id: str,
    pol: list[Any] | None = None,
    issuer_task_id: str | None = None,
    chain: list[Delegation] | None = None,
    max_depth: int | None = None,
    nbf: int | None = None,
    nonce: bytes | None = None,
) -> Delegation:
    """
    Sign a delegation (spec §7.6).

    Without ``chain`` this is a Construct's delegation: ``sub`` is the Construct
    (``iss``), ``meta.atp`` is ``{root_task_id: R, issuer_task_id: R}`` plus
    ``max_depth`` when given, and ``exp`` should be no later than the deadline of
    the Construct's Task ``R``.

    With ``chain`` (the delegations the holder received, root first) this is an
    onward delegation: ``sub`` stays the Construct, ``cmd`` must equal or narrow
    the parent's, ``exp`` must not exceed the parent's, ``pol`` lists only the
    added constraints (policies along a chain are conjunctive), and
    ``issuer_task_id`` is the holder's Task. A delegation that would exceed the
    root's ``max_depth`` is refused.
    """
    if not chain:
        return sign_delegation(
            key,
            iss=iss,
            aud=aud,
            sub=iss,
            cmd=cmd,
            pol=pol,
            exp=exp,
            nbf=nbf,
            nonce=nonce,
            meta=_atp_meta(
                root_task_id=root_task_id, issuer_task_id=root_task_id, max_depth=max_depth
            ),
        )
    parent, root = chain[-1], chain[0]
    if max_depth is not None:
        raise ValueError("max_depth is stated by the Construct's delegation only")
    if not same_principal(parent.aud, iss):
        raise ValueError("an onward delegation is issued by the parent's audience")
    if not command_covers(parent.cmd, cmd):
        raise ValueError(f"{cmd} is not within the parent's command {parent.cmd}")
    if parent.exp is not None and exp > parent.exp:
        raise ValueError("an onward delegation expires no later than its parent")
    if root.atp_meta.get("root_task_id") != root_task_id:
        raise ValueError("root_task_id is unchanged along a chain")
    depth = root.atp_meta.get("max_depth")
    if isinstance(depth, int) and len(chain) + 1 > depth:
        raise ValueError(f"the chain would exceed the Construct's max_depth {depth}")
    if not issuer_task_id:
        raise ValueError("an onward delegation names the holder's Task as issuer_task_id")
    return sign_delegation(
        key,
        iss=iss,
        aud=aud,
        sub=root.sub,
        cmd=cmd,
        pol=pol,
        exp=exp,
        nbf=nbf,
        nonce=nonce,
        meta=_atp_meta(root_task_id=root_task_id, issuer_task_id=issuer_task_id),
    )


def invoke(
    key: Signer,
    *,
    iss: str,
    aud: str,
    cmd: str,
    args: dict[str, Any],
    chain: list[Delegation] | None = None,
    caller_task_id: str | None = None,
    root_task_id: str | None = None,
    lifetime: int = MAX_REQUEST_LIFETIME,
    now: int | None = None,
    nonce: bytes | None = None,
) -> Invocation:
    """
    Sign a request (spec §7.5).

    For a delegated capability pass the ``chain`` (root first): ``sub`` is the
    Construct, ``prf`` the chain's CIDs, and ``meta.atp.root_task_id`` the
    Construct's Task (taken from the chain when not given). ``caller_task_id`` is
    the Task within which the call is made (REQUIRED on requests made within a
    Task, §7.2). Without a chain, ``sub`` is the receiver. ``lifetime`` (``exp - iat``)
    is at most ``MAX_REQUEST_LIFETIME``, 300 seconds (§7.5 check 3): a longer one is
    refused with ``ValueError``.
    """
    if isinstance(lifetime, bool) or not isinstance(lifetime, int):
        raise ValueError("a request's lifetime is a whole number of seconds")
    if not 0 < lifetime <= MAX_REQUEST_LIFETIME:
        raise ValueError(
            f"a signed request's exp is at most {MAX_REQUEST_LIFETIME} seconds after its iat "
            f"(§7.5 check 3): lifetime {lifetime} is refused"
        )
    chain = list(chain or [])
    if chain:
        if not caller_task_id:
            raise ValueError(
                "a delegated call is made within a Task: caller_task_id is required (§7.2)"
            )
        sub = chain[0].sub or ""
        root_task_id = root_task_id or chain[0].atp_meta.get("root_task_id")
    else:
        sub = aud
    issued = int(time.time()) if now is None else now
    meta = _atp_meta(caller_task_id=caller_task_id, root_task_id=root_task_id)
    return sign_invocation(
        key,
        iss=iss,
        sub=sub,
        aud=aud,
        cmd=cmd,
        args=args,
        prf=[d.cid for d in chain],
        iat=issued,
        exp=issued + lifetime,
        meta=meta if meta["atp"] else None,
        nonce=nonce,
    )


def challenge_invocation(
    key: Signer,
    *,
    iss: str,
    target: str,
    task_id: str,
    caller_task_id: str | None = None,
    now: int | None = None,
) -> Invocation:
    """
    The signed invocation of an ``atp.challenge`` (spec §10, §12.2): ``cmd``
    ``/atp/challenge``, ``sub`` the target, ``args`` ``{"task_id": …}``, no
    delegations.
    """
    return invoke(
        key,
        iss=iss,
        aud=target,
        cmd=CHALLENGE_COMMAND,
        args={"task_id": task_id},
        caller_task_id=caller_task_id,
        now=now,
    )


def body_digest(body: bytes) -> dict[str, str]:
    """``args`` binding a transport body too large to repeat: ``{"digest": "sha256:…"}``."""
    return {"digest": "sha256:" + hashlib.sha256(body).hexdigest()}


# ---------------------------------------------------------------------------
# Transport bindings (§7.5)
# ---------------------------------------------------------------------------

HTTP_INVOCATION_HEADER = "ATP-Invocation"
HTTP_PROOFS_HEADER = "ATP-Proofs"
JSONRPC_INVOCATION_PARAM = "atp_invocation"
JSONRPC_PROOFS_PARAM = "atp_proofs"
META_INVOCATION_KEY = "atp/invocation"  # MCP _meta and A2A message metadata
META_PROOFS_KEY = "atp/proofs"


@dataclass(frozen=True)
class SignedEnvelopes:
    """A signed request as carried by a transport: the invocation and its delegations."""

    invocation: str  # base64url envelope
    proofs: list[str] = field(default_factory=list)  # base64url envelopes, root first

    @classmethod
    def of(cls, invocation: Invocation, chain: Iterable[Delegation] = ()) -> SignedEnvelopes:
        return cls(invocation.to_base64url(), [d.to_base64url() for d in chain])


def http_headers(signed: SignedEnvelopes) -> dict[str, str]:
    """HTTP binding: ``ATP-Invocation`` and comma-separated ``ATP-Proofs``."""
    headers = {HTTP_INVOCATION_HEADER: signed.invocation}
    if signed.proofs:
        headers[HTTP_PROOFS_HEADER] = ",".join(signed.proofs)
    return headers


def from_http_headers(headers: Any) -> SignedEnvelopes | None:
    """Read the HTTP binding from a headers mapping (case-insensitive lookup)."""
    lower = {str(k).lower(): v for k, v in dict(headers).items()}
    invocation = lower.get(HTTP_INVOCATION_HEADER.lower())
    if not invocation:
        return None
    proofs = lower.get(HTTP_PROOFS_HEADER.lower()) or ""
    return SignedEnvelopes(
        str(invocation).strip(), [p.strip() for p in str(proofs).split(",") if p.strip()]
    )


def _put(container: dict[str, Any], inv_key: str, prf_key: str, signed: SignedEnvelopes) -> None:
    container[inv_key] = signed.invocation
    if signed.proofs:
        container[prf_key] = list(signed.proofs)


def _get(container: Any, inv_key: str, prf_key: str) -> SignedEnvelopes | None:
    if not isinstance(container, dict) or not container.get(inv_key):
        return None
    proofs = container.get(prf_key) or []
    if isinstance(proofs, str):
        proofs = [p for p in proofs.split(",") if p]
    if not isinstance(container[inv_key], str) or not isinstance(proofs, list):
        raise InvalidSignedRequestError("malformed signed request binding", check="binding")
    return SignedEnvelopes(container[inv_key], [str(p) for p in proofs])


def with_jsonrpc_params(params: dict[str, Any], signed: SignedEnvelopes) -> dict[str, Any]:
    """JSON-RPC 2.0 binding: ``params.atp_invocation`` and ``params.atp_proofs``."""
    out = dict(params)
    _put(out, JSONRPC_INVOCATION_PARAM, JSONRPC_PROOFS_PARAM, signed)
    return out


def from_jsonrpc_params(params: Any) -> SignedEnvelopes | None:
    return _get(params, JSONRPC_INVOCATION_PARAM, JSONRPC_PROOFS_PARAM)


def with_meta(meta: dict[str, Any] | None, signed: SignedEnvelopes) -> dict[str, Any]:
    """MCP ``_meta`` and A2A message ``metadata`` binding: ``atp/invocation``, ``atp/proofs``."""
    out = dict(meta or {})
    _put(out, META_INVOCATION_KEY, META_PROOFS_KEY, signed)
    return out


def from_meta(meta: Any) -> SignedEnvelopes | None:
    return _get(meta, META_INVOCATION_KEY, META_PROOFS_KEY)


# The MCP binding of a signed request (§7.5): for a ``tools/call``, ``cmd`` is the command
# of the MCP endpoint called (``/`` for a system that defines none; for a Construct, the
# attached server's command) and ``args`` are ``{"name": …, "arguments": …}``, so that the
# tool name is under the signature.
MCP_COMMAND = "/"


def mcp_args(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """The ``args`` of a signed MCP ``tools/call``: ``{"name": …, "arguments": …}``."""
    return {"name": name, "arguments": dict(arguments or {})}


def mcp_tools_call_params(
    name: str,
    arguments: dict[str, Any] | None,
    signed: SignedEnvelopes,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    The ``params`` of a signed MCP ``tools/call``: the tool ``name`` and ``arguments``,
    and the signed request in ``_meta`` (beside ``meta``, such as the request context
    of §7.2). Sign the invocation with ``args=mcp_args(name, arguments)``.
    """
    return {
        "name": name,
        "arguments": dict(arguments or {}),
        "_meta": with_meta(meta, signed),
    }


def from_mcp_tools_call(params: Any) -> tuple[SignedEnvelopes | None, dict[str, Any]]:
    """
    The signed request of an MCP ``tools/call`` (``None`` when unsigned) and the
    ``args`` its invocation must equal (``mcp_args`` of ``params``; absent
    ``arguments`` are ``{}``). Raises ``InvalidSignedRequestError`` for malformed
    ``params``.
    """
    if not isinstance(params, dict):
        raise InvalidSignedRequestError("tools/call params must be an object", check="binding")
    name, arguments = params.get("name"), params.get("arguments", {})
    if not isinstance(name, str) or not name:
        raise InvalidSignedRequestError("tools/call names a tool", check="binding")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise InvalidSignedRequestError("tools/call arguments must be an object", check="binding")
    return from_meta(params.get("_meta")), mcp_args(name, arguments)


# ---------------------------------------------------------------------------
# Replay cache (§7.5 check 4, §13.4)
# ---------------------------------------------------------------------------


class ReplayCache(Protocol):
    """Remembers each (issuer, nonce) until the request's expiry."""

    def seen(self, iss: str, nonce: bytes, now: float) -> bool: ...

    def record(self, iss: str, nonce: bytes, exp: float, now: float) -> None: ...


class InMemoryReplayCache:
    """A process-local ``ReplayCache``; entries are dropped once their expiry passes."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, bytes], float] = {}

    def _prune(self, now: float) -> None:
        for k in [k for k, exp in self._entries.items() if exp < now]:
            del self._entries[k]

    def seen(self, iss: str, nonce: bytes, now: float) -> bool:
        self._prune(now)
        return (split_did_url(iss)[0], nonce) in self._entries

    def record(self, iss: str, nonce: bytes, exp: float, now: float) -> None:
        self._prune(now)
        self._entries[(split_did_url(iss)[0], nonce)] = exp

    def __len__(self) -> int:
        return len(self._entries)


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedRequest:
    """A signed request that passed every receiver check."""

    invocation: Invocation
    chain: list[Delegation]

    @property
    def caller_task_id(self) -> str | None:
        value = self.invocation.atp_meta.get("caller_task_id")
        return value if isinstance(value, str) else None

    @property
    def root_task_id(self) -> str | None:
        value = self.invocation.atp_meta.get("root_task_id")
        return value if isinstance(value, str) else None


def _utc(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, tz=UTC)


async def _verify_token_signature(
    resolver: KeyResolver, token: Token, at: int, on_failure: Callable[[str], SignedRequestError]
) -> None:
    """Check ``token``'s signature with a key of its ``iss`` valid at ``at``."""
    did, kid = split_did_url(token.iss)
    try:
        keys = await resolve_keys_valid_at(resolver, did, _utc(at), kid)
    except ATPUnrecognizedExchangeError as e:
        raise UnrecognizedIssuerExchangeError(str(e), check="signature") from e
    except ATPNotFoundError as e:
        raise UnregisteredIssuerError(f"{did} is not a registered system", check="signature") from e
    except ATPCredentialRequiredError as e:
        raise IssuerKeysUnreadableError(
            f"cannot verify the signature of {did}: {e}", check="signature"
        ) from e
    except ATPError as e:
        raise IssuerResolutionUnavailableError(
            f"could not resolve {did}: {e}", check="signature"
        ) from e
    if not any(token.verify_signature(k.key) for k in keys if k.alg == token.alg):
        raise on_failure(f"no key of {did} valid at {at} verifies the signature")


async def verify_chain(
    resolver: KeyResolver,
    chain: list[Delegation],
    *,
    at: int,
    holder: str | None = None,
    invocation: Invocation | None = None,
) -> None:
    """
    Verify a delegation chain (spec §9.4), root first.

    With ``invocation``, all eight steps are checked against it (``at`` is its
    ``iat``). Without one — a chain verified on receipt of a delegation — the steps
    that concern only the chain are checked at ``at``, and the last delegation's
    ``aud`` must be ``holder``; step 6 then has no ``args`` to test (as for a
    capability listing, §7.5).

    Raises:
        DelegationChainError: naming the first step that fails
        UnregisteredIssuerError, UnrecognizedIssuerExchangeError,
        IssuerResolutionUnavailableError: when an issuer cannot be resolved
    """
    if not chain:
        raise DelegationChainError(2, "no delegation chain")
    root = chain[0]

    # Step 2: rooted in a registered Construct; one subject throughout.
    if root.sub is None or not same_principal(root.iss, root.sub):
        raise DelegationChainError(2, "the root delegation's iss is not its sub")
    subject = root.sub
    for d in chain:
        if d.sub is None or not same_principal(d.sub, subject):
            raise DelegationChainError(2, "every delegation has the Construct as sub")
    if invocation is not None and not same_principal(invocation.sub or "", subject):
        raise DelegationChainError(2, "the request's sub is not the chain's Construct")
    try:
        system_type = await resolver.system_type(split_did_url(root.iss)[0])
    except ATPUnrecognizedExchangeError as e:
        raise UnrecognizedIssuerExchangeError(str(e), check="authority") from e
    except ATPNotFoundError as e:
        raise DelegationChainError(2, f"{root.iss} is not a registered system") from e
    except ATPCredentialRequiredError as e:
        raise IssuerKeysUnreadableError(
            f"cannot confirm that {root.iss} is a registered Construct: {e}", check="authority"
        ) from e
    except ATPError as e:
        raise IssuerResolutionUnavailableError(f"could not resolve {root.iss}: {e}") from e
    if system_type != CONSTRUCT:
        raise DelegationChainError(2, f"{root.iss} is not a registered Construct")

    # Step 3: links connect.
    for parent, child in zip(chain, chain[1:], strict=False):
        if not same_principal(parent.aud, child.iss):
            raise DelegationChainError(3, "a delegation's aud is not the next one's iss")
    last_holder = invocation.iss if invocation is not None else holder
    if last_holder is not None and not same_principal(chain[-1].aud, last_holder):
        raise DelegationChainError(3, "the last delegation's aud is not the request's iss")

    # Step 4: commands narrow.
    for parent, child in zip(chain, chain[1:], strict=False):
        if not command_covers(parent.cmd, child.cmd):
            raise DelegationChainError(4, f"{child.cmd} is not within {parent.cmd}")
    if invocation is not None and not command_covers(chain[-1].cmd, invocation.cmd):
        raise DelegationChainError(4, f"{invocation.cmd} is not within {chain[-1].cmd}")

    # Step 5: time.
    for d in chain:
        if d.nbf is not None and at < d.nbf:
            raise DelegationChainError(5, "a delegation is not yet valid")
        if d.exp is not None and at > d.exp:
            raise DelegationChainError(5, "a delegation has expired")
    for parent, child in zip(chain, chain[1:], strict=False):
        if parent.exp is not None and (child.exp is None or child.exp > parent.exp):
            raise DelegationChainError(5, "a delegation outlives its parent")

    # Step 6: policy.
    if invocation is not None:
        for d in chain:
            try:
                if not evaluate(d.pol, invocation.args):
                    raise DelegationChainError(6, f"args do not satisfy the policy of {d.cid}")
            except PolicyError as e:
                raise DelegationChainError(6, str(e)) from e

    # Step 7: one root Task.
    root_task = root.atp_meta.get("root_task_id")
    if not isinstance(root_task, str) or root.atp_meta.get("issuer_task_id") != root_task:
        raise DelegationChainError(7, "the root delegation's issuer_task_id is not root_task_id")
    for d in chain:
        if d.atp_meta.get("root_task_id") != root_task:
            raise DelegationChainError(7, "root_task_id differs along the chain")
    if invocation is not None and invocation.atp_meta.get("root_task_id") != root_task:
        raise DelegationChainError(7, "the request's root_task_id is not the chain's")

    # Step 8: depth.
    max_depth = root.atp_meta.get("max_depth")
    if max_depth is not None:
        if not isinstance(max_depth, int) or isinstance(max_depth, bool):
            raise DelegationChainError(8, "max_depth is not an integer")
        if len(chain) > max_depth:
            raise DelegationChainError(8, f"the chain is longer than max_depth {max_depth}")

    # Step 1: signatures (last: the expensive step, after the structural ones).
    for d in chain:
        await _verify_token_signature(resolver, d, at, lambda m: DelegationChainError(1, m))


def _decode_chain(proofs: Iterable[Delegation | bytes | str]) -> list[Delegation]:
    chain = []
    for p in proofs:
        try:
            chain.append(p if isinstance(p, Delegation) else decode_delegation(p))
        except (UCANError, DagCborError) as e:
            raise DelegationChainError(1, f"malformed delegation: {e}") from e
    return chain


class RequestVerifier:
    """
    Receiver checks for signed requests (spec §7.5, §9.4, §13.4).

    Args:
        resolver: Resolves sender keys and system types (``ExchangeResolver``).
        did: This system's DID; requests must be addressed to it.
        replay_cache: Where nonces are remembered until expiry (default in memory).
        max_skew: Allowed clock skew in seconds (at most 60, §7.5).
        max_lifetime: Longest accepted ``exp - iat``, at most 300 seconds (§7.5
            check 3, §13.4: a receiver MUST refuse a request whose ``exp`` is more than
            300 seconds after its ``iat``); a shorter one is stricter. There is no
            setting that accepts a longer-lived request.
        clock: Wall clock in seconds (for tests).
    """

    def __init__(
        self,
        resolver: KeyResolver,
        did: str,
        *,
        replay_cache: ReplayCache | None = None,
        max_skew: int = MAX_CLOCK_SKEW,
        max_lifetime: int = MAX_REQUEST_LIFETIME,
        clock: Callable[[], float] = time.time,
    ):
        if max_skew > MAX_CLOCK_SKEW:
            raise ValueError("§7.5 allows at most 60 seconds of clock skew")
        if (
            isinstance(max_lifetime, bool)
            or not isinstance(max_lifetime, int)
            or not 0 < max_lifetime <= MAX_REQUEST_LIFETIME
        ):
            raise ValueError(
                f"a receiver refuses a request whose exp is more than {MAX_REQUEST_LIFETIME} "
                f"seconds after its iat (§7.5 check 3): max_lifetime {max_lifetime!r} is refused"
            )
        self.resolver = resolver
        self.did = did
        self.replay_cache: ReplayCache = replay_cache or InMemoryReplayCache()
        self.max_skew = max_skew
        self.max_lifetime = max_lifetime
        self._clock = clock

    async def verify(
        self,
        signed: SignedEnvelopes | Invocation | bytes | str,
        *,
        args: dict[str, Any] | None = None,
        body: bytes | None = None,
        proofs: Iterable[Delegation | bytes | str] = (),
        cmd: str | None = None,
    ) -> VerifiedRequest:
        """
        Run every receiver check of §7.5 on a signed request, before acting on it.

        Args:
            signed: The request's ``SignedEnvelopes`` (as read from a transport), or
                its invocation (envelope, base64url, or decoded).
            args: The request as received; the invocation's ``args`` must equal it.
            body: Alternatively, the transport body that ``args`` binds by digest.
            proofs: The delegations presented alongside, when ``signed`` is not a
                ``SignedEnvelopes``.
            cmd: The command the transport binding fixes (for MCP, the command of
                the endpoint called); the invocation's ``cmd`` must equal it (check 5).

        Returns:
            The verified invocation and its delegation chain (root first).

        Raises:
            SignedRequestError: the first check that fails; its ``code`` is the
                JSON-RPC error code: -32006 for checks 1–5, -32007 when the
                delegation chain does not permit the call, or -32003/-32004/-32005
                when the sender cannot be resolved.

        A request without delegations that is not a Challenge returns with an empty
        ``chain``: the receiver then applies its usual rules for who may invoke it.
        """
        if isinstance(signed, SignedEnvelopes):
            proofs = signed.proofs
            signed = signed.invocation
        try:
            invocation = signed if isinstance(signed, Invocation) else decode_invocation(signed)
        except (UCANError, DagCborError) as e:
            raise InvalidSignedRequestError(f"malformed invocation: {e}", check="format") from e
        iat, exp = invocation.iat, invocation.exp
        if iat is None or exp is None:
            raise InvalidSignedRequestError("a signed request carries iat and exp", check="time")

        # 1. Signature with a key of iss valid at iat.
        await _verify_token_signature(
            self.resolver,
            invocation,
            iat,
            lambda m: InvalidSignedRequestError(m, check="signature"),
        )

        # 2. Addressed to this system.
        if not same_principal(invocation.aud, self.did):
            raise InvalidSignedRequestError(
                f"addressed to {invocation.aud}, not {self.did}", check="audience"
            )

        # 3. Time window.
        now = self._clock()
        if iat > now + self.max_skew:
            raise InvalidSignedRequestError("issued in the future", check="time")
        if exp < now - self.max_skew:
            raise InvalidSignedRequestError("expired", check="time")
        if exp < iat or exp - iat > self.max_lifetime:
            raise InvalidSignedRequestError(
                f"exp must be within {self.max_lifetime} s after iat", check="time"
            )

        # 4. Nonce not seen from iss before exp (recorded once every check passes).
        if self.replay_cache.seen(invocation.iss, invocation.nonce, now):
            raise InvalidSignedRequestError("nonce replayed", check="nonce")

        # 5. args match the request as received.
        if body is not None:
            expected = body_digest(body)
        elif args is not None:
            expected = args
        else:
            raise InvalidSignedRequestError("nothing to match args against", check="args")
        try:
            matches = encode(invocation.args) == encode(expected)
        except DagCborError:
            matches = False
        if not matches:
            raise InvalidSignedRequestError(
                "args do not match the request as received", check="args"
            )
        if cmd is not None and invocation.cmd != cmd:
            raise InvalidSignedRequestError(
                f"cmd {invocation.cmd} is not {cmd}, the command of the endpoint called",
                check="args",
            )

        # 6. Authority.
        chain = _decode_chain(proofs)
        if invocation.cmd == CHALLENGE_COMMAND:
            if invocation.prf or chain:
                raise InvalidSignedRequestError(
                    "a Challenge carries no delegations", check="authority"
                )
            if not same_principal(invocation.sub or "", self.did):
                raise InvalidSignedRequestError(
                    "a Challenge's sub is its target", check="authority"
                )
            # The rule of §10: iss resolved to a registered system whose key verified (1).
        elif not invocation.prf:
            # Another request without delegations: the receiver's usual rules decide who
            # may invoke it; the signature establishes only who is calling (§7.5 check 6).
            chain = []
        else:
            by_cid = {d.cid: d for d in chain}
            try:
                ordered = [by_cid[c] for c in invocation.prf]
            except KeyError as e:
                raise DelegationChainError(1, f"delegation {e} was not presented") from e
            caller_task_id = invocation.atp_meta.get("caller_task_id")
            if not isinstance(caller_task_id, str) or not is_valid_task_id(caller_task_id):
                raise InvalidSignedRequestError(
                    "a delegated call carries meta.atp.caller_task_id, a version 4 UUID (§7.2)",
                    check="caller_task_id",
                )
            await verify_chain(self.resolver, ordered, at=iat, invocation=invocation)
            chain = ordered

        self.replay_cache.record(invocation.iss, invocation.nonce, exp + self.max_skew, now)
        return VerifiedRequest(invocation, chain)

    async def verify_mcp_tools_call(
        self, params: Any, *, cmd: str = MCP_COMMAND
    ) -> VerifiedRequest:
        """
        Verify a signed MCP ``tools/call`` (the MCP binding of §7.5): the signed request
        in ``params._meta``, its ``args`` exactly ``{"name": params.name, "arguments":
        params.arguments}``, its ``cmd`` the command of the endpoint called (``cmd``,
        ``/`` for a system that defines none).

        Raises:
            SignedRequestError: as ``verify``; an unsigned call fails with -32006.
        """
        signed, args = from_mcp_tools_call(params)
        if signed is None:
            raise InvalidSignedRequestError("unsigned request (§7.5)", check="binding")
        return await self.verify(signed, args=args, cmd=cmd)

    async def verify_delegations(
        self, proofs: Iterable[Delegation | bytes | str], *, at: int | None = None
    ) -> list[Delegation]:
        """
        Verify delegations received for this system (spec §9.4, on receipt): the
        chain must end in a delegation to this system and be valid now.
        """
        chain = _decode_chain(proofs)
        when = int(self._clock()) if at is None else at
        await verify_chain(self.resolver, chain, at=when, holder=self.did)
        return chain


__all__ = [
    "CHALLENGE_COMMAND",
    "DELEGATED_CALL_REFUSED",
    "DelegationChainError",
    "HTTP_INVOCATION_HEADER",
    "HTTP_PROOFS_HEADER",
    "InMemoryReplayCache",
    "InvalidSignedRequestError",
    "IssuerResolutionUnavailableError",
    "IssuerKeysUnreadableError",
    "JSONRPC_INVOCATION_PARAM",
    "JSONRPC_PROOFS_PARAM",
    "META_INVOCATION_KEY",
    "META_PROOFS_KEY",
    "MCP_COMMAND",
    "MAX_CLOCK_SKEW",
    "MAX_REQUEST_LIFETIME",
    "ReplayCache",
    "RequestVerifier",
    "SignedEnvelopes",
    "SignedRequestError",
    "UnrecognizedIssuerExchangeError",
    "UnregisteredIssuerError",
    "VerifiedRequest",
    "body_digest",
    "challenge_invocation",
    "delegate",
    "from_http_headers",
    "from_jsonrpc_params",
    "from_mcp_tools_call",
    "from_meta",
    "http_headers",
    "invoke",
    "mcp_args",
    "mcp_tools_call_params",
    "verify_chain",
    "with_jsonrpc_params",
    "with_meta",
]
