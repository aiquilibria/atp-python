"""
ATP Challenge Handler (target side) — spec v0.3 §8.3, §10, §12.2

A framework-agnostic JSON-RPC 2.0 handler for ``atp.challenge``. Mount it on the
endpoint registered as the system's ``url``::

    handler = ChallengeHandler(proof_store, client)

    @app.post("/")
    async def challenge(request: Request):
        return await handler.handle(await request.body())

A Challenge is a signed request (§7.5, §10): ``params.atp_invocation`` carries a UCAN
invocation with ``cmd: "/atp/challenge"``, ``sub`` this system, ``args:
{"task_id": …}``, and no delegations. A signed request with another ``cmd``, another
``sub`` or ``aud``, or delegations is not a Challenge and is refused with ``-32006``,
whatever its ``args``. The challenger identifies itself by the invocation: it is its
``iss``; a ``challenger`` object, when present, is informational, and the challenger's
Exchange is the host of its DID. The handler accepts it when ``iss`` resolves to
a registered system whose key, valid at ``iat``, verifies the signature, and the
receiver checks of §7.5 pass — all before it looks up the proof, so an unauthorized
caller learns nothing about which task identifiers exist. This replaces the v0.2
lookup of a presented challenger identity. Denials and failures are JSON-RPC error
objects:

=========  ===============================================================
``-32001`` Proof not found for the requested ``task_id``
``-32002`` Proof retention window (TTL) has expired
``-32003`` Challenge denied — unsigned, sender unregistered, or barred by policy
``-32004`` Challenge denied — the sender's DID names an unrecognized Exchange
``-32005`` Challenger validation unavailable — Exchange unreachable (transient), or
           this system cannot read the challenger's keys (no Exchange credential,
           or a refused one, spec v0.3 §4.6)
``-32006`` Invalid signed request — signature, key validity, audience, time
           window, nonce, or args check failed
``-32007`` Delegated call refused (not a Challenge code; served calls, §7.5)
=========  ===============================================================

plus the standard ``-32700``, ``-32600``, ``-32601``, ``-32602``, and ``-32603``.

An expired Proof stays distinguishable from one that never existed after it is
deleted: the store's tombstone answers first, and otherwise the handler looks up
its own commit for the ``task_id`` at the Exchange and compares the retention
window (sketch ``timestamp`` + ``proof_ttl_seconds``). A Proof is answered with until
its retention ends, a retention that an assessment citing it as evidence restarted
included (``ProofStore.retain``, spec v0.3 §5.1), and ``-32002`` only after.
"""

import inspect
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from atp.core.client import ATPClient
from atp.core.exceptions import (
    ATPCredentialRequiredError,
    ATPError,
    ATPNotFoundError,
    ATPProofExpiredError,
    ATPStorageError,
    ATPUnrecognizedExchangeError,
)
from atp.core.hashing import parse_json
from atp.core.identity import ExchangeResolver, split_did_url
from atp.core.models import Proof, System
from atp.core.signed_requests import (
    CHALLENGE_COMMAND,
    INVALID_SIGNED_REQUEST,
    IssuerKeysUnreadableError,
    RequestVerifier,
    SignedRequestError,
    from_jsonrpc_params,
)
from atp.core.storage import ProofStore

logger = logging.getLogger(__name__)

CHALLENGE_METHOD = "atp.challenge"

# Spec §12.2
PROOF_NOT_FOUND = -32001
PROOF_EXPIRED = -32002
CHALLENGE_DENIED = -32003
EXCHANGE_NOT_RECOGNIZED = -32004
VALIDATION_UNAVAILABLE = -32005
INVALID_SIGNATURE = INVALID_SIGNED_REQUEST  # -32006

# JSON-RPC 2.0
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# A challenge policy may bar registered challengers (spec §12.2, -32003). It is called
# with the challenger's registration and ``{"did": <iss>}`` merged over any
# informational ``params.challenger`` object the request presents.
ChallengePolicy = Callable[[System, dict[str, Any]], bool | Awaitable[bool]]


def challenge_result(proof: Proof) -> dict[str, Any]:
    """
    Serialize a newly built Proof as a challenge result (spec §5.1, §12.2).

    For a stored Proof use ``ProofStore.get_record`` instead, which returns the
    Proof exactly as recorded.
    """
    return proof.model_dump(mode="json")


def _error(request_id: Any, code: int, message: str, reason: str | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if reason is not None:
        error["data"] = {"reason": reason}
    return {"jsonrpc": "2.0", "error": error, "id": request_id}


class ChallengeHandler:
    """
    Serve ``atp.challenge`` requests from a local proof store (spec §12.2).

    Args:
        proof_store: Where the full proofs are kept.
        exchange: An ``ATPClient`` for the Exchange this system is registered
            with, holding its API key; used to resolve challengers' keys
            (``GET /systems/{id}/keys``, read with that key, spec v0.3 §4.6).
        policy: Optional challenge policy. Called with the challenger's
            registration and identity; returning ``False`` denies the challenge
            with ``-32003``. May be async.
        system_id: This system's id at the Exchange, used to look up its own
            commit when a Proof is absent locally. Defaults to the first
            system registered through ``exchange``.
        verifier: The ``RequestVerifier`` for signed requests. Defaults to one
            for this system's DID that resolves keys through ``exchange``, with
            an in-memory replay cache.
        recognized_exchanges: Base URIs of further Exchanges (the challenger's
            Exchange is the host of its DID). In v0.3 this system holds no
            credential for them, so their systems' Challenges cannot be verified
            and are denied with -32004, as are those of unrecognized Exchanges.
    """

    def __init__(
        self,
        proof_store: ProofStore,
        exchange: ATPClient,
        *,
        policy: ChallengePolicy | None = None,
        system_id: str | None = None,
        verifier: RequestVerifier | None = None,
        recognized_exchanges: list[str] | None = None,
    ):
        self.proof_store = proof_store
        self.exchange = exchange
        self.policy = policy
        self.system_id = system_id
        self.verifier = verifier
        self.resolver = ExchangeResolver(exchange, recognized_exchanges=recognized_exchanges or [])

    def _verifier(self) -> RequestVerifier | None:
        if self.verifier is None and self.exchange.did is not None:
            self.verifier = RequestVerifier(self.resolver, self.exchange.did)
        return self.verifier

    async def handle(self, request: Any) -> dict[str, Any] | None:
        """
        Handle one JSON-RPC 2.0 request.

        Args:
            request: The request body — raw ``bytes``/``str`` or a parsed ``dict``.

        Returns:
            The JSON-RPC response object, or ``None`` for a notification
            (a request without ``id``), which gets no response.
        """
        if isinstance(request, (bytes, bytearray, str)):
            try:
                # Strictly: no duplicate member names, unpaired surrogates, or
                # integers beyond 2^53 − 1 (spec §5.3).
                request = parse_json(request)
            except ValueError:
                return _error(None, PARSE_ERROR, "Parse error")

        if not isinstance(request, dict):
            return _error(None, INVALID_REQUEST, "Invalid Request")
        request_id = request.get("id")
        if (
            request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
            or not isinstance(request_id, (str, int, type(None)))
            or isinstance(request_id, bool)
        ):
            return _error(request_id, INVALID_REQUEST, "Invalid Request")
        if "id" not in request:
            return None
        if request["method"] != CHALLENGE_METHOD:
            return _error(request_id, METHOD_NOT_FOUND, "Method not found")

        params = request.get("params")
        if not isinstance(params, dict):
            return _error(request_id, INVALID_PARAMS, "Invalid params", "params must be an object")
        task_id = params.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            return _error(request_id, INVALID_PARAMS, "Invalid params", "task_id is required")

        # Authorize before touching the proof store (spec §8.3 step 3, §10).
        denial = await self._authorize(request_id, params, task_id)
        if denial is not None:
            return denial

        try:
            # Returned exactly as recorded — never re-serialized or rewritten (§12.2).
            record = await self.proof_store.get_record(task_id)
        except ATPProofExpiredError:
            return _error(request_id, PROOF_EXPIRED, "Proof expired", "ttl_expired")
        except ATPStorageError as e:
            logger.error(f"Challenge for task {task_id}: proof store error: {e}")
            return _error(request_id, INTERNAL_ERROR, "Internal error")

        if record is None:
            if await self._expired(task_id):
                return _error(request_id, PROOF_EXPIRED, "Proof expired", "ttl_expired")
            return _error(request_id, PROOF_NOT_FOUND, "Proof not found", "not_found")

        return {"jsonrpc": "2.0", "result": record, "id": request_id}

    async def _expired(self, task_id: str) -> bool:
        """
        True when an absent Proof existed and its retention window has ended
        (spec §12.2): from the store's tombstone, which records the end of
        retention an assessment citing the Proof as evidence restarted (§5.1), else
        from this system's own commit at the Exchange (sketch timestamp +
        proof_ttl_seconds), unless the store keeps a later end of retention for
        the Task that has not passed: the Proof should then be held, and is
        reported not found.
        """
        try:
            if await self.proof_store.expired_at(task_id) is not None:
                return True
        except ATPStorageError as e:
            logger.warning(f"Tombstone lookup for task {task_id} failed: {e}")
        try:
            later = await self.proof_store.retained_until(task_id)
        except ATPStorageError as e:
            logger.warning(f"Retention lookup for task {task_id} failed: {e}")
            later = None
        if later is not None and later > datetime.now(UTC):
            logger.error(
                f"Task {task_id} is retained until {later.isoformat()} as evidence (§5.1), "
                "but its Proof is missing from the local store"
            )
            return False

        system_id = self.system_id or next(iter(self.exchange._registered_systems.values()), None)
        if not system_id:
            return False
        try:
            commit = await self.exchange.get_commit_by_system_and_task(system_id, task_id)
        except ATPError:
            return False  # never committed (or undeterminable): not found
        ttl = timedelta(seconds=self.exchange.config.proof_ttl_seconds)
        if commit.proof_sketch.timestamp + ttl <= datetime.now(UTC):
            return True
        logger.error(
            f"Task {task_id} is committed and within its retention window, "
            "but its Proof is missing from the local store"
        )
        return False

    async def _authorize(
        self, request_id: Any, params: dict[str, Any], task_id: str
    ) -> dict[str, Any] | None:
        """Verify the signed Challenge (§7.5, §10); return an error response, or ``None``."""
        try:
            signed = from_jsonrpc_params(params)
        except SignedRequestError as e:
            return _error(request_id, e.code, "Invalid signed request", str(e))
        if signed is None:
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "unsigned challenge (§7.5)"
            )
        verifier = self._verifier()
        if verifier is None:
            logger.error("Cannot verify challenges: this system is not registered")
            return _error(request_id, INTERNAL_ERROR, "Internal error")
        try:
            # cmd is fixed by the method: a signed request for anything else, whatever
            # its args, is not a Challenge and releases no Proof (§10, §12.2). With
            # cmd "/atp/challenge" the verifier also requires sub to be this system
            # and no delegations.
            verified = await verifier.verify(
                signed, args={"task_id": task_id}, cmd=CHALLENGE_COMMAND
            )
        except SignedRequestError as e:
            if isinstance(e, IssuerKeysUnreadableError):
                # Not transient: this system cannot read keys at its Exchange (no
                # credential where the Exchange requires one, or a refused one, spec
                # v0.3 §4.6). Refused, never
                # answered unverified.
                logger.error(f"Cannot verify the Challenge: {e}")
                return _error(
                    request_id,
                    VALIDATION_UNAVAILABLE,
                    "Challenger validation unavailable",
                    "the target cannot read the challenger's keys at its Exchange",
                )
            if e.code == VALIDATION_UNAVAILABLE:
                logger.error(f"Challenger validation unavailable: {e}")
                return _error(
                    request_id,
                    VALIDATION_UNAVAILABLE,
                    "Challenger validation unavailable",
                    "exchange unreachable; retry with backoff",
                )
            message = (
                "Invalid signed request" if e.code == INVALID_SIGNATURE else "Challenge denied"
            )
            return _error(request_id, e.code, message, str(e))

        if self.policy is not None:
            iss = split_did_url(verified.invocation.iss)[0]
            try:
                system = await self.resolver.system(iss)
            except ATPUnrecognizedExchangeError as e:
                return _error(request_id, EXCHANGE_NOT_RECOGNIZED, "Challenge denied", str(e))
            except ATPNotFoundError:
                return _error(
                    request_id, CHALLENGE_DENIED, "Challenge denied", "challenger not registered"
                )
            except ATPCredentialRequiredError as e:
                logger.error(f"Challenger lookup for {iss} refused: {e}")
                return _error(
                    request_id,
                    VALIDATION_UNAVAILABLE,
                    "Challenger validation unavailable",
                    "the target cannot read the challenger's record at its Exchange",
                )
            except ATPError as e:
                logger.error(f"Challenger lookup for {iss} failed: {e}")
                return _error(
                    request_id,
                    VALIDATION_UNAVAILABLE,
                    "Challenger validation unavailable",
                    "exchange unreachable; retry with backoff",
                )
            presented = params.get("challenger")
            identity = {**(presented if isinstance(presented, dict) else {}), "did": iss}
            allowed = self.policy(system, identity)
            if inspect.isawaitable(allowed):
                allowed = await allowed
            if not allowed:
                return _error(
                    request_id, CHALLENGE_DENIED, "Challenge denied", "barred by challenge policy"
                )
        return None


__all__ = [
    "CHALLENGE_DENIED",
    "EXCHANGE_NOT_RECOGNIZED",
    "INVALID_SIGNATURE",
    "VALIDATION_UNAVAILABLE",
    "CHALLENGE_METHOD",
    "ChallengeHandler",
    "ChallengePolicy",
    "PROOF_EXPIRED",
    "PROOF_NOT_FOUND",
    "challenge_result",
]
