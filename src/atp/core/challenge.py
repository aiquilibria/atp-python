"""
ATP Challenge Handler (target side) — spec v0.2 §8.3, §10, §12.2

A framework-agnostic JSON-RPC 2.0 handler for ``atp.challenge``. Mount it on the
endpoint registered as the system's ``url``::

    handler = ChallengeHandler(proof_store, client)

    @app.post("/")
    async def challenge(request: Request):
        return await handler.handle(await request.body())

The handler validates the challenger identity against the Exchange (the challenger
must be a registered system) before it looks up the proof, so an unauthorized
caller learns nothing about which task identifiers exist. Denials and failures are
JSON-RPC error objects:

=========  ===============================================================
``-32001`` Proof not found for the requested ``task_id``
``-32002`` Proof retention window (TTL) has expired
``-32003`` Challenge denied — identity missing, unregistered, or barred
``-32004`` Challenge denied — challenger's Exchange not recognized
``-32005`` Challenger validation unavailable — Exchange unreachable (transient)
=========  ===============================================================

plus the standard ``-32700``, ``-32600``, ``-32601``, ``-32602``, and ``-32603``.

An expired Proof stays distinguishable from one that never existed after it is
deleted: the store's tombstone answers first, and otherwise the handler looks up
its own commit for the ``task_id`` at the Exchange and compares the retention
window (sketch ``timestamp`` + ``proof_ttl_seconds``).
"""

import inspect
import json
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from atp.core.client import ATPClient
from atp.core.exceptions import (
    ATPError,
    ATPNotFoundError,
    ATPProofExpiredError,
    ATPStorageError,
)
from atp.core.models import Proof, System
from atp.core.storage import ProofStore

logger = logging.getLogger(__name__)

CHALLENGE_METHOD = "atp.challenge"

# Spec §12.2
PROOF_NOT_FOUND = -32001
PROOF_EXPIRED = -32002
CHALLENGE_DENIED = -32003
EXCHANGE_NOT_RECOGNIZED = -32004
VALIDATION_UNAVAILABLE = -32005

# JSON-RPC 2.0
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# A challenge policy may bar registered challengers (spec §12.2, -32003).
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


def _same_exchange(a: str, b: str) -> bool:
    return a.rstrip("/").lower() == b.rstrip("/").lower()


class ChallengeHandler:
    """
    Serve ``atp.challenge`` requests from a local proof store (spec §12.2).

    Args:
        proof_store: Where the full proofs are kept.
        exchange: An ``ATPClient`` for the Exchange this system is registered
            with; used to resolve challenger identities (``GET /systems/{id}``).
        policy: Optional challenge policy. Called with the challenger's
            registration and the presented identity; returning ``False``
            denies the challenge with ``-32003``. May be async.
        system_id: This system's id at the Exchange, used to look up its own
            commit when a Proof is absent locally. Defaults to the first
            system registered through ``exchange``.
    """

    def __init__(
        self,
        proof_store: ProofStore,
        exchange: ATPClient,
        *,
        policy: ChallengePolicy | None = None,
        system_id: str | None = None,
    ):
        self.proof_store = proof_store
        self.exchange = exchange
        self.policy = policy
        self.system_id = system_id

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
                request = json.loads(request)
            except (ValueError, UnicodeDecodeError):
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
        denial = await self._authorize(request_id, params.get("challenger"))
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
        (spec §12.2): from the store's tombstone, else from this system's own
        commit at the Exchange (sketch timestamp + proof_ttl_seconds).
        """
        try:
            if await self.proof_store.expired_at(task_id) is not None:
                return True
        except ATPStorageError as e:
            logger.warning(f"Tombstone lookup for task {task_id} failed: {e}")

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

    async def _authorize(self, request_id: Any, challenger: Any) -> dict[str, Any] | None:
        """Return a ``-32003``/``-32004``/``-32005`` error response, or ``None`` if authorized."""
        if not isinstance(challenger, dict):
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "challenger identity missing"
            )
        system_id = challenger.get("system_id")
        if not isinstance(system_id, str) or not system_id:
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "challenger system_id missing"
            )

        presented_exchange = challenger.get("atp_exchange_url")
        if not isinstance(presented_exchange, str) or not presented_exchange:
            # A missing atp_exchange_url is a missing identity (§12.2).
            return _error(
                request_id,
                CHALLENGE_DENIED,
                "Challenge denied",
                "challenger atp_exchange_url missing",
            )
        own_exchange = self.exchange.config.exchange_url or ""
        if not _same_exchange(presented_exchange, own_exchange):
            return _error(
                request_id,
                EXCHANGE_NOT_RECOGNIZED,
                "Challenge denied",
                "challenger's atp_exchange_url is not an Exchange this system recognizes",
            )

        try:
            system = await self.exchange.get_system(system_id)
        except ATPNotFoundError:
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "challenger not registered"
            )
        except ATPError as e:
            logger.error(f"Challenger lookup for {system_id} failed: {e}")
            return _error(
                request_id,
                VALIDATION_UNAVAILABLE,
                "Challenger validation unavailable",
                "exchange unreachable; retry with backoff",
            )

        if self.policy is not None:
            allowed = self.policy(system, challenger)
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
    "VALIDATION_UNAVAILABLE",
    "CHALLENGE_METHOD",
    "ChallengeHandler",
    "ChallengePolicy",
    "PROOF_EXPIRED",
    "PROOF_NOT_FOUND",
    "challenge_result",
]
