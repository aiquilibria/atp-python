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
=========  ===============================================================

plus the standard ``-32700``, ``-32600``, ``-32601``, ``-32602``, and ``-32603``.
"""

import inspect
import json
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from atp.core.client import ATPClient
from atp.core.exceptions import (
    ATPAuthError,
    ATPNetworkError,
    ATPProofExpiredError,
    ATPQueryError,
    ATPStorageError,
)
from atp.core.models import StoredProof, System
from atp.core.storage import ProofStore

logger = logging.getLogger(__name__)

CHALLENGE_METHOD = "atp.challenge"

# Spec §12.2
PROOF_NOT_FOUND = -32001
PROOF_EXPIRED = -32002
CHALLENGE_DENIED = -32003

# JSON-RPC 2.0
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# A challenge policy may bar registered challengers (spec §12.2, -32003).
ChallengePolicy = Callable[[System, dict[str, Any]], bool | Awaitable[bool]]


def challenge_result(stored_proof: StoredProof) -> dict[str, Any]:
    """
    Return the authorized challenge result for a stored proof (spec §12.2).

    The result is the full proof record — ``proof_data``, ``created_at``, and
    ``expires_at`` — without SDK-internal bookkeeping such as ``trust_level``.
    """
    return stored_proof.model_dump(mode="json", exclude={"proof_data": {"task": {"trust_level"}}})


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
    """

    def __init__(
        self,
        proof_store: ProofStore,
        exchange: ATPClient,
        *,
        policy: ChallengePolicy | None = None,
    ):
        self.proof_store = proof_store
        self.exchange = exchange
        self.policy = policy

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
            stored_proof = await self.proof_store.get(task_id)
        except ATPProofExpiredError:
            return _error(request_id, PROOF_EXPIRED, "Proof expired", "ttl_expired")
        except ATPStorageError as e:
            logger.error(f"Challenge for task {task_id}: proof store error: {e}")
            return _error(request_id, INTERNAL_ERROR, "Internal error")

        if stored_proof is None:
            return _error(request_id, PROOF_NOT_FOUND, "Proof not found", "not_found")
        if stored_proof.expires_at < datetime.now(UTC):
            return _error(request_id, PROOF_EXPIRED, "Proof expired", "ttl_expired")

        return {"jsonrpc": "2.0", "result": challenge_result(stored_proof), "id": request_id}

    async def _authorize(self, request_id: Any, challenger: Any) -> dict[str, Any] | None:
        """Return a ``-32003`` (or ``-32603``) error response, or ``None`` if authorized."""
        if not isinstance(challenger, dict):
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "challenger identity missing"
            )
        system_id = challenger.get("system_id")
        if not isinstance(system_id, str) or not system_id:
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "challenger system_id missing"
            )

        own_exchange = self.exchange.config.exchange_url or ""
        presented_exchange = challenger.get("atp_exchange_url")
        if presented_exchange and not _same_exchange(presented_exchange, own_exchange):
            return _error(
                request_id,
                CHALLENGE_DENIED,
                "Challenge denied",
                "challenger is registered with an Exchange this system does not trust",
            )

        try:
            system = await self.exchange.get_system(system_id)
        except ATPQueryError:
            return _error(
                request_id, CHALLENGE_DENIED, "Challenge denied", "challenger not registered"
            )
        except (ATPNetworkError, ATPAuthError) as e:
            logger.error(f"Challenger lookup for {system_id} failed: {e}")
            return _error(request_id, INTERNAL_ERROR, "Internal error", "exchange unavailable")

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
    "CHALLENGE_METHOD",
    "ChallengeHandler",
    "ChallengePolicy",
    "PROOF_EXPIRED",
    "PROOF_NOT_FOUND",
    "challenge_result",
]
