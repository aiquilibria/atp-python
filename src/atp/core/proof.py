"""
ATP Proof content builders — spec v0.2 §5.1

Build the ``invocation`` and ``outcome`` objects of a full Proof in the shape the
spec defines, so their hashes reproduce across implementations::

    invocation = {"method": ..., "trigger": {"source": ..., ...}, "input": {"query": ..., ...}}
    outcome    = {"result": {"response": ..., "actions": [...]}, "status": ..., "error": ...}
"""

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from atp.core.hashing import (
    check_context,
    compute_classification_hash,
    compute_context_hash,
    compute_dependencies_hash,
    hash_with_prefix,
)
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    ATPMetadata,
    Capability,
    Cryptography,
    Dependency,
    Proof,
    ProofStorage,
)
from atp.core.parts import validate_parts

# Free string (spec §5.1); RECOMMENDED values are listed in TRIGGER_SOURCES.
DEFAULT_TRIGGER_SOURCE = "user_api"
TRIGGER_SOURCES = ("user_api", "agent", "construct", "schedule", "event")


def build_invocation(
    query: Any,
    *,
    method: str = "query",
    source: str = DEFAULT_TRIGGER_SOURCE,
    requester_system_uri: str | None = None,
    caller_task_id: str | None = None,
    authenticated: bool | None = None,
    context: dict[str, Any] | None = None,
    parameters: dict[str, Any] | None = None,
    parts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Build a Proof ``invocation`` object (spec §5.1, §5.4).

    Optional trigger and input members are included only when supplied.

    Args:
        query: The task input.
        method: ``"query"``, ``"scheduled"``, or ``"event"`` (spec §5.4).
        source: What triggered execution — a free string; ``TRIGGER_SOURCES``
            lists the recommended values (spec §5.1).
        requester_system_uri: System URI of the requesting ATP system, if any.
        caller_task_id: The caller's Task within which the request was made (the
            request's ``caller_task_id``, spec §7.2). With ``requester_system_uri`` it is
            what identifies the caller of an unsigned request, recorded as
            ``trigger.caller_task_id`` (spec v0.3 §5.1); a signed request is recorded as
            a ``ucan/invocation`` part instead.
        authenticated: Whether the requester was authenticated.
        context: Input context, if any.
        parameters: Input parameters, if any.
        parts: Content parts (spec §5.6), in order — see ``atp.core.parts``.
            Validated; the order is recorded and hashed.
    """
    trigger: dict[str, Any] = {"source": source}
    if requester_system_uri is not None:
        trigger["requester_system_uri"] = requester_system_uri
    if caller_task_id is not None:
        trigger["caller_task_id"] = caller_task_id
    if authenticated is not None:
        trigger["authenticated"] = authenticated
    task_input: dict[str, Any] = {"query": query}
    if context is not None:
        task_input["context"] = context
    if parameters is not None:
        task_input["parameters"] = parameters
    if parts is not None:
        validate_parts(parts)
        task_input["parts"] = list(parts)
    return {"method": method, "trigger": trigger, "input": task_input}


def build_outcome(
    response: Any,
    *,
    status: str = "success",
    actions: list[Any] | None = None,
    error: Any = None,
) -> dict[str, Any]:
    """
    Build a Proof ``outcome`` object (spec §5.1)::

        {"result": {"response": response, "actions": actions}, "status": status, "error": error}
    """
    return {
        "result": {"response": response, "actions": list(actions or [])},
        "status": status,
        "error": error,
    }


def build_error_outcome(
    code: str,
    message: str,
    *,
    result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build the outcome of a failed Task (spec §5.1)::

        {"status": "error", "error": {"code": code, "message": message}}

    with ``result`` carrying partial results when given (omitted otherwise). A
    failed Task is recorded, hashed, and committed like any other.
    """
    outcome: dict[str, Any] = {
        "status": "error",
        "error": {"code": str(code), "message": str(message)},
    }
    if result is not None:
        outcome["result"] = result
    return outcome


def build_proof(
    *,
    system_uri: str,
    task_id: str,
    invocation: dict[str, Any],
    outcome: dict[str, Any],
    ttl_seconds: int,
    system_type: str = "agent",
    classification: Capability | None = None,
    dependencies: Iterable[Dependency] = (),
    timestamp: datetime | None = None,
    created_at: datetime | None = None,
    context: dict[str, Any] | None = None,
) -> Proof:
    """
    Assemble a full Proof (spec §5.1) and compute its hashes.

    ``invocation`` and ``outcome`` are recorded and hashed exactly as given;
    any extra members are kept and covered by the hashes.

    Args:
        system_uri: The executing system's URI at the Exchange.
        task_id: Version 4 UUID generated before execution.
        invocation: Recorded invocation (see ``build_invocation``).
        outcome: Recorded outcome (see ``build_outcome``).
        ttl_seconds: How long the Proof is retained locally.
        system_type: ``"agent"``, ``"toolbox"``, or ``"construct"``.
        classification: Task classification (spec §6.1). Every Proof carries one;
            without it the Task is recorded as ``unclassified``
            (``DEFAULT_CLASSIFICATION``). It is hashed into ``classification_hash``
            and so into ``proof_hash`` (§5.5): set it here, not after.
        dependencies: Declared dependencies (spec §8.4).
        timestamp: Task completion time (default: now).
        created_at: When the Proof is stored (default: ``timestamp``).
        context: What invoked the Task (spec v0.3 §5.1): ``build_context(...)`` —
            ``{"invoked_by": {"system_uri", "task_id"}}`` for a Task that executes a
            request made within another Task, the empty object (the default) when
            nothing ATP can name invoked it. Hashed into ``context_hash`` and so into
            ``proof_hash`` (§5.5): set it here, not after.
    """
    require_valid_task_id(task_id)
    context = {} if context is None else context
    ok, message = check_context(context)
    if not ok:
        raise ValueError(message)
    timestamp = timestamp or datetime.now(UTC)
    created_at = created_at or timestamp
    deps = list(dependencies)
    metadata = ATPMetadata(
        system_uri=system_uri,
        system_type=system_type,
        task_id=task_id,
        classification=classification or DEFAULT_CLASSIFICATION,
        context=context,
    )
    return Proof(
        atp_metadata=metadata,
        invocation=invocation,
        outcome=outcome,
        dependencies=deps,
        cryptography=Cryptography(
            invocation_hash=hash_with_prefix(invocation),
            outcome_hash=hash_with_prefix(outcome),
            dependencies_hash=compute_dependencies_hash(deps),
            classification_hash=compute_classification_hash(metadata.classification_record()),
            context_hash=compute_context_hash(context),
        ),
        timestamp=timestamp,
        storage=ProofStorage(
            created_at=created_at,
            ttl_days=ttl_seconds // 86400,
            expires_at=created_at + timedelta(seconds=ttl_seconds),
        ),
    )


def build_context(system_uri: str | None = None, task_id: str | None = None) -> dict[str, Any]:
    """
    The context of a Task (spec v0.3 §5.1): ``{"invoked_by": {"system_uri",
    "task_id"}}`` when both the caller's System URI and its Task are known (the
    request identified them), otherwise ``{}``: nothing ATP can name invoked it.
    """
    if system_uri and task_id:
        return {"invoked_by": {"system_uri": system_uri, "task_id": task_id}}
    return {}


def caller_of_request(request: Any) -> tuple[str | None, str | None]:
    """
    The caller an unsigned request identifies (spec §5.1, §7.2): the
    ``(requester_system_uri, caller_task_id)`` of its ATP request context — read from
    ``atp_metadata`` at the top level of a body, or from an MCP ``_meta`` /
    A2A ``metadata`` that carries it — each ``None`` when absent or not a string. A
    signed request identifies its caller by its invocation instead (``iss`` and
    ``meta.atp.caller_task_id``).
    """
    if not isinstance(request, dict):
        return None, None
    meta: Any = request.get("atp_metadata")
    if not isinstance(meta, dict):
        for member in ("_meta", "metadata"):
            holder = request.get(member)
            if isinstance(holder, dict) and isinstance(holder.get("atp_metadata"), dict):
                meta = holder["atp_metadata"]
                break
    if not isinstance(meta, dict):
        return None, None
    uri, task = meta.get("requester_system_uri"), meta.get("caller_task_id")
    return (uri if isinstance(uri, str) else None, task if isinstance(task, str) else None)


def record_request(
    query: Any,
    *,
    request: Any = None,
    signed: Any = None,
    method: str = "query",
    source: str | None = None,
    parts: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    The ``invocation`` and the ``context`` of a Task that executes a request (spec v0.3
    §5.1): what identified the caller is recorded, and the context names it.

    - ``signed``: the signed invocation (``atp.core.ucan.Invocation``) of a signed
      request. It is recorded as the first ``ucan/invocation`` part of
      ``invocation.input.parts``, and the context's ``invoked_by`` is the System URI
      whose DID is its ``iss`` with its ``meta.atp.caller_task_id``.
    - otherwise ``request``: an unsigned request (its body, or its ATP request context,
      §7.2): its ``requester_system_uri`` and ``caller_task_id`` are recorded as
      ``invocation.trigger.requester_system_uri`` and ``.caller_task_id``, and named
      in the context.

    A request that identifies no caller (both are needed) gives the context ``{}``.
    ``source`` defaults to ``agent`` for a request that identifies a caller, else
    ``user_api``.
    """
    from atp.core.identity import split_did_url, system_uri_from_did
    from atp.core.parts import invocation_part

    if signed is not None:
        caller_task_id = signed.atp_meta.get("caller_task_id")
        system_uri = system_uri_from_did(split_did_url(signed.iss)[0])
        context = build_context(
            system_uri, caller_task_id if isinstance(caller_task_id, str) else None
        )
        recorded = build_invocation(
            query,
            method=method,
            source=source or ("agent" if context else DEFAULT_TRIGGER_SOURCE),
            authenticated=True,
            parts=[invocation_part(signed), *(parts or [])],
        )
        return recorded, context
    requester, caller_task_id = caller_of_request(request)
    context = build_context(requester, caller_task_id)
    recorded = build_invocation(
        query,
        method=method,
        source=source or ("agent" if context else DEFAULT_TRIGGER_SOURCE),
        requester_system_uri=requester,
        caller_task_id=caller_task_id,
        parts=parts,
    )
    return recorded, context


def build_response_context(
    proof: Proof,
    assessments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Build the ATP response context for a completed Task (spec §7.3)::

        {"atp_metadata": {"responder_system_uri": ..., "responder_task_id": ...},
         "outcome": <the outcome exactly as recorded in the Proof>}

    The requester recomputes ``outcome_hash`` from this ``outcome`` and compares
    it with the committed Proof Sketch (§8.2 step 4). ``assessments`` may carry a
    self-reported integrity level only; Quality and Compliance MUST NOT be
    self-reported.
    """
    meta: dict[str, Any] = {
        "responder_system_uri": proof.atp_metadata.system_uri,
        "responder_task_id": proof.task_id,
    }
    if assessments:
        meta["assessments"] = assessments
    return {"atp_metadata": meta, "outcome": proof.outcome}


RESPONSE_META_KEY = "atp/response"  # MCP CallToolResult _meta, A2A reply metadata (§7.5)


def response_context_of(response: Any) -> dict[str, Any] | None:
    """
    The response context (§7.3) of a response, in any binding of §7.5: ``atp_metadata``
    and ``outcome`` at the top level of an HTTP body; ``_meta["atp/response"]`` of an
    MCP ``CallToolResult``; ``metadata["atp/response"]`` of an A2A reply (message or
    task). A JSON-RPC envelope is read through its ``result``.
    """
    if not isinstance(response, dict):
        return None
    if isinstance(response.get("atp_metadata"), dict):
        return response
    if response.get("jsonrpc") is not None and "result" in response:
        return response_context_of(response["result"])
    for member in ("_meta", "metadata"):
        meta = response.get(member)
        context = meta.get(RESPONSE_META_KEY) if isinstance(meta, dict) else None
        if isinstance(context, dict) and isinstance(context.get("atp_metadata"), dict):
            return context
    return None


def build_request_context(
    caller_task_id: str,
    *,
    requester_system_uri: str | None = None,
    dependencies: list[dict[str, Any]] | None = None,
    requirements: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build the ATP request context of a request made within a Task (spec §7.2)::

        {"atp_metadata": {"requester_system_uri": ..., "caller_task_id": ...,
                          "context": {"dependencies": [...]}, "requirements": {...}}}

    ``caller_task_id`` — the version 4 UUID of the caller's in-flight Task — is
    REQUIRED on every request made within a Task. On a signed request it also
    travels in ``meta.atp.caller_task_id`` (§7.5), which binds it to the caller.
    """
    meta: dict[str, Any] = {}
    if requester_system_uri is not None:
        meta["requester_system_uri"] = requester_system_uri
    meta["caller_task_id"] = require_valid_task_id(caller_task_id)
    if dependencies:
        meta["context"] = {"dependencies": dependencies}
    if requirements:
        meta["requirements"] = requirements
    return {"atp_metadata": meta}


def new_task_id() -> str:
    """Return a fresh task identifier: a random (version 4) UUID, lowercase (spec §10)."""
    return str(uuid.uuid4())


def is_valid_task_id(task_id: str) -> bool:
    """True when ``task_id`` is a lowercase, hyphenated version 4 UUID (spec §10, §11.5)."""
    try:
        parsed = uuid.UUID(task_id)
    except (ValueError, TypeError, AttributeError):
        return False
    return parsed.version == 4 and str(parsed) == task_id


def require_valid_task_id(task_id: str) -> str:
    """Return ``task_id`` unchanged, or raise ``ValueError`` unless it is a version 4 UUID."""
    if not is_valid_task_id(task_id):
        raise ValueError(
            f"task_id must be a lowercase, hyphenated version 4 UUID (spec §10): {task_id!r}"
        )
    return task_id
