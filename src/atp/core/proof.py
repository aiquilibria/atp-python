"""
ATP Proof content builders — spec v0.2 §5.1

Build the ``invocation`` and ``outcome`` objects of a full Proof in the shape the
spec defines, so their hashes reproduce across implementations::

    invocation = {"method": ..., "trigger": {"source": ..., ...}, "input": {"query": ..., ...}}
    outcome    = {"result": {"response": ..., "actions": [...]}, "status": ..., "error": ...}
"""

import uuid
from typing import Any

DEFAULT_TRIGGER_SOURCE = "user_api"


def build_invocation(
    query: Any,
    *,
    method: str = "query",
    source: str = DEFAULT_TRIGGER_SOURCE,
    requester_system_uri: str | None = None,
    authenticated: bool | None = None,
    context: dict[str, Any] | None = None,
    parameters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build a Proof ``invocation`` object (spec §5.1, §5.4).

    Optional trigger and input members are included only when supplied.

    Args:
        query: The task input.
        method: ``"query"``, ``"scheduled"``, or ``"event"`` (spec §5.4).
        source: What triggered execution (e.g. ``"user_api"``).
        requester_system_uri: System URI of the requesting ATP system, if any.
        authenticated: Whether the requester was authenticated.
        context: Input context, if any.
        parameters: Input parameters, if any.
    """
    trigger: dict[str, Any] = {"source": source}
    if requester_system_uri is not None:
        trigger["requester_system_uri"] = requester_system_uri
    if authenticated is not None:
        trigger["authenticated"] = authenticated
    task_input: dict[str, Any] = {"query": query}
    if context is not None:
        task_input["context"] = context
    if parameters is not None:
        task_input["parameters"] = parameters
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
