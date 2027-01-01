"""
Streamed responses — spec v0.3 §7.8

A responder that streams sends intermediate messages, each carrying the member
``atp/stream`` = ``{"seq": n, "chain": h_n}``, then a final message whose response
context (§7.3) carries ``atp_metadata.stream`` = ``{"count": n, "chain": h_n}``. With
``T`` the ``task_id`` of the Task whose outcome records the stream (its
``responder_task_id``)::

    h_0 = SHA256(UTF8("atp-stream|" + T))
    d_n = SHA256(canonical_json(message_n))
    h_n = SHA256(h_(n-1) || d_n)        # the two raw 32-byte digests
    chain = hex(h_n)                    # 64 lowercase hex digits, no prefix

``message_n`` is the ``n``-th message as forwarded with its ``atp/stream`` member
removed and nothing else changed (an object created only to hold the member stays,
empty). Where the member is carried depends on the binding:

========  ==========================================  =================================
``mcp``   the JSON-RPC notification                   ``params._meta["atp/stream"]``
``a2a``   the event (a streamed response's result)    ``metadata["atp/stream"]``
``http``  the JSON object of a server-sent event      ``"atp/stream"``
========  ==========================================  =================================

A receiver treats intermediate messages as uncommitted until the final message
arrives and ``verify_stream`` passes (and, for an ATP system, the outcome matches the
commit: ``ATPClient.verify_stream``). ``StreamReceiver`` collects a stream as it
arrives.
"""

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Any

from atp.core.hashing import canonical_json

STREAM_META_KEY = "atp/stream"
STREAM_PREFIX = "atp-stream|"
BINDINGS = ("mcp", "a2a", "http")


def chain_start(task_id: str) -> bytes:
    """``h_0``: SHA-256 of ``"atp-stream|" + task_id``."""
    return hashlib.sha256((STREAM_PREFIX + task_id).encode("utf-8")).digest()


def message_digest(message: Any) -> bytes:
    """``d_n``: SHA-256 of the canonical JSON (§5.3) of ``message_n``."""
    return hashlib.sha256(canonical_json(message).encode("utf-8")).digest()


def chain_next(previous: bytes, message: Any) -> bytes:
    """``h_n`` from ``h_(n-1)`` and ``message_n``."""
    return hashlib.sha256(previous + message_digest(message)).digest()


def stream_chain(task_id: str, messages: list[Any]) -> str:
    """``chain`` (hex) over ``messages`` (each without ``atp/stream``)."""
    h = chain_start(task_id)
    for message in messages:
        h = chain_next(h, message)
    return h.hex()


def _container(message: dict[str, Any], binding: str, create: bool) -> dict[str, Any] | None:
    """The object that holds ``atp/stream`` in ``binding`` (created when ``create``)."""
    if binding == "http":
        return message
    if binding == "a2a":
        path = ["metadata"]
    elif binding == "mcp":
        path = ["params", "_meta"]
    else:
        raise ValueError(f"unknown binding {binding!r}; one of {BINDINGS}")
    holder: Any = message
    for name in path:
        child = holder.get(name)
        if not isinstance(child, dict):
            if not create:
                return None
            child = holder[name] = {}
        holder = child
    return holder  # type: ignore[no-any-return]


def stamp(message: dict[str, Any], binding: str, seq: int, chain: str) -> dict[str, Any]:
    """A copy of ``message`` carrying ``atp/stream`` in ``binding``."""
    stamped = copy.deepcopy(message)
    holder = _container(stamped, binding, create=True)
    assert holder is not None
    holder[STREAM_META_KEY] = {"seq": seq, "chain": chain}
    return stamped


def unstamp(message: Any, binding: str) -> tuple[Any, dict[str, Any] | None]:
    """``(message without atp/stream, the member)``; the member is ``None`` if absent."""
    if not isinstance(message, dict):
        return message, None
    holder = _container(message, binding, create=False)
    if holder is None or STREAM_META_KEY not in holder:
        return message, None
    clean = copy.deepcopy(message)
    found = _container(clean, binding, create=False)
    assert found is not None
    member = found.pop(STREAM_META_KEY)
    return clean, member if isinstance(member, dict) else {}


def with_container(message: dict[str, Any], binding: str) -> dict[str, Any]:
    """``message_n`` of ``message`` once stamped: the holding object exists, maybe empty."""
    return unstamp(stamp(message, binding, 0, ""), binding)[0]  # type: ignore[no-any-return]


@dataclass
class StreamCheck:
    """The result of checking a received stream (§7.8): ``verified``, why not, the messages."""

    verified: bool
    reason: str = ""
    messages: list[Any] = field(default_factory=list)


def verify_stream(received: list[Any], context: dict[str, Any], binding: str) -> StreamCheck:
    """
    Check the intermediate messages ``received`` (as they arrived, with their
    ``atp/stream``) against the final message's response ``context``: their ``seq``
    run from 1 to ``atp_metadata.stream.count`` without a gap, each ``chain`` and the
    final ``chain`` equal the running hash computed with ``T`` the
    ``responder_task_id``, and the messages equal, in order, the entries of
    ``outcome.stream`` that carry ``seq``. The outcome's match with the commit is
    ``ATPClient.verify_response_context``.
    """
    meta = context.get("atp_metadata") if isinstance(context, dict) else None
    if not isinstance(meta, dict):
        return StreamCheck(False, "the final message has no response context")
    task_id = meta.get("responder_task_id")
    declared = meta.get("stream")
    messages: list[Any] = []
    stamps: list[dict[str, Any] | None] = []
    for message in received:
        clean, member = unstamp(message, binding)
        messages.append(clean)
        stamps.append(member)
    if declared is None:
        if received:
            return StreamCheck(False, "the final message does not account for the stream")
        return StreamCheck(True, messages=messages)
    if not isinstance(task_id, str) or not isinstance(declared, dict):
        return StreamCheck(False, "malformed atp_metadata.stream")
    if declared.get("count") != len(received):
        return StreamCheck(
            False,
            f"{len(received)} messages received, the final message counts {declared.get('count')}",
        )
    h = chain_start(task_id)
    for n, (clean, member) in enumerate(zip(messages, stamps, strict=True), start=1):
        if member is None or member.get("seq") != n:
            return StreamCheck(False, f"message {n} has seq {(member or {}).get('seq')}")
        h = chain_next(h, clean)
        if member.get("chain") != h.hex():
            return StreamCheck(False, f"the running hash differs at message {n}")
    if declared.get("chain") != h.hex():
        return StreamCheck(False, "the final chain differs from the running hash")
    outcome = context.get("outcome")
    entries = outcome.get("stream") if isinstance(outcome, dict) else None
    recorded = [e for e in entries or [] if isinstance(e, dict) and "seq" in e]
    if [e.get("seq") for e in recorded] != list(range(1, len(messages) + 1)):
        return StreamCheck(False, "the recorded outcome does not hold the messages forwarded")
    for n, (entry, clean) in enumerate(zip(recorded, messages, strict=True), start=1):
        if canonical_json(entry.get("message")) != canonical_json(clean):
            return StreamCheck(False, f"message {n} differs from the recorded outcome")
    return StreamCheck(True, messages=messages)


class StreamReceiver:
    """
    A stream as a receiver collects it: ``receive`` each intermediate message as it
    arrives (it stays uncommitted: ``partial``), then ``finish`` with the final
    message's response context.
    """

    def __init__(self, binding: str):
        if binding not in BINDINGS:
            raise ValueError(f"unknown binding {binding!r}; one of {BINDINGS}")
        self.binding = binding
        self.received: list[Any] = []
        self.check: StreamCheck | None = None

    def receive(self, message: Any) -> Any:
        """Keep an intermediate message; returns it without ``atp/stream`` (uncommitted)."""
        self.received.append(message)
        return unstamp(message, self.binding)[0]

    @property
    def partial(self) -> list[Any]:
        """The messages received so far, uncommitted until ``finish`` passes."""
        return [unstamp(m, self.binding)[0] for m in self.received]

    def finish(self, context: dict[str, Any]) -> StreamCheck:
        """Check the stream against the final message's response context."""
        self.check = verify_stream(self.received, context, self.binding)
        return self.check


__all__ = [
    "BINDINGS",
    "STREAM_META_KEY",
    "StreamCheck",
    "StreamReceiver",
    "chain_next",
    "chain_start",
    "message_digest",
    "stamp",
    "stream_chain",
    "unstamp",
    "verify_stream",
    "with_container",
]
