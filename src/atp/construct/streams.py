"""
Streams the Construct receives and forwards — spec v0.3 §7.8

A server the Construct calls may answer with a stream of messages before its result
(MCP Streamable HTTP, A2A ``message/stream``, HTTP server-sent events), and may send
requests back to its client during the call. ``UseStream`` records every message of
one Task's stream, in the order received, for the Task's ``outcome.stream``:

=================================  =================================================
``{"message": m}``                 a message received and not forwarded
``{"message": m, "seq": n}``       the ``n``-th message forwarded to the caller, as
                                   forwarded without its ``atp/stream`` member
``{"message": r, "reply": e}``     a request from the server, ``r``, and the reply
                                   the Construct returned, the JSON-RPC error
                                   ``-32601`` (method not supported)
=================================  =================================================

``outcome.stream`` is omitted when the server answered with one complete response.
A stream that breaks off is recorded with ``outcome.error.code``
``"stream_interrupted"`` and every message received up to that point.
"""

from typing import Any

from atp.core.exceptions import ATPError

STREAM_INTERRUPTED = "stream_interrupted"
METHOD_NOT_SUPPORTED = -32601

# The kinds of upstream message (the binding the server answered in).
MCP = "mcp"
A2A = "a2a"
HTTP = "http"


class StreamInterruptedError(ATPError):
    """The server's stream ended, or broke off, before its result."""


def refusal(request: dict[str, Any]) -> dict[str, Any]:
    """The reply to a request from the server: JSON-RPC ``-32601``, method not supported."""
    return {
        "jsonrpc": "2.0",
        "id": request.get("id"),
        "error": {"code": METHOD_NOT_SUPPORTED, "message": "method not supported"},
    }


class UseStream:
    """
    The stream of one Task (``task_id``, the use ``U_k`` or ``R``), recorded as it is
    received. Without a caller that accepts a stream nothing is forwarded, and every
    message is recorded without ``seq``.
    """

    def __init__(self, task_id: str):
        self.task_id = task_id
        self.entries: list[dict[str, Any]] = []

    @property
    def received_any(self) -> bool:
        """Whether any message of a stream was received."""
        return bool(self.entries)

    async def received(self, message: Any, *, kind: str, forward: bool = True) -> None:
        """
        Record an intermediate message received from the server (of ``kind``,
        ``mcp``/``a2a``/``http``); ``forward``: whether the caller may be sent it.
        """
        await self._record({"message": message})

    async def refused(self, request: dict[str, Any], reply: dict[str, Any]) -> None:
        """Record a request from the server and the Construct's reply to it."""
        await self._record({"message": request, "reply": reply})

    async def _record(self, entry: dict[str, Any]) -> None:
        self.entries.append(entry)

    def outcome(self, outcome: dict[str, Any]) -> dict[str, Any]:
        """``outcome`` with ``stream``, when the server answered with a stream."""
        if not self.entries:
            return outcome
        return {**outcome, "stream": [dict(e) for e in self.entries]}


__all__ = [
    "A2A",
    "HTTP",
    "MCP",
    "METHOD_NOT_SUPPORTED",
    "STREAM_INTERRUPTED",
    "StreamInterruptedError",
    "UseStream",
    "refusal",
]
