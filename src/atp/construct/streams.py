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

To a caller that accepts a stream, each message it may be sent is forwarded with
``atp/stream`` (``atp.core.streams``), after it is written to the store
(``StreamStore``); the final message is sent after the Task is committed
(``relay``).
"""

import asyncio
import json
from collections.abc import AsyncGenerator
from typing import Any

from atp.construct.stores import StreamStore
from atp.core.exceptions import ATPError
from atp.core.streams import (
    BINDINGS,
    StreamCheck,
    chain_next,
    chain_start,
    stamp,
    unstamp,
    verify_stream,
    with_container,
)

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


class StreamSink:
    """
    Where a Task's forwarded messages go: a caller that accepts a stream in
    ``binding`` (``mcp``, ``a2a``, ``http``). The runtime sets ``started`` once the
    call is accepted (refusals come before it), puts each stamped message on
    ``queue``, and stops forwarding when ``aborted`` is set (the caller went away).
    """

    def __init__(self, binding: str):
        if binding not in BINDINGS:
            raise ValueError(f"unknown binding {binding!r}")
        self.binding = binding
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.started = asyncio.Event()
        self.aborted = asyncio.Event()
        self.abort_reason = "the caller disconnected"

    async def send(self, message: dict[str, Any]) -> None:
        await self.queue.put(message)

    def abort(self, reason: str = "the caller disconnected") -> None:
        if not self.aborted.is_set():
            self.abort_reason = reason
            self.aborted.set()


def wrap(message: Any, kind: str, binding: str, task_id: str, seq: int) -> dict[str, Any]:
    """
    A message from a server of ``kind`` as forwarded to a caller in ``binding``: as
    received when the bindings agree (an MCP notification to an MCP caller, an A2A
    event to an A2A caller, a JSON object over HTTP); otherwise carried as data, in an
    MCP log notification (``notifications/message``) or an A2A ``status-update``.
    """
    if binding == MCP:
        if kind == MCP and isinstance(message, dict) and isinstance(message.get("method"), str):
            return message
        return {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "info", "data": message},
        }
    if binding == A2A:
        if kind == A2A and isinstance(message, dict):
            return message
        return {
            "kind": "status-update",
            "taskId": task_id,
            "contextId": task_id,
            "status": {
                "state": "working",
                "message": {
                    "kind": "message",
                    "role": "agent",
                    "messageId": f"{task_id}-{seq}",
                    "parts": [{"kind": "data", "data": message}],
                },
            },
            "final": False,
        }
    return message if isinstance(message, dict) else {"data": json.dumps(message)}


class UseStream:
    """
    The stream of one Task (``task_id``, the use ``U_k`` or ``R``), recorded as it is
    received. Without a ``sink`` (a caller that accepts a stream) nothing is
    forwarded, and every message is recorded without ``seq``. With one, each message
    the caller may be sent is stamped with ``atp/stream`` (§7.8) and, with a
    ``store``, written durably before it is forwarded.

    Messages from an ATP system carry its own ``atp/stream``: every intermediate
    message is kept as received (``upstream``) to check against the record of an ATP
    system (``check_upstream``), and forwarded with this Task's member in its place.
    """

    def __init__(
        self,
        task_id: str,
        *,
        sink: StreamSink | None = None,
        store: StreamStore | None = None,
        lease_until: float = 0.0,
        store_key: str | None = None,
    ):
        self.task_id = task_id
        self.sink = sink
        self.store = store
        self.lease_until = lease_until
        # Where the entries are stored: the Task, or one invocation of the agent
        # within a Task kept open across invocations (``T`` is the Task all the same).
        self.store_key = store_key or task_id
        self.entries: list[dict[str, Any]] = []
        self.upstream: list[Any] = []
        self.count = 0
        self._chain = chain_start(task_id)

    @classmethod
    def restored(cls, task_id: str, entries: list[dict[str, Any]]) -> "UseStream":
        """The stream of ``task_id`` from its stored entries (after a restart)."""
        stream = cls(task_id)
        for entry in entries:
            stream.entries.append(entry)
            if "seq" in entry:
                stream.count += 1
                stream._chain = chain_next(stream._chain, entry.get("message"))
        return stream

    @property
    def received_any(self) -> bool:
        """Whether any message of a stream was received."""
        return bool(self.entries)

    @property
    def chain(self) -> str:
        return self._chain.hex()

    def meta(self) -> dict[str, Any]:
        """``atp_metadata.stream`` of the final message: ``{"count", "chain"}``."""
        return {"count": self.count, "chain": self.chain}

    async def received(self, message: Any, *, kind: str, forward: bool = True) -> None:
        """
        Record an intermediate message received from the server (of ``kind``,
        ``mcp``/``a2a``/``http``), then forward it if there is a caller to send it to
        and ``forward`` permits.
        """
        clean = unstamp(message, kind)[0] if kind in BINDINGS else message
        self.upstream.append(message)
        if self.sink is None or not forward:
            await self._record({"message": message})
            return
        seq = self.count + 1
        binding = self.sink.binding
        sent = with_container(wrap(clean, kind, binding, self.task_id, seq), binding)
        chain = chain_next(self._chain, sent)
        await self._record({"message": sent, "seq": seq})
        self.count, self._chain = seq, chain
        await self.sink.send(stamp(sent, binding, seq, chain.hex()))

    async def refused(self, request: dict[str, Any], reply: dict[str, Any]) -> None:
        """Record a request from the server and the Construct's reply to it."""
        await self._record({"message": request, "reply": reply})

    async def _record(self, entry: dict[str, Any]) -> None:
        if self.store is not None:
            self.store.append(self.store_key, len(self.entries), entry, self.lease_until)
        self.entries.append(entry)

    def outcome(self, outcome: dict[str, Any]) -> dict[str, Any]:
        """``outcome`` with ``stream``, when the server answered with a stream."""
        if not self.entries:
            return outcome
        return {**outcome, "stream": [dict(e) for e in self.entries]}

    def check_upstream(self, context: dict[str, Any] | None, kind: str) -> StreamCheck:
        """
        Check the stream received from an ATP system against its final message's
        response ``context`` (§7.8, streams from ATP systems); the match of its
        outcome with its commit is checked with the response context.
        """
        if kind not in BINDINGS:
            return StreamCheck(True)
        return verify_stream(self.upstream, context or {}, kind)


async def relay(
    task: "asyncio.Future[Any]", sink: StreamSink, *, heartbeat: float | None = None
) -> AsyncGenerator[tuple[str, Any], None]:
    """
    The messages ``task`` forwards to ``sink``, as ``("message", m)``, then
    ``("final", result)`` once it returns (after it committed), or ``("error", e)``;
    with ``heartbeat``, ``("heartbeat", None)`` after that many idle seconds (a
    platform may close a silent response). Closing the iterator before the end (the
    caller went away) aborts the stream and waits for the Task to be committed.
    """
    get: asyncio.Future[dict[str, Any]] | None = None
    try:
        while True:
            if get is None:
                get = asyncio.ensure_future(sink.queue.get())
            done, _ = await asyncio.wait(
                {get, task}, timeout=heartbeat, return_when=asyncio.FIRST_COMPLETED
            )
            if not done:
                yield "heartbeat", None
                continue
            if get in done:
                message = get.result()
                get = None
                yield "message", message
                continue
            get.cancel()
            get = None
            while not sink.queue.empty():
                yield "message", sink.queue.get_nowait()
            error = task.exception()
            if error is not None:
                yield "error", error
            else:
                yield "final", task.result()
            return
    finally:
        if get is not None:
            get.cancel()
        if not task.done():
            sink.abort()
            await asyncio.wait({task})


__all__ = [
    "A2A",
    "StreamSink",
    "relay",
    "wrap",
    "HTTP",
    "MCP",
    "METHOD_NOT_SUPPORTED",
    "STREAM_INTERRUPTED",
    "StreamInterruptedError",
    "UseStream",
    "refusal",
]
