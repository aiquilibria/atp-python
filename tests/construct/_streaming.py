"""Fake upstream servers that answer with streams (spec v0.3 §7.8), message by message."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx

SSE = {"content-type": "text/event-stream"}


def log(text: str, level: str = "info") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {"level": level, "data": text},
    }


def progress(token: Any, value: float) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"progressToken": token, "progress": value},
    }


def sampling(request_id: Any = "s-1") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "sampling/createMessage",
        "params": {"messages": [], "maxTokens": 10},
    }


def event(message: Any) -> bytes:
    data = message if isinstance(message, str) else json.dumps(message)
    return f"event: message\ndata: {data}\n\n".encode()


class StreamingMcp:
    """
    An MCP server whose ``tools/call`` answers with ``text/event-stream``, following
    ``script``: each step is a message (sent as an event), ``"result"`` (the response
    to the call), ``"break"`` (the connection fails), ``"hang"`` (waits until the
    stream is closed), or an ``asyncio.Event`` (waits for it). Replies the client
    POSTs are kept in ``replies`` and answered with ``reply_status``.
    """

    def __init__(self, script: list[Any], result: dict[str, Any] | None = None):
        self.script = script
        self.result = result or {"content": [{"type": "text", "text": "done"}]}
        self.calls: list[dict[str, Any]] = []
        self.replies: list[dict[str, Any]] = []
        self.reply_status = 202
        self.sent: list[Any] = []
        self.closed = asyncio.Event()

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        if "method" not in message:
            self.replies.append(message)
            return httpx.Response(self.reply_status)
        if message["method"] == "tools/list":
            tools = [{"name": "run", "inputSchema": {"type": "object"}}]
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": message["id"], "result": {"tools": tools}}
            )
        self.calls.append(message)
        return httpx.Response(200, headers=SSE, content=self._events(message["id"]))

    async def _events(self, request_id: Any) -> AsyncIterator[bytes]:
        try:
            for step in self.script:
                if isinstance(step, asyncio.Event):
                    await step.wait()
                elif step == "result":
                    answer = {"jsonrpc": "2.0", "id": request_id, "result": self.result}
                    self.sent.append(answer)
                    yield event(answer)
                elif step == "break":
                    raise httpx.RemoteProtocolError("peer closed connection")
                elif step == "hang":
                    await asyncio.Event().wait()
                else:
                    self.sent.append(step)
                    yield event(step)
        finally:
            self.closed.set()


class StreamingHttp:
    """An HTTP service answering with server-sent events: each item JSON, or text as is."""

    def __init__(self, items: list[Any]):
        self.items = items

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        async def events() -> AsyncIterator[bytes]:
            for item in self.items:
                if item == "break":
                    raise httpx.RemoteProtocolError("peer closed connection")
                data = item if isinstance(item, str) else json.dumps(item)
                yield f"data: {data}\n\n".encode()

        return httpx.Response(200, headers=SSE, content=events())
