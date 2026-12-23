"""
What both stand-in agents share: the reading of a request from a Construct (A2A
``message/send`` or ``message/stream``, or a JSON body over HTTP), server-sent events,
the call of a tool at a Construct's MCP endpoint, and serving under uvicorn.
"""

import argparse
import json
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from atp.construct.ports import HttpRequest, HttpResponse
from atp.core.hashing import parse_json

SSE_HEADERS = {"content-type": "text/event-stream", "cache-control": "no-store"}


@dataclass
class AgentRequest:
    """A request as a stand-in agent reads it."""

    binding: str  # "a2a" or "http"
    rpc_id: Any  # the JSON-RPC id of an A2A request
    stream: bool  # the caller accepts a stream
    text: str  # what the agent is asked
    message: dict[str, Any] | None  # the A2A message, or the HTTP body
    metadata: dict[str, Any] = field(default_factory=dict)  # A2A metadata, or the HTTP body
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ToolSpec:
    """The tool a stand-in agent calls for each request: a server's command, the tool,
    and its arguments (``{text}`` in a string is replaced by the request's text)."""

    cmd: str
    name: str
    arguments: dict[str, Any]

    def bind(self, text: str) -> dict[str, Any]:
        def fill(value: Any) -> Any:
            if isinstance(value, str):
                return value.replace("{text}", text)
            if isinstance(value, dict):
                return {k: fill(v) for k, v in value.items()}
            if isinstance(value, list):
                return [fill(v) for v in value]
            return value

        filled: dict[str, Any] = fill(self.arguments)
        return filled


def _text_of(parts: Any) -> str:
    texts = []
    for part in parts or []:
        if isinstance(part, dict) and part.get("kind") == "text":
            texts.append(str(part.get("text", "")))
        elif isinstance(part, dict) and part.get("kind") == "data":
            data = part.get("data")
            if isinstance(data, dict) and isinstance(data.get("query"), str):
                texts.append(data["query"])
    return "\n".join(t for t in texts if t)


def read_request(request: HttpRequest) -> AgentRequest | dict[str, Any]:
    """The request, or the JSON-RPC body that is not one (a Challenge, say)."""
    body = parse_json(request.body) if request.body else {}
    if not isinstance(body, dict):
        raise ValueError("the request is not a JSON object")
    accepts = "text/event-stream" in (request.header("accept") or "")
    if body.get("jsonrpc") == "2.0":
        method = body.get("method")
        if method not in ("message/send", "message/stream"):
            return body
        message = (body.get("params") or {}).get("message") or {}
        return AgentRequest(
            "a2a",
            body.get("id"),
            method == "message/stream",
            _text_of(message.get("parts")),
            message,
            dict(message.get("metadata") or {}),
            dict(request.headers),
        )
    query = body.get("query")
    text = query if isinstance(query, str) else json.dumps(query)
    return AgentRequest("http", None, accepts, text, body, body, dict(request.headers))


def sse(data: Any) -> bytes:
    return f"data: {json.dumps(data)}\n\n".encode()


def json_response(value: Any, status: int = 200) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode())


def stream_response(chunks: AsyncIterator[bytes]) -> HttpResponse:
    return HttpResponse(200, headers=dict(SSE_HEADERS), stream=chunks)  # type: ignore[arg-type]


async def call_mcp_tool(
    url: str,
    params: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    verify: Any = True,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """An MCP ``tools/call`` at ``url``; returns the JSON-RPC response (plain JSON or
    the last event of a stream)."""
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    sent = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        **(headers or {}),
    }
    async with httpx.AsyncClient(timeout=timeout, verify=verify) as http:
        response = await http.post(url, json=request, headers=sent)
    if "text/event-stream" in response.headers.get("content-type", ""):
        last: dict[str, Any] = {}
        for line in response.text.splitlines():
            if line.startswith("data:"):
                value = json.loads(line[5:].strip())
                if isinstance(value, dict) and ("result" in value or "error" in value):
                    last = value
        return last
    value: dict[str, Any] = response.json()
    return value


def common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", default="127.0.0.1", help="default: 127.0.0.1")
    parser.add_argument("--port", type=int, default=8701)
    parser.add_argument("--tls-cert", metavar="PATH", help="TLS certificate chain (PEM)")
    parser.add_argument("--tls-key", metavar="PATH", help="TLS private key (PEM)")
    parser.add_argument(
        "--tool",
        metavar="CMD:TOOL",
        help="the tool to call through the Construct for each request, e.g. /notes:create_note",
    )
    parser.add_argument(
        "--tool-args",
        default='{"text": "{text}"}',
        help="the tool's arguments as JSON; {text} is the request's text (default: %(default)s)",
    )
    parser.add_argument("--chunks", type=int, default=3, help="messages the answer streams in")
    parser.add_argument(
        "--delay", type=float, default=0.2, help="seconds between streamed messages"
    )
    parser.add_argument(
        "--ca-file", help="CA bundle for the TLS servers it calls (a local CA); default: certifi"
    )
    parser.add_argument("--log-level", default="info")


def tool_spec(args: argparse.Namespace) -> ToolSpec | None:
    if not args.tool:
        return None
    cmd, _, name = str(args.tool).rpartition(":")
    if not cmd or not name:
        raise SystemExit("--tool is CMD:TOOL, e.g. /notes:create_note")
    arguments = json.loads(args.tool_args)
    if not isinstance(arguments, dict):
        raise SystemExit("--tool-args is a JSON object")
    return ToolSpec(cmd, name, arguments)


def lifespan_app(app: Any, startup: Any = None) -> Any:
    """An ASGI application serving ``app`` that awaits ``startup()`` (registration,
    on the server's event loop) before it takes requests."""
    from atp.construct.app import asgi

    inner = asgi(app)

    async def application(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            await inner(scope, receive, send)
            return
        while True:
            event = await receive()
            if event["type"] == "lifespan.startup":
                try:
                    if startup is not None:
                        await startup()
                except Exception as e:
                    await send({"type": "lifespan.startup.failed", "message": str(e)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif event["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return

    return application


def serve(app: Any, args: argparse.Namespace, startup: Any = None) -> int:
    """Serve ``app`` (an ``HttpApp``) under uvicorn: TLS 1.3 with X25519MLKEM768 only
    (spec §7.7) when a certificate is given, else plain HTTP on a loopback address."""
    if bool(args.tls_cert) != bool(args.tls_key):
        raise SystemExit("--tls-cert and --tls-key go together")
    if not args.tls_cert and args.host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("plain HTTP only on a loopback address: pass --tls-cert and --tls-key")
    from atp.core.tls_server import serve_asgi

    return serve_asgi(
        lifespan_app(app, startup),
        host=args.host,
        port=args.port,
        certfile=args.tls_cert,
        keyfile=args.tls_key,
        log_level=args.log_level,
    )


def on_path() -> None:
    """Let ``python examples/standin_agents/<agent>.py`` import ``standin_agents``."""
    here = str(Path(__file__).resolve().parents[1])
    if here not in sys.path:
        sys.path.insert(0, here)
