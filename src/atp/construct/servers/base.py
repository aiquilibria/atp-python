"""
A minimal MCP server over stdio, with the standard library only.

The MCP stdio transport: each message is one line of JSON (JSON-RPC 2.0) on standard
input or output; standard error is free for logging. ``Server`` answers
``initialize``, ``ping``, ``tools/list``, and ``tools/call``, one request at a time,
and ends when its input ends (its client went away) or on ``SIGTERM``. A tool may send
notifications while it runs (``Call.progress``, ``Call.log``); they are written before
its result.

A tool's arguments are checked against its ``inputSchema`` (the subset used here:
``type`` of ``object``/``string``/``integer``/``number``/``boolean``, ``enum``,
``required``, and no properties beyond those declared); arguments that do not conform
are refused with JSON-RPC ``-32602``. A tool that fails raises ``ToolError``: the result
is its message with ``isError: true``.
"""

import json
import signal
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class ToolError(Exception):
    """A tool call that failed: reported as a result with ``isError: true``."""


class InvalidArgumentsError(Exception):
    """Arguments that do not conform to the tool's ``inputSchema`` (-32602)."""


_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "object": (dict,),
}


def validate(schema: dict[str, Any], arguments: Any) -> None:
    """Check ``arguments`` against an object ``schema`` (see the module docstring)."""
    if not isinstance(arguments, dict):
        raise InvalidArgumentsError("arguments must be an object")
    properties: dict[str, Any] = schema.get("properties", {})
    for name in schema.get("required", []):
        if name not in arguments:
            raise InvalidArgumentsError(f"missing argument {name!r}")
    for name, value in arguments.items():
        if name not in properties:
            raise InvalidArgumentsError(f"unknown argument {name!r}")
        expected = properties[name].get("type")
        types = _TYPES.get(expected, (object,))
        if not isinstance(value, types) or (isinstance(value, bool) and expected != "boolean"):
            raise InvalidArgumentsError(f"argument {name!r} must be {expected}")
        allowed = properties[name].get("enum")
        if allowed is not None and value not in allowed:
            raise InvalidArgumentsError(f"argument {name!r} must be one of {allowed}")
        minimum = properties[name].get("minimum")
        if minimum is not None and value < minimum:
            raise InvalidArgumentsError(f"argument {name!r} must be at least {minimum}")


@dataclass
class Call:
    """A tool call in progress: its arguments and a way to send notifications."""

    arguments: dict[str, Any]
    progress_token: Any
    _send: Callable[[dict[str, Any]], None]
    _progress: int = 0

    def progress(self, message: str) -> None:
        """Send ``notifications/progress`` (only when the caller gave a progress token)."""
        if self.progress_token is None:
            return
        self._progress += 1
        self._send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": self.progress_token,
                    "progress": self._progress,
                    "message": message,
                },
            }
        )

    def log(self, data: Any, level: str = "info") -> None:
        """Send ``notifications/message`` (a log message)."""
        self._send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {"level": level, "data": data},
            }
        )


Handler = Callable[[Call], dict[str, Any]]


@dataclass
class Tool:
    """A tool: its listing (``name``, ``description``, schemas) and its handler."""

    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Handler
    output_schema: dict[str, Any] | None = None

    def listed(self) -> dict[str, Any]:
        listed: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.output_schema is not None:
            listed["outputSchema"] = self.output_schema
        return listed


def structured(value: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    """A ``CallToolResult`` carrying ``value`` as ``structuredContent`` and as JSON text."""
    return {
        "content": [{"type": "text", "text": json.dumps(value)}],
        "structuredContent": value,
        "isError": is_error,
    }


@dataclass
class Server:
    """An MCP server over stdio (see the module docstring)."""

    name: str
    version: str
    tools: list[Tool]
    on_exit: Callable[[], None] | None = None
    _out: Any = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def send(self, message: dict[str, Any]) -> None:
        line = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        with self._lock:
            self._out.write(line)
            self._out.flush()

    def _result(self, request_id: Any, result: Any) -> None:
        self.send({"jsonrpc": "2.0", "id": request_id, "result": result})

    def _error(self, request_id: Any, code: int, message: str) -> None:
        self.send({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})

    def handle(self, message: Any) -> None:
        """Answer one message from the client."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            self._error(None, INVALID_REQUEST, "a JSON-RPC 2.0 message")
            return
        method = message.get("method")
        if not isinstance(method, str):
            return  # a response (to nothing this server asked): ignored
        if "id" not in message:
            return  # a notification (notifications/initialized, cancelled, …)
        request_id = message["id"]
        params = message.get("params", {})
        if not isinstance(params, dict):
            self._error(request_id, INVALID_PARAMS, "params must be an object")
            return
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
            self._result(
                request_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}, "logging": {}},
                    "serverInfo": {"name": self.name, "version": self.version},
                },
            )
        elif method == "ping":
            self._result(request_id, {})
        elif method == "tools/list":
            self._result(request_id, {"tools": [tool.listed() for tool in self.tools]})
        elif method == "tools/call":
            self._call(request_id, params)
        else:
            self._error(request_id, METHOD_NOT_FOUND, "Method not found")

    def _call(self, request_id: Any, params: dict[str, Any]) -> None:
        tool = next((t for t in self.tools if t.name == params.get("name")), None)
        if tool is None:
            self._error(request_id, INVALID_PARAMS, f"unknown tool {params.get('name')!r}")
            return
        arguments = params.get("arguments")
        arguments = {} if arguments is None else arguments
        try:
            validate(tool.input_schema, arguments)
        except InvalidArgumentsError as e:
            self._error(request_id, INVALID_PARAMS, str(e))
            return
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) else None
        try:
            result = tool.handler(Call(arguments, token, self.send))
        except ToolError as e:
            result = {"content": [{"type": "text", "text": str(e)}], "isError": True}
        except Exception as e:  # a bug in a tool is an error of the request
            print(f"{self.name}: {tool.name} failed: {e!r}", file=sys.stderr, flush=True)
            self._error(request_id, INTERNAL_ERROR, f"{tool.name} failed")
            return
        self._result(request_id, result)

    def run(self) -> None:
        """Serve standard input until it ends."""
        self._out = sys.stdout.buffer
        if self.on_exit is not None:
            signal.signal(signal.SIGTERM, self._terminated)
        try:
            for raw in sys.stdin.buffer:
                line = raw.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    self._error(None, PARSE_ERROR, "Parse error")
                    continue
                self.handle(message)
        except (BrokenPipeError, KeyboardInterrupt):
            pass
        finally:
            if self.on_exit is not None:
                self.on_exit()

    def _terminated(self, signum: int, frame: Any) -> None:
        if self.on_exit is not None:
            self.on_exit()
        raise SystemExit(0)


__all__ = [
    "Call",
    "InvalidArgumentsError",
    "Server",
    "Tool",
    "ToolError",
    "structured",
    "validate",
]
