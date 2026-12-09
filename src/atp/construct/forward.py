"""
Forwarding a served call — spec v0.3 §4.3

A Construct serves each capability it grants by forwarding the call:

- **proxy** — to a service that is not ATP-compliant, with credentials the Construct
  holds for the operator (``HttpProxy`` for a plain HTTP service, ``OpenApiProxy``
  for an HTTP API an OpenAPI 3.x document describes, ``McpProxy`` for an MCP
  server);
- **link** — to an ATP-compliant Toolbox or Agent (``Link``) over HTTP, MCP, or
  A2A, with a request the Construct signs in that transport's binding (§7.5); the
  downstream Task is verified (§8.2) and listed as a dependency of the use Task.

**One interface.** Whatever the backend, the agent sees the Construct's MCP endpoint:
``tools/list`` names the tools its delegation chains permit, and each ``tools/call``
is a signed, recorded use. A route serves the commands within its ``cmd``. A
*whole-server* route — ``McpProxy`` without ``tool``, ``Link`` over MCP without
``tool``, ``OpenApiProxy`` — serves each tool of its backend at a command under that
prefix: the tool's name mapped to a command path (``command_path``), so that
``/crm`` with the upstream tool ``getContact`` serves ``/crm/get~contact``. Such a
forwarder lists its backend's tools (``list_tools``) for ``tools/list``, and tells
whether a sub-path names a tool (``serves``).

**Tool names and commands.** UCAN commands are lowercase with no empty segment; MCP
tool names (and OpenAPI operation IDs, which name tools here) are 1–128 of
``A-Z a-z 0-9 _ - .``. The mapping between them is reversible:

=================  ===================  =========================================
tool name          command path         rule
=================  ===================  =========================================
``a-z 0-9 _ -``    the same             unchanged
``.``              ``/``                a dot separates command segments
``A``–``Z``        ``~a``–``~z``        an upper-case letter is ``~`` and the
                                        letter in lower case
=================  ===================  =========================================

(``crm.getContact`` ↔ ``crm/get~contact``; ``list_issues`` ↔ ``list_issues``.)
``~`` is not a tool-name character, so the inverse is unambiguous. A tool whose name
has another character, is empty or longer than 128 characters, or has an empty
dot-separated part (``.a``, ``a..b``, ``a.``) has no command and is not served or
listed; a command path with a character outside ``a-z 0-9 _ - ~ /``, a ``~`` not
followed by a letter, or an empty segment names no tool. ``tool_name(cmd)`` is the
name under which the Construct lists a command: the whole command mapped back
(``/crm/get~contact`` → ``crm.getContact``).

A credential is the value of a secret: a JSON object of headers
(``{"Authorization": "Bearer …"}``) or a bare token, sent as
``Authorization: Bearer <token>``.
"""

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from atp.core.identity import did_from_system_uri, same_principal
from atp.core.models import Dependency, IntegrityAssessment
from atp.core.proof import build_request_context, response_context_of
from atp.core.signed_requests import (
    SignedEnvelopes,
    body_digest,
    http_headers,
    invoke,
    with_meta,
)
from atp.core.ucan import Invocation

if TYPE_CHECKING:
    from atp.construct.runtime import Construct


@dataclass
class ForwardContext:
    """
    What a forwarder needs: the verified request, the use Task ``use_task_id``, and
    ``prefix``, the command of the route that serves the call (``None``: the call's
    own command).
    """

    construct: "Construct"
    invocation: Invocation
    args: dict[str, Any]
    use_task_id: str
    body: bytes | None = None
    content_type: str | None = None
    prefix: str | None = None

    @property
    def cmd(self) -> str:
        return self.invocation.cmd

    @property
    def path(self) -> str:
        """The command below the route's (``/crm/get~contact`` under ``/crm``: ``get~contact``)."""
        return sub_path(self.prefix if self.prefix is not None else self.cmd, self.cmd)


@dataclass
class Forwarded:
    """The result of forwarding: the response returned to the caller, and any dependency."""

    response: Any
    status: str = "success"
    error: dict[str, str] | None = None
    dependencies: list[Dependency] = field(default_factory=list)


class Forwarder(Protocol):
    """
    Forwards a served call. A whole-server forwarder also has
    ``serves(path) -> bool`` (whether a call ``path`` below the route's command
    names a tool) and ``async list_tools(construct) -> list[dict] | None`` (its
    backend's tools, as MCP ``Tool`` objects with their upstream names; ``None``
    when the route serves no listed tools).
    """

    async def forward(self, ctx: ForwardContext) -> Forwarded: ...


def credential_headers(ctx: ForwardContext, secret: str | None) -> dict[str, str]:
    """Headers carrying the held credential named ``secret`` (none when ``None``)."""
    return _held_headers(ctx.construct, secret)


def _held_headers(construct: "Construct", secret: str | None) -> dict[str, str]:
    if secret is None:
        return {}
    value = construct.secrets.get(secret)
    try:
        parsed = json.loads(value)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return {str(k): str(v) for k, v in parsed.items()}
    return {"Authorization": f"Bearer {value}"}


_TOOL_NAME = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_COMMAND_PATH = re.compile(r"(?:[a-z0-9_-]|~[a-z])+(?:/(?:[a-z0-9_-]|~[a-z])+)*")
MAX_TOOL_NAME = 128


def command_path(tool: str) -> str:
    """
    The command path of an MCP tool name (``crm.getContact`` → ``crm/get~contact``;
    see the module docstring). Raises ``ValueError`` for a name that has none.
    """
    if not isinstance(tool, str) or len(tool) > MAX_TOOL_NAME or not _TOOL_NAME.fullmatch(tool):
        raise ValueError(f"no command for the tool name {tool!r}")
    return "".join("/" if c == "." else f"~{c.lower()}" if c.isupper() else c for c in tool)


def path_tool(path: str) -> str:
    """
    The MCP tool name of a command path, the inverse of ``command_path``
    (``crm/get~contact`` → ``crm.getContact``). Raises ``ValueError`` for a path
    that names no tool.
    """
    if not _COMMAND_PATH.fullmatch(path):
        raise ValueError(f"the command path {path!r} names no tool")
    tool = re.sub(r"~([a-z])", lambda m: m.group(1).upper(), path).replace("/", ".")
    if len(tool) > MAX_TOOL_NAME:
        raise ValueError(f"the command path {path!r} names no tool")
    return tool


def tool_name(cmd: str) -> str:
    """
    The MCP tool name the Construct lists a command under: the command mapped back
    by ``path_tool`` (``/crm/contacts/read`` → ``crm.contacts.read``,
    ``/crm/get~contact`` → ``crm.getContact``), or, for a command that names no
    tool, its segments joined with ``.``, since MCP tool names do not take ``/``.
    """
    path = cmd.strip("/")
    try:
        return path_tool(path)
    except ValueError:
        return path.replace("/", ".") or "root"


def sub_path(prefix: str, cmd: str) -> str:
    """The part of ``cmd`` below ``prefix``, which covers it (``""`` when they are equal)."""
    if cmd == prefix:
        return ""
    return cmd[1:] if prefix == "/" else cmd[len(prefix) + 1 :]


def join_command(prefix: str, path: str) -> str:
    """The command ``path`` below ``prefix``."""
    return f"/{path}" if prefix == "/" else f"{prefix}/{path}"


def _body(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return response.text


def _upstream_error(response: httpx.Response) -> dict[str, str]:
    return {"code": f"upstream_{response.status_code}", "message": response.reason_phrase}


def _rpc_body(response: httpx.Response) -> Any:
    """
    A JSON-RPC response: the JSON body, or, from a streamable HTTP server that answers
    with ``text/event-stream``, the last event that carries a ``result`` or ``error``.
    """
    if not response.headers.get("content-type", "").startswith("text/event-stream"):
        return _body(response)
    found: Any = None
    for event in response.text.replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(
            line[5:].removeprefix(" ") for line in event.split("\n") if line.startswith("data:")
        )
        try:
            message = json.loads(data) if data else None
        except ValueError:
            continue
        if isinstance(message, dict) and ("result" in message or "error" in message):
            found = message
    return found if found is not None else response.text


MCP_HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
MAX_LIST_PAGES = 100


async def mcp_tools(
    construct: "Construct", url: str, headers: dict[str, str], timeout: float
) -> list[dict[str, Any]]:
    """
    The tools an MCP server lists (``tools/list``), following ``nextCursor`` through
    every page. Raises ``ValueError`` for an error or a malformed listing.
    """
    tools: list[dict[str, Any]] = []
    cursor: str | None = None
    seen: set[str] = set()
    async with construct.http(url, timeout) as http:
        for _ in range(MAX_LIST_PAGES):
            request = {
                "jsonrpc": "2.0",
                "id": str(uuid.uuid4()),
                "method": "tools/list",
                "params": {"cursor": cursor} if cursor is not None else {},
            }
            response = await http.post(url, json=request, headers={**headers, **MCP_HEADERS})
            if not response.is_success:
                raise ValueError(f"tools/list at {url}: HTTP {response.status_code}")
            body = _rpc_body(response)
            result = body.get("result") if isinstance(body, dict) else None
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                error = body.get("error") if isinstance(body, dict) else None
                raise ValueError(f"tools/list at {url}: {error or 'not a tool listing'}")
            tools.extend(t for t in result["tools"] if isinstance(t, dict))
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
            if not isinstance(cursor, str) or cursor in seen:
                raise ValueError(f"tools/list at {url}: a repeated or malformed cursor")
            seen.add(cursor)
    raise ValueError(f"tools/list at {url}: more than {MAX_LIST_PAGES} pages")


@dataclass(frozen=True)
class HttpProxy:
    """
    Proxy to a plain HTTP service. ``POST``/``PUT``/``PATCH`` send the request body
    (the ``args`` as JSON, or the body a digest bound); ``GET``/``DELETE`` send the
    ``args`` as query parameters.
    """

    url: str
    method: str = "POST"
    secret: str | None = None
    timeout: float = 30.0

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        headers = credential_headers(ctx, self.secret)
        method = self.method.upper()
        async with ctx.construct.http(self.url, self.timeout) as http:
            if method in ("GET", "DELETE"):
                params = {
                    k: v if isinstance(v, str) else json.dumps(v) for k, v in ctx.args.items()
                }
                response = await http.request(method, self.url, params=params, headers=headers)
            else:
                if ctx.body is not None and set(ctx.invocation.args) == {"digest"}:
                    content = ctx.body
                    headers["content-type"] = ctx.content_type or "application/octet-stream"
                else:
                    content = json.dumps(ctx.args).encode()
                    headers["content-type"] = "application/json"
                response = await http.request(method, self.url, content=content, headers=headers)
        if response.is_success:
            return Forwarded(_body(response))
        return Forwarded(_body(response), "error", _upstream_error(response))


@dataclass(frozen=True)
class McpProxy:
    """
    Proxy to an MCP server: ``tools/call`` with the ``args`` as arguments.

    With ``tool``, every call within the route is a call of that tool. Without, the
    route serves the whole server: a call of ``<route cmd>/<path>`` is a call of the
    tool ``path_tool(path)``, and the server's tools are listed (``list_tools``).
    """

    url: str
    tool: str | None = None
    secret: str | None = None
    timeout: float = 30.0

    def serves(self, path: str) -> bool:
        """Whether a call ``path`` below the route's command names a tool."""
        return self.tool is not None or _names_tool(path)

    async def list_tools(self, construct: "Construct") -> list[dict[str, Any]] | None:
        """The server's tools, for a whole-server route (``None`` with ``tool``)."""
        if self.tool is not None:
            return None
        headers = _held_headers(construct, self.secret)
        return await mcp_tools(construct, self.url, headers, self.timeout)

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        request = {
            "jsonrpc": "2.0",
            "id": ctx.use_task_id,
            "method": "tools/call",
            "params": {"name": self.tool or path_tool(ctx.path), "arguments": ctx.args},
        }
        headers = {**credential_headers(ctx, self.secret), **MCP_HEADERS}
        async with ctx.construct.http(self.url, self.timeout) as http:
            response = await http.post(self.url, json=request, headers=headers)
        if not response.is_success:
            return Forwarded(_body(response), "error", _upstream_error(response))
        body = _rpc_body(response)
        if isinstance(body, dict) and isinstance(body.get("error"), dict):
            error = body["error"]
            return Forwarded(
                error, "error", {"code": f"mcp_{error.get('code')}", "message": str(error)}
            )
        result = body.get("result") if isinstance(body, dict) else body
        if isinstance(result, dict) and result.get("isError"):
            return Forwarded(result, "error", {"code": "tool_error", "message": "isError"})
        return Forwarded(result)


def _names_tool(path: str) -> bool:
    try:
        path_tool(path)
    except ValueError:
        return False
    return True


LINK_TRANSPORTS = ("http", "mcp", "a2a")


@dataclass(frozen=True)
class Link:
    """
    Link to an ATP-compliant Toolbox or Agent at ``url`` (DID ``did``).

    The Construct sends the call with the request context of §7.2
    (``caller_task_id`` is the use Task) and signs it (§7.5) in the binding of
    ``transport``:

    ========  ================================================================
    ``http``  the ``args`` as a JSON body with ``atp_metadata``; the invocation
              in ``ATP-Invocation``, its ``args`` binding the body by digest
    ``mcp``   ``tools/call`` of ``tool`` with the ``args`` as ``arguments``;
              the invocation and ``atp_metadata`` in ``params._meta``, its
              ``args`` the ``arguments``
    ``a2a``   ``message/send`` of a message whose first part is the ``args`` as
              data; the invocation and ``atp_metadata`` in the message
              ``metadata``, its ``args`` that data part
    ========  ================================================================

    The response context (§7.3) — the response body; ``_meta["atp/response"]`` of the
    MCP ``CallToolResult``; ``metadata["atp/response"]`` of the A2A reply — is verified against the
    committed Proof Sketch (§8.2), and the downstream Task is listed as a dependency
    of the use Task with its integrity evaluation.

    Over MCP without ``tool``, the route serves the whole Toolbox, as ``McpProxy``
    does a whole server: a call of ``<route cmd>/<path>`` is a ``tools/call`` of
    ``path_tool(path)`` (the route's command stripped), and the Toolbox's tools are
    listed (``list_tools``, an unsigned ``tools/list``); a call of the route's own
    command is a call of ``tool_name(cmd)``. The onward invocation's ``cmd`` is the
    call's command in every case.
    """

    url: str
    did: str
    timeout: float = 30.0
    transport: str = "http"
    tool: str | None = None

    def __post_init__(self) -> None:
        if self.transport not in LINK_TRANSPORTS:
            raise ValueError(f"a Link's transport is one of {LINK_TRANSPORTS}: {self.transport!r}")

    @property
    def _whole_server(self) -> bool:
        return self.transport == "mcp" and self.tool is None

    def serves(self, path: str) -> bool:
        """Whether a call ``path`` below the route's command names a tool."""
        return not self._whole_server or path == "" or _names_tool(path)

    async def list_tools(self, construct: "Construct") -> list[dict[str, Any]] | None:
        """The Toolbox's tools, for a whole-server route over MCP (else ``None``)."""
        if not self._whole_server:
            return None
        return await mcp_tools(construct, self.url, {}, self.timeout)

    def _tool(self, ctx: ForwardContext) -> str:
        if self.tool is not None:
            return self.tool
        return path_tool(ctx.path) if ctx.path else tool_name(ctx.cmd)

    def _sign(self, ctx: ForwardContext, args: dict[str, Any]) -> SignedEnvelopes:
        construct = ctx.construct
        signed = invoke(
            construct.signer,
            iss=construct.did,
            aud=self.did,
            cmd=ctx.cmd,
            args=args,
            caller_task_id=ctx.use_task_id,
        )
        return SignedEnvelopes.of(signed)

    def _request(self, ctx: ForwardContext) -> tuple[bytes, dict[str, str]]:
        """The request body and headers in the binding of ``transport``."""
        context = build_request_context(
            ctx.use_task_id, requester_system_uri=ctx.construct.system_uri
        )
        headers = {"content-type": "application/json"}
        if self.transport == "http":
            body = json.dumps({**ctx.args, **context}).encode()
            headers.update(http_headers(self._sign(ctx, body_digest(body))))
            return body, headers
        if self.transport == "mcp":
            headers["accept"] = "application/json, text/event-stream"
            params = {
                "name": self._tool(ctx),
                "arguments": ctx.args,
                "_meta": with_meta(context, self._sign(ctx, ctx.args)),
            }
            request = {
                "jsonrpc": "2.0",
                "id": ctx.use_task_id,
                "method": "tools/call",
                "params": params,
            }
            return json.dumps(request).encode(), headers
        message = {
            "kind": "message",
            "role": "user",
            "messageId": str(uuid.uuid4()),
            "parts": [{"kind": "data", "data": ctx.args}],
            "metadata": with_meta(context, self._sign(ctx, ctx.args)),
        }
        request = {
            "jsonrpc": "2.0",
            "id": ctx.use_task_id,
            "method": "message/send",
            "params": {"message": message},
        }
        return json.dumps(request).encode(), headers

    def _received(self, body: Any) -> tuple[Any, dict[str, Any] | None, dict[str, str] | None]:
        """The response to return, its response context, and any JSON-RPC error."""
        if self.transport == "http":
            return body, body if isinstance(body, dict) else None, None
        if isinstance(body, dict) and isinstance(body.get("error"), dict):
            error = body["error"]
            code = f"{self.transport}_{error.get('code')}"
            return error, None, {"code": code, "message": str(error.get("message"))}
        result = body.get("result") if isinstance(body, dict) else None
        context = response_context_of(result)
        if self.transport == "mcp" and isinstance(result, dict):
            # _atp_task_id (§7.4) names the Task the response context names.
            task_id = (result.get("_meta") or {}).get("_atp_task_id")
            responder = ((context or {}).get("atp_metadata") or {}).get("responder_task_id")
            if task_id is not None and task_id != responder:
                context = None
        return result, context, None

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        construct = ctx.construct
        content, headers = self._request(ctx)
        async with construct.http(self.url, self.timeout) as http:
            response = await http.post(self.url, content=content, headers=headers)
        if not response.is_success:
            return Forwarded(_body(response), "error", _upstream_error(response))
        body = _body(response) if self.transport == "http" else _rpc_body(response)
        received, context, error = self._received(body)
        if error is not None:
            return Forwarded(received, "error", error)
        verified, message, dependency = await construct.client.verify_response_context(
            context or {}
        )
        if dependency is not None and not same_principal(
            did_from_system_uri(dependency.system_uri or ""), self.did
        ):
            verified, message = False, "the response names another system"
            for evaluation in dependency.evaluations:
                evaluation.evaluation_result = IntegrityAssessment.COMPROMISED.value
        deps = [dependency] if dependency is not None else []
        if not verified:
            # Not incorporated: an unverified result is not returned (§8.2).
            return Forwarded(
                None, "error", {"code": "dependency_unverified", "message": message}, deps
            )
        if self.transport == "mcp" and isinstance(received, dict) and received.get("isError"):
            return Forwarded(received, "error", {"code": "tool_error", "message": "isError"}, deps)
        return Forwarded(received, dependencies=deps)


__all__ = [
    "ForwardContext",
    "Forwarded",
    "Forwarder",
    "HttpProxy",
    "Link",
    "LINK_TRANSPORTS",
    "McpProxy",
    "command_path",
    "credential_headers",
    "join_command",
    "mcp_tools",
    "path_tool",
    "sub_path",
    "tool_name",
]
