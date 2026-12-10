"""
Forwarding a served call — spec v0.3 §4.3

A Construct serves each attached server by forwarding the call:

- **proxy** — to a service that is not ATP-compliant, with credentials the Construct
  holds for its principal (``HttpProxy`` for a plain HTTP service, ``OpenApiProxy``
  for an HTTP API an OpenAPI 3.x document describes, ``McpProxy`` for an MCP
  server);
- **link** — to an ATP-compliant Toolbox or Agent (``Link``) over HTTP, MCP, or
  A2A, with a request the Construct signs in that transport's binding (§7.5); the
  downstream Task is verified (§8.2) and listed as a dependency of the use Task.

**Servers and tools.** Each route is one attached server, at one command (``/crm``),
with its own MCP endpoint ``/mcp<cmd>`` (``/mcp/crm``) that lists the server's tools
under their exact upstream names and serves ``tools/call`` for them. A *whole-server*
route — ``McpProxy`` without ``tool``, ``Link`` over MCP without ``tool``,
``OpenApiProxy`` — has the tools its backend lists (``list_tools``; for an OpenAPI
document, one per ``operationId``). A *single-tool* route has one tool
(``single_tool``): the configured ``tool`` of an MCP proxy or link, or the configured
``name`` of an HTTP proxy or of a link over HTTP or A2A, by default the last segment
of the route's command. Tool names are never transformed.

A credential is the value of a secret: a JSON object of headers
(``{"Authorization": "Bearer …"}``) or a bare token, sent as
``Authorization: Bearer <token>``.
"""

import json
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from atp.core.identity import did_from_system_uri, same_principal
from atp.core.models import Dependency, IntegrityAssessment
from atp.core.proof import build_request_context, response_context_of
from atp.core.signed_requests import (
    MCP_COMMAND,
    SignedEnvelopes,
    body_digest,
    http_headers,
    invoke,
    mcp_args,
    mcp_tools_call_params,
    with_meta,
)
from atp.core.ucan import Invocation

if TYPE_CHECKING:
    from atp.construct.runtime import Construct


@dataclass
class ForwardContext:
    """
    What a forwarder needs: the served call's command ``cmd`` (the route's), the tool
    called (``tool``, its exact name) and its ``arguments``, the use Task
    ``use_task_id``; ``invocation`` is the verified signed request (``None`` for a call
    made with a token), and ``body`` the transport body an HTTP call's invocation binds
    by digest.
    """

    construct: "Construct"
    cmd: str
    tool: str
    args: dict[str, Any]
    use_task_id: str
    invocation: Invocation | None = None
    body: bytes | None = None
    content_type: str | None = None


@dataclass
class Forwarded:
    """The result of forwarding: the response returned to the caller, and any dependency."""

    response: Any
    status: str = "success"
    error: dict[str, str] | None = None
    dependencies: list[Dependency] = field(default_factory=list)


class Forwarder(Protocol):
    """
    Forwards a served call. A forwarder may also have ``single_tool(cmd) -> str |
    None`` (the name of the one tool of a single-tool route at ``cmd``; ``None`` for a
    whole-server route; without the method, the route is a single tool named by the
    last segment of its command) and ``async list_tools(construct) -> list[dict]``
    (a whole-server route's tools, as MCP ``Tool`` objects with their upstream names).
    """

    async def forward(self, ctx: ForwardContext) -> Forwarded: ...


def last_segment(cmd: str) -> str:
    """The default tool name of a single-tool route: its command's last segment."""
    return cmd.rstrip("/").rsplit("/", 1)[-1] or "root"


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
    Proxy to a plain HTTP service: a single-tool server whose tool is ``name``
    (default: the last segment of the route's command). ``POST``/``PUT``/``PATCH``
    send the request body (the arguments as JSON, or the body a digest bound);
    ``GET``/``DELETE`` send the arguments as query parameters.
    """

    url: str
    method: str = "POST"
    secret: str | None = None
    timeout: float = 30.0
    name: str | None = None

    def single_tool(self, cmd: str) -> str:
        return self.name or last_segment(cmd)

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
                digest_bound = ctx.invocation is not None and set(ctx.invocation.args) == {"digest"}
                if ctx.body is not None and digest_bound:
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
    Proxy to an MCP server: ``tools/call`` of the tool called, with its arguments.

    Without ``tool``, the route serves the whole server: its tools are the server's
    (``list_tools``, every page of ``tools/list``), each called by its exact name.
    With ``tool``, the route is a single-tool server whose tool is ``tool``.
    """

    url: str
    tool: str | None = None
    secret: str | None = None
    timeout: float = 30.0

    def single_tool(self, cmd: str) -> str | None:
        return self.tool

    async def list_tools(self, construct: "Construct") -> list[dict[str, Any]]:
        """The server's tools (for ``tool``, the upstream listing of that tool)."""
        headers = _held_headers(construct, self.secret)
        tools = await mcp_tools(construct, self.url, headers, self.timeout)
        if self.tool is not None:
            return [t for t in tools if t.get("name") == self.tool]
        return tools

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        request = {
            "jsonrpc": "2.0",
            "id": ctx.use_task_id,
            "method": "tools/call",
            "params": {"name": ctx.tool, "arguments": ctx.args},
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


LINK_TRANSPORTS = ("http", "mcp", "a2a")


@dataclass(frozen=True)
class Link:
    """
    Link to an ATP-compliant Toolbox or Agent at ``url`` (DID ``did``).

    The Construct sends the call with the request context of §7.2
    (``caller_task_id`` is the use Task) and signs it (§7.5) in the binding of
    ``transport``:

    ========  ================================================================
    ``http``  the arguments as a JSON body with ``atp_metadata``; the
              invocation in ``ATP-Invocation``, its ``cmd`` the route's
              command, its ``args`` binding the body by digest
    ``mcp``   ``tools/call`` of the tool called, by its exact name; the
              invocation and ``atp_metadata`` in ``params._meta``, in the MCP
              binding: ``cmd`` ``/`` (the command of a Toolbox's MCP
              endpoint), ``args`` ``{"name": …, "arguments": …}``
    ``a2a``   ``message/send`` of a message whose first part is the arguments
              as data; the invocation and ``atp_metadata`` in the message
              ``metadata``, its ``cmd`` the route's command, its ``args`` that
              data part
    ========  ================================================================

    The response context (§7.3) — the response body; ``_meta["atp/response"]`` of the
    MCP ``CallToolResult``; ``metadata["atp/response"]`` of the A2A reply — is verified
    against the committed Proof Sketch (§8.2), and the downstream Task is listed as a
    dependency of the use Task with its integrity evaluation.

    Over MCP without ``tool``, the route serves the whole Toolbox, as ``McpProxy``
    does a whole server: its tools are the Toolbox's (``list_tools``, an unsigned
    ``tools/list``). Otherwise the route is a single-tool server whose tool is
    ``tool`` (over HTTP and A2A, default the last segment of the route's command).
    """

    url: str
    did: str
    timeout: float = 30.0
    transport: str = "http"
    tool: str | None = None

    def __post_init__(self) -> None:
        if self.transport not in LINK_TRANSPORTS:
            raise ValueError(f"a Link's transport is one of {LINK_TRANSPORTS}: {self.transport!r}")

    def single_tool(self, cmd: str) -> str | None:
        if self.transport == "mcp":
            return self.tool
        return self.tool or last_segment(cmd)

    async def list_tools(self, construct: "Construct") -> list[dict[str, Any]]:
        """The Toolbox's tools, over MCP (for ``tool``, the listing of that tool)."""
        if self.transport != "mcp":
            return []
        tools = await mcp_tools(construct, self.url, {}, self.timeout)
        if self.tool is not None:
            return [t for t in tools if t.get("name") == self.tool]
        return tools

    def _sign(self, ctx: ForwardContext, cmd: str, args: dict[str, Any]) -> SignedEnvelopes:
        construct = ctx.construct
        signed = invoke(
            construct.signer,
            iss=construct.did,
            aud=self.did,
            cmd=cmd,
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
            headers.update(http_headers(self._sign(ctx, ctx.cmd, body_digest(body))))
            return body, headers
        if self.transport == "mcp":
            headers["accept"] = "application/json, text/event-stream"
            signed = self._sign(ctx, MCP_COMMAND, mcp_args(ctx.tool, ctx.args))
            request = {
                "jsonrpc": "2.0",
                "id": ctx.use_task_id,
                "method": "tools/call",
                "params": mcp_tools_call_params(ctx.tool, ctx.args, signed, context),
            }
            return json.dumps(request).encode(), headers
        message = {
            "kind": "message",
            "role": "user",
            "messageId": str(uuid.uuid4()),
            "parts": [{"kind": "data", "data": ctx.args}],
            "metadata": with_meta(context, self._sign(ctx, ctx.cmd, ctx.args)),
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
    "credential_headers",
    "last_segment",
    "mcp_tools",
]
