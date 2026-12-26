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
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from atp.construct.streams import (
    A2A,
    HTTP,
    MCP,
    StreamInterruptedError,
    UseStream,
    refusal,
)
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
    by digest. ``stream`` records the messages of the server's stream, if it answers
    with one (§7.8); ``progress_token`` is the caller's MCP progress token, passed to
    the server (progress notifications are forwarded only with one). ``root_task_id``
    is the Task ``R`` within which the call is made (a local server runs one process
    per Task, ``atp.construct.stdio``).
    """

    construct: Construct
    cmd: str
    tool: str
    args: dict[str, Any]
    use_task_id: str
    invocation: Invocation | None = None
    body: bytes | None = None
    content_type: str | None = None
    stream: UseStream | None = None
    progress_token: Any = None
    root_task_id: str | None = None

    def __post_init__(self) -> None:
        if self.stream is None:
            self.stream = UseStream(self.use_task_id)

    @property
    def recorder(self) -> UseStream:
        assert self.stream is not None
        return self.stream


@dataclass
class Forwarded:
    """
    The result of forwarding: the response returned to the caller, and any
    dependency. ``session`` is recorded as ``outcome.session`` when given: a local
    server notes there that its process was restarted (``atp.construct.stdio``).
    ``received`` is recorded as ``outcome.received`` when given: the answers whose
    commit could not be read within the bound of §8.2, each as received.
    """

    response: Any
    status: str = "success"
    error: dict[str, str] | None = None
    dependencies: list[Dependency] = field(default_factory=list)
    session: dict[str, Any] | None = None
    received: list[dict[str, Any]] | None = None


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


def _held_headers(construct: Construct, secret: str | None) -> dict[str, str]:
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
    A listing's JSON-RPC response (never recorded): the JSON body, or, from a
    streamable HTTP server that answers with ``text/event-stream``, the last event that
    carries a ``result`` or ``error``. A served call reads the stream as it arrives
    and records every message (``_mcp_exchange``).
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


def _is_event_stream(response: httpx.Response) -> bool:
    return str(response.headers.get("content-type", "")).startswith("text/event-stream")


async def _sse(response: httpx.Response) -> AsyncIterator[str]:
    """The ``data`` of each server-sent event, as it arrives (multi-line data joined)."""
    data: list[str] = []
    async for line in response.aiter_lines():
        if line == "":
            if data:
                yield "\n".join(data)
            data = []
            continue
        name, _, value = line.partition(":")
        if name == "data":
            data.append(value.removeprefix(" "))
    if data:
        yield "\n".join(data)


def _json_or_text(data: str) -> Any:
    try:
        return json.loads(data)
    except ValueError:
        return data


Deliver = Callable[[dict[str, Any]], Awaitable[None]]


async def refuse_request(ctx: ForwardContext, request: dict[str, Any], deliver: Deliver) -> None:
    """
    Answer a request from the server (§7.8) with JSON-RPC -32601, recorded with the
    request before the reply is sent with ``deliver`` (in the server's transport;
    it raises ``StreamInterruptedError`` when the reply cannot be delivered).
    """
    reply = refusal(request)
    await ctx.recorder.refused(request, reply)
    try:
        await deliver(reply)
    except StreamInterruptedError as e:
        raise StreamInterruptedError(
            f"the server's request {request.get('method')!r} was refused, but the refusal "
            f"could not be delivered ({e})"
        ) from e


async def mcp_received(
    ctx: ForwardContext, message: Any, data: str, request_id: Any, deliver: Deliver
) -> dict[str, Any] | None:
    """
    Handle one message an MCP server sent while a ``tools/call`` is in flight (§7.8),
    whatever its transport (``data`` is the message as received, ``message`` its
    JSON): the response to the call (``request_id``) is returned; anything else is
    recorded (``ctx.stream``) and ``None`` is returned. A notification may be
    forwarded to the caller (progress only with the caller's progress token); a
    request from the server is refused (``refuse_request``); a message that is not a
    JSON object is recorded and not forwarded.
    """
    if not isinstance(message, dict):
        await ctx.recorder.received({"data": data}, kind=MCP, forward=False)
        return None
    method = message.get("method")
    if message.get("id") == request_id and ("result" in message or "error" in message):
        return message
    if isinstance(method, str) and "id" in message:
        await refuse_request(ctx, message, deliver)
        return None
    forward = isinstance(method, str) and (
        method != "notifications/progress" or ctx.progress_token is not None
    )
    await ctx.recorder.received(message, kind=MCP, forward=forward)
    return None


def mcp_call_request(ctx: ForwardContext) -> dict[str, Any]:
    """The ``tools/call`` of a proxied MCP server: its id is the use Task's."""
    params: dict[str, Any] = {"name": ctx.tool, "arguments": ctx.args}
    if ctx.progress_token is not None:
        params["_meta"] = {"progressToken": ctx.progress_token}
    return {"jsonrpc": "2.0", "id": ctx.use_task_id, "method": "tools/call", "params": params}


def mcp_forwarded(body: Any) -> Forwarded:
    """What a proxied MCP server's response to ``tools/call`` forwards and records."""
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        error = body["error"]
        return Forwarded(
            error, "error", {"code": f"mcp_{error.get('code')}", "message": str(error)}
        )
    result = body.get("result") if isinstance(body, dict) else body
    if isinstance(result, dict) and result.get("isError"):
        return Forwarded(result, "error", {"code": "tool_error", "message": "isError"})
    return Forwarded(result)


async def _mcp_exchange(
    ctx: ForwardContext,
    url: str,
    content: bytes,
    headers: dict[str, str],
    request_id: Any,
    timeout: float,
) -> tuple[httpx.Response, Any]:
    """
    Send a ``tools/call`` and read the answer as it arrives: a JSON body, or a stream
    of which every message is recorded (``mcp_received``) until the response to the
    call, which is returned. A refusal of a request from the server is sent as MCP
    Streamable HTTP sends a client's response: a POST to the endpoint (with the
    server's ``Mcp-Session-Id``, if it gave one). A server that does not accept it
    would wait for an answer that cannot come: the call ends.

    Raises:
        StreamInterruptedError: the stream ended without the response to the call.
    """
    async with ctx.construct.http(url, timeout) as http:
        async with http.stream("POST", url, content=content, headers=headers) as response:
            if not response.is_success or not _is_event_stream(response):
                await response.aread()
                return response, _body(response)
            session = response.headers.get("mcp-session-id")
            sent = {**headers, **({"mcp-session-id": session} if session else {})}

            async def deliver(reply: dict[str, Any]) -> None:
                try:
                    answered = await http.post(url, json=reply, headers=sent)
                    accepted, detail = answered.is_success, f"HTTP {answered.status_code}"
                except httpx.HTTPError as e:
                    accepted, detail = False, str(e) or type(e).__name__
                if not accepted:
                    raise StreamInterruptedError(detail)

            async for data in _sse(response):
                answer = await mcp_received(ctx, _json_or_text(data), data, request_id, deliver)
                if answer is not None:
                    return response, answer
    raise StreamInterruptedError("the server ended its stream without the result")


async def http_exchange(
    recorder: UseStream, http: httpx.AsyncClient, method: str, url: str, **kwargs: Any
) -> tuple[httpx.Response, Any]:
    """
    Send an HTTP request and read the answer: its body, or, for server-sent events,
    each event's data (a JSON object, else ``{"data": <text>}``): every event but the
    last is recorded as it arrives (``recorder``), and the last is the response.
    """
    async with http.stream(method, url, **kwargs) as response:
        if not response.is_success or not _is_event_stream(response):
            await response.aread()
            return response, _body(response)
        held: dict[str, Any] | None = None
        async for data in _sse(response):
            message = _json_or_text(data)
            if not isinstance(message, dict):
                message = {"data": data}
            if held is not None:
                await recorder.received(held, kind=HTTP)
            held = message
    if held is None:
        raise StreamInterruptedError("the server ended its stream without a message")
    return response, held


A2A_TERMINAL = ("completed", "failed", "canceled", "rejected")


def a2a_final(event: Any) -> bool:
    """
    Whether an A2A streamed event ends the answer: it carries a response context, or
    it is a ``message``, a final ``status-update``, or a ``task`` in a terminal state.
    """
    if not isinstance(event, dict):
        return False
    if response_context_of(event) is not None:
        return True
    kind = event.get("kind")
    if kind == "message":
        return True
    if kind == "status-update":
        return bool(event.get("final"))
    if kind == "task":
        return (event.get("status") or {}).get("state") in A2A_TERMINAL
    return False


async def a2a_exchange(
    recorder: UseStream, http: httpx.AsyncClient, url: str, content: bytes, headers: dict[str, str]
) -> tuple[httpx.Response, Any]:
    """
    Send an A2A JSON-RPC request and read the answer: a JSON body, or the streamed
    responses of ``message/stream``: each event (a response's ``result``) is recorded
    as it arrives until the final one (``a2a_final``) or an error, which is returned
    as its JSON-RPC response.

    Raises:
        StreamInterruptedError: the stream ended without a final event.
    """
    async with http.stream("POST", url, content=content, headers=headers) as response:
        if not response.is_success or not _is_event_stream(response):
            await response.aread()
            return response, _body(response)
        async for data in _sse(response):
            message = _json_or_text(data)
            if not isinstance(message, dict):
                await recorder.received({"data": data}, kind=A2A, forward=False)
                continue
            if "error" in message or a2a_final(message.get("result")):
                return response, message
            await recorder.received(message.get("result"), kind=A2A)
    raise StreamInterruptedError("the agent ended its stream without a final event")


MCP_HEADERS = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
MAX_LIST_PAGES = 100


async def mcp_tools(
    construct: Construct, url: str, headers: dict[str, str], timeout: float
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
                response, body = await http_exchange(
                    ctx.recorder, http, method, self.url, params=params, headers=headers
                )
            else:
                digest_bound = ctx.invocation is not None and set(ctx.invocation.args) == {"digest"}
                if ctx.body is not None and digest_bound:
                    content = ctx.body
                    headers["content-type"] = ctx.content_type or "application/octet-stream"
                else:
                    content = json.dumps(ctx.args).encode()
                    headers["content-type"] = "application/json"
                response, body = await http_exchange(
                    ctx.recorder, http, method, self.url, content=content, headers=headers
                )
        if response.is_success:
            return Forwarded(body)
        return Forwarded(body, "error", _upstream_error(response))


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

    async def list_tools(self, construct: Construct) -> list[dict[str, Any]]:
        """The server's tools (for ``tool``, the upstream listing of that tool)."""
        headers = _held_headers(construct, self.secret)
        tools = await mcp_tools(construct, self.url, headers, self.timeout)
        if self.tool is not None:
            return [t for t in tools if t.get("name") == self.tool]
        return tools

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        request = mcp_call_request(ctx)
        headers = {**credential_headers(ctx, self.secret), **MCP_HEADERS}
        response, body = await _mcp_exchange(
            ctx, self.url, json.dumps(request).encode(), headers, ctx.use_task_id, self.timeout
        )
        if not response.is_success:
            return Forwarded(body, "error", _upstream_error(response))
        return mcp_forwarded(body)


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

    async def list_tools(self, construct: Construct) -> list[dict[str, Any]]:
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
        if self.transport == "mcp":
            response, body = await _mcp_exchange(
                ctx, self.url, content, headers, ctx.use_task_id, self.timeout
            )
        else:
            async with construct.http(self.url, self.timeout) as http:
                if self.transport == "a2a":
                    response, body = await a2a_exchange(
                        ctx.recorder, http, self.url, content, headers
                    )
                else:
                    response, body = await http_exchange(
                        ctx.recorder, http, "POST", self.url, content=content, headers=headers
                    )
        if not response.is_success:
            return Forwarded(body, "error", _upstream_error(response))
        received, context, error = self._received(body)
        if error is not None:
            return Forwarded(received, "error", error)
        # §8.2: the Construct, as the caller within the Task for this call, reads the
        # commit of the Task the answer names (again, for at most
        # Settings.agent_commit_seconds, while it cannot be read) and checks the outcome
        # and that the commitment's context names this call's Task.
        check = await construct.client.receive_answer(
            body,
            context=context,
            received=list(ctx.recorder.upstream),
            caller_task_id=ctx.use_task_id,
            caller_system_uri=construct.system_uri,
            wait_seconds=construct.settings.agent_commit_seconds,
            retry_initial=construct.settings.retry_initial,
        )
        verified, message, dependency = check.verified, check.message, check.dependency
        if not check.names_task:
            dependency = None
        if check.uncommitted:
            # §8.2, as for any caller: the answer is recorded as received, complete
            # (outcome.received), its Task listed with Integrity compromised and
            # reported, and this call's Task committed. The call fails with no result:
            # what the linked system answered is not passed on as if its commit had
            # been read.
            return Forwarded(
                None,
                "error",
                {"code": "dependency_uncommitted", "message": message},
                [dependency] if dependency is not None else [],
                received=[check.received_entry()],
            )
        if dependency is not None and not same_principal(
            did_from_system_uri(dependency.system_uri or ""), self.did
        ):
            verified, message = False, "the response names another system"
            for evaluation in dependency.evaluations:
                evaluation.evaluation_result = IntegrityAssessment.COMPROMISED.value
        checked = ctx.recorder.check_upstream(context, self.transport)
        if dependency is not None and verified and not checked.verified:
            # The stream does not match the Toolbox's record (§7.8): an integrity finding.
            verified, message = False, f"stream: {checked.reason}"
            for evaluation in dependency.evaluations:
                evaluation.evaluation_result = IntegrityAssessment.COMPROMISED.value
            await construct.report_compromised(
                self.did, dependency.task_id, ctx.use_task_id, "a stream that does not match"
            )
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
    "a2a_exchange",
    "a2a_final",
    "http_exchange",
    "Link",
    "LINK_TRANSPORTS",
    "McpProxy",
    "credential_headers",
    "last_segment",
    "mcp_call_request",
    "mcp_forwarded",
    "mcp_received",
    "mcp_tools",
    "refuse_request",
]
