"""
The Construct's entry point — one handler for every inbound call (spec v0.3 §4.3, §7.5,
§12.2)

At the base path (``/``):

=====================================  ================================================
JSON-RPC ``atp.challenge``             the Challenge interface (§12.2), answered from
                                       the Construct's Proofs (``ChallengeHandler``)
HTTP, header ``ATP-Invocation``        a served call; the invocation's ``cmd`` names the
                                       server; ``args`` are the JSON body, or bind the
                                       body by digest
A2A ``message/send``                   a served call; the signed request in the
                                       message ``metadata["atp/invocation"]``, ``args``
                                       the first ``data`` part, or the canonical JSON
                                       of the message (without the signed request)
                                       by digest
=====================================  ================================================

Over HTTP and A2A, a single-tool server's ``args`` are its tool's arguments, and a whole
server's are ``{"name": …, "arguments": …}``.

At ``/mcp<cmd>``, one MCP endpoint per attached server (``/mcp/crm`` for ``/crm``):

=====================================  ================================================
MCP ``tools/list``                     the server's tools the caller may use, under
                                       their exact upstream names (``Construct.tools``)
MCP ``tools/call``                     a served call: signed in the MCP binding (the
                                       invocation in ``params._meta["atp/invocation"]``,
                                       its ``cmd`` the server's command, its ``args``
                                       ``{"name", "arguments"}``), or made with a token
                                       (``Authorization: Bearer <token>``)
MCP ``initialize``, ``ping``,          answered without authentication
notifications
=====================================  ================================================

A served call is answered with the response context of §7.3 —
``{"atp_metadata": {"responder_system_uri", "responder_task_id"[, "commit_pending"]},
"outcome": …}`` — at the top level of an HTTP response, under ``_meta["atp/response"]``
of an MCP ``CallToolResult`` (with ``_atp_task_id``, §7.4), or under
``metadata["atp/response"]`` of the A2A reply message (§7.5, response binding). Every
other request is refused.

**Listing.** ``tools/list`` with the delegation chains in ``params._meta["atp/proofs"]``
(or a token) lists the server's tools for which some chain has no policy that is false
for the tool's name (three-valued evaluation with only ``.name`` known). A listing
carries no invocation, is not a use, and is not recorded. A backend whose listing
fails lists nothing; the other servers are unaffected.

**Refusals.** A signed request that fails a check is answered as before: -32006 (HTTP
401) for checks 1–5, -32007 (HTTP 403) when its chain does not permit the call, as a
JSON-RPC error at HTTP 200 on an MCP endpoint. A token call is refused with -32007 at
HTTP 401 (with ``WWW-Authenticate: Bearer error="invalid_token"``) for an unknown,
expired, or invalidated token, and at HTTP 403 for a call outside its permitted
``cmd``/``pol``. A tool the server does not have is -32602.

**Lenient address.** A request that arrives on one of ``Settings.lenient_hosts`` (the
``Host`` header, or ``HttpRequest.host`` as the server in front sets it) is served only
on an MCP endpoint, and only to a token issued with ``lenient=True``; every signed
request, every call without a token, and every other token is refused with -32007 at
HTTP 403.

**Mounts.** Further endpoints of the same Construct are mounted at paths of their own
below the base path (``ConstructApp(mounts={"/status": …})``): a request at a mount's
path, or below it, is handed to the mount whatever its method, and nothing else is.
A mount is any object with ``async handle(request, path)`` (``Mount``); it answers for
its own authentication.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from typing import Any, Protocol, runtime_checkable

from atp.construct.ports import HttpRequest, HttpResponse
from atp.construct.runtime import (
    DENIED,
    MCP_PATH,
    Construct,
    LenientAddressError,
    Route,
    ServeDeniedError,
    ServedUse,
    ServeError,
    TokenInvalidError,
)
from atp.construct.streams import StreamSink, relay
from atp.core.challenge import CHALLENGE_METHOD, ChallengeHandler, ChallengePolicy
from atp.core.hashing import canonical_json, parse_json
from atp.core.parts import a2a_message_part, http_request_part, mcp_tools_call_part
from atp.core.proof import RESPONSE_META_KEY
from atp.core.signed_requests import (
    INVALID_SIGNED_REQUEST,
    META_INVOCATION_KEY,
    META_PROOFS_KEY,
    VALIDATION_UNAVAILABLE,
    SignedEnvelopes,
    SignedRequestError,
    from_http_headers,
    from_mcp_tools_call,
    from_meta,
)
from atp.core.ucan import UCANError, decode_invocation

logger = logging.getLogger(__name__)

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

_ATP_META_KEYS = (META_INVOCATION_KEY, META_PROOFS_KEY)

MCP_PROTOCOL_VERSION = "2025-06-18"


def _json(status: int, value: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode("utf-8"))


def _rpc_error(request_id: Any, code: int, message: str, status: int = 200) -> HttpResponse:
    return _json(
        status, {"jsonrpc": "2.0", "error": {"code": code, "message": message}, "id": request_id}
    )


def _token_refusal(request_id: Any, error: ServeError) -> HttpResponse:
    """A refused token call: HTTP 401 for an invalid token, 403 for a refused call."""
    if isinstance(error, TokenInvalidError):
        response = _rpc_error(request_id, error.code, str(error), 401)
        response.headers["www-authenticate"] = 'Bearer error="invalid_token"'
        return response
    if isinstance(error, (ServeDeniedError, LenientAddressError)):
        return _rpc_error(request_id, error.code, str(error), 403)
    return _rpc_error(request_id, error.code, str(error))


def _bearer(request: HttpRequest) -> str | None:
    """The bearer token of ``Authorization: Bearer <token>``, if any."""
    value = request.header("authorization")
    if value is None:
        return None
    scheme, _, token = value.strip().partition(" ")
    if scheme.lower() != "bearer":
        return None
    return token.strip() or None


LENIENT_REFUSAL = (
    "this address serves only tokens issued for it, on the MCP endpoints; "
    "sign your request and use the standard address"
)


def _rpc_result(request_id: Any, result: Any) -> HttpResponse:
    return _json(200, {"jsonrpc": "2.0", "result": result, "id": request_id})


INTERNAL_ERROR = -32603
EVENT_STREAM = "text/event-stream"


def accepts_stream(request: HttpRequest) -> bool:
    """Whether the caller accepts a stream: its ``Accept`` includes ``text/event-stream``."""
    return EVENT_STREAM in (request.header("accept") or "").lower()


def sse(data: Any, event: str | None = None) -> bytes:
    """One server-sent event carrying ``data`` as JSON."""
    head = f"event: {event}\n" if event else ""
    return f"{head}data: {json.dumps(data)}\n\n".encode()


Start = Callable[[StreamSink | None], Awaitable[ServedUse]]


async def _streamed(
    start: Start,
    binding: str,
    refuse: Callable[[Exception], HttpResponse],
    message: Callable[[dict[str, Any]], bytes],
    final: Callable[[ServedUse], bytes],
    failed: Callable[[BaseException], bytes],
    heartbeat: float | None = None,
) -> HttpResponse:
    """
    Serve a call as a stream (§7.8): ``start`` serves it with a sink; a refusal
    before the call is accepted is answered whole (``refuse``); once accepted, the
    response is ``text/event-stream``: each forwarded ``message``, then the
    ``final`` message, sent after the use is committed; an SSE comment every
    ``heartbeat`` idle seconds keeps a proxy in front from closing a silent stream.
    """
    sink = StreamSink(binding)
    task = asyncio.ensure_future(start(sink))
    started = asyncio.ensure_future(sink.started.wait())
    try:
        await asyncio.wait({task, started}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        started.cancel()
    if not sink.started.is_set():
        try:
            task.result()
        except (SignedRequestError, ServeError, ValueError) as e:
            return refuse(e)
        raise RuntimeError("a served call returned before it was accepted")

    async def events() -> AsyncGenerator[bytes]:
        frames = relay(task, sink, heartbeat=heartbeat)
        try:
            async for kind, value in frames:
                if kind == "heartbeat":
                    yield b": keep-alive\n\n"
                elif kind == "message":
                    yield message(value)
                elif kind == "final":
                    yield final(value)
                else:
                    logger.error(f"A streamed call failed: {value}")
                    yield failed(value)
        finally:
            # Closed early (the caller went away): the use is interrupted and committed.
            await frames.aclose()

    headers = {"content-type": EVENT_STREAM, "cache-control": "no-cache"}
    return HttpResponse(200, b"", headers, stream=events())


def _http_status(code: int) -> int:
    if code == INVALID_SIGNED_REQUEST:
        return 401
    if code == VALIDATION_UNAVAILABLE:
        return 503
    return 403


def _without_atp_keys(meta: Any) -> dict[str, Any]:
    return {k: v for k, v in (meta or {}).items() if k not in _ATP_META_KEYS}


def _digest_bound(signed: SignedEnvelopes) -> bool:
    """True when the invocation's ``args`` bind a body by digest (§7.5)."""
    try:
        return set(decode_invocation(signed.invocation).args) == {"digest"}
    except UCANError:
        return False  # the verifier reports the malformed invocation


@runtime_checkable
class Mount(Protocol):
    """
    Endpoints mounted on a ``ConstructApp`` at a path of their own (see the module
    docstring, "Mounts").

    ``handle`` answers a request at the mount's path or below it; ``path`` is the
    request's path relative to the app's base path (``/status/x`` for a mount at
    ``/status``). Optionally a mount has

    * ``base_path`` (``str``): the path it is reached under when the app itself has
      none (served behind a proxy that keeps a path prefix), and
    * ``async settle()``: wait for the work one of its requests started that must end
      before the process serving it may be suspended (``ConstructApp.settle``).
    """

    async def handle(self, request: HttpRequest, path: str) -> HttpResponse: ...


class ConstructApp:
    """
    The stateless request handler of a Construct.

    Args:
        construct: The runtime.
        challenge_policy: Optional policy that may bar registered challengers (§12.2).
        base_path: The path under which the Construct is served (``/<construct-id>``
            when Constructs share a hostname); the endpoints are below it.
        mounts: Further endpoints at paths of their own below the base path
            (``{"/status": mount}``, see ``Mount``); none by default.
    """

    def __init__(
        self,
        construct: Construct,
        *,
        challenge_policy: ChallengePolicy | None = None,
        base_path: str = "",
        mounts: Mapping[str, Mount] | None = None,
    ):
        self.construct = construct
        self.challenge_policy = challenge_policy
        self.base_path = base_path
        self._challenges: ChallengeHandler | None = None
        self.mounts: dict[str, Mount] = {}
        for path, mount in (mounts or {}).items():
            if not path.startswith("/") or path.rstrip("/") != path or path == "/":
                raise ValueError(f"a mount's path is /name (no trailing slash), got {path!r}")
            if path == MCP_PATH or path.startswith(MCP_PATH + "/"):
                raise ValueError(f"{path}: the MCP endpoints are below {MCP_PATH}")
            self.mounts[path] = mount

    def mount_for(self, path: str) -> tuple[str, Mount] | None:
        """The mount that answers ``path`` (relative to the base path), if any."""
        for prefix, mount in self.mounts.items():
            if path == prefix or path.startswith(prefix + "/"):
                return prefix, mount
        return None

    async def settle(self) -> None:
        """
        Wait for the work a request started that must end before the process serving
        it may be suspended (a server that suspends its process between requests calls
        it after each answer): every mount's ``settle``, when it has one.
        """
        for mount in self.mounts.values():
            settle = getattr(mount, "settle", None)
            if settle is not None:
                await settle()

    @property
    def heartbeat(self) -> float | None:
        """Idle seconds before a streamed response sends a keep-alive comment."""
        return self.construct.settings.stream_heartbeat_seconds or None

    @property
    def challenges(self) -> ChallengeHandler:
        if self._challenges is None:
            self._challenges = ChallengeHandler(
                self.construct.proofs,
                self.construct.client,
                policy=self.challenge_policy,
                verifier=self.construct.verifier,
            )
        return self._challenges

    async def handle_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """A scheduled event (see ``Construct.handle_event``)."""
        return await self.construct.handle_event(event)

    def _below(self, path: str, base_path: str | None) -> str:
        """``path`` relative to the base path, as sent (trailing slash kept)."""
        base = (self.base_path if base_path is None else base_path).rstrip("/")
        path = path or "/"
        if base and (path == base or path.startswith(base + "/")):
            path = path[len(base) :]
        return path or "/"

    def endpoint(self, path: str, base_path: str | None = None) -> str:
        """``path`` relative to the base path (``/`` for the base path itself)."""
        base = (self.base_path if base_path is None else base_path).rstrip("/")
        path = path or "/"
        if base and (path == base or path.startswith(base + "/")):
            path = path[len(base) :]
        return path.rstrip("/") or "/"

    async def handle(self, request: HttpRequest, *, base_path: str | None = None) -> HttpResponse:
        """Answer one inbound call (``base_path`` overrides the app's)."""
        base = self.base_path if base_path is None else base_path
        for prefix, mount in self.mounts.items():
            # A mount served behind a proxy that keeps a path names it (``base_path``).
            below = self._below(request.path, base or getattr(mount, "base_path", "") or "")
            if below == prefix or below.startswith(prefix + "/"):
                return await mount.handle(request, below)
        if request.method.upper() != "POST":
            return _json(405, {"error": {"code": INVALID_REQUEST, "message": "POST only"}})
        lenient = self.construct.settings.is_lenient(request.hostname)
        path = self.endpoint(request.path, base_path)
        if path == MCP_PATH or path.startswith(MCP_PATH + "/"):
            route = self.construct.route_for(path[len(MCP_PATH) :])
            if route is None:
                return _json(404, {"error": {"code": INVALID_REQUEST, "message": "no such server"}})
            return await self._server(route, request, lenient)
        if lenient:
            return _json(403, {"error": {"code": DENIED, "message": LENIENT_REFUSAL}})
        try:
            signed = from_http_headers(request.headers)
        except SignedRequestError as e:
            return _json(401, {"error": {"code": e.code, "message": str(e)}})
        if signed is not None:
            return await self._serve_http(request, signed)
        try:
            message = parse_json(request.body)
        except ValueError, UnicodeDecodeError:
            return _rpc_error(None, PARSE_ERROR, "Parse error")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _json(
                401,
                {"error": {"code": INVALID_SIGNED_REQUEST, "message": "unsigned request (§7.5)"}},
            )
        method = message.get("method")
        if method == CHALLENGE_METHOD:
            answer = await self.challenges.handle(message)
            return _json(200, answer) if answer is not None else HttpResponse(204)
        if method in ("message/send", "message/stream"):
            return await self._serve_a2a(message, stream=method == "message/stream")
        if isinstance(method, str) and method.startswith("tools/"):
            return _rpc_error(
                message.get("id"),
                METHOD_NOT_FOUND,
                "each attached server has its own MCP endpoint, /mcp<cmd> (§4.3)",
            )
        return _rpc_error(message.get("id"), METHOD_NOT_FOUND, "Method not found")

    # -- HTTP --------------------------------------------------------------

    async def _serve_http(self, request: HttpRequest, signed: SignedEnvelopes) -> HttpResponse:
        content_type = request.header("content-type")
        received = http_request_part(
            request.method.upper(),
            request.path or "/",
            {"content-type": content_type} if content_type else {},
            request.body,
        )
        args: dict[str, Any] | None = None
        body: bytes | None = None
        if _digest_bound(signed):
            body = request.body
        else:
            try:
                args = parse_json(request.body) if request.body else {}
            except ValueError, UnicodeDecodeError:
                args = None
            if not isinstance(args, dict):
                return _json(400, {"error": {"code": INVALID_PARAMS, "message": "a JSON object"}})

        def start(sink: StreamSink | None) -> Awaitable[ServedUse]:
            return self.construct.serve(
                signed,
                received=received,
                args=args,
                body=body,
                content_type=content_type,
                sink=sink,
            )

        def refuse(e: Exception) -> HttpResponse:
            code = getattr(e, "code", INVALID_PARAMS)
            # A refusal that may be tried again (busy, a Proof not replicated) says so.
            status = 503 if getattr(e, "http_status", None) == 503 else _http_status(code)
            return _json(status, {"error": {"code": code, "message": str(e)}})

        def answer(used: ServedUse) -> dict[str, Any]:
            return {"atp_metadata": used.context, "outcome": used.outcome}

        if accepts_stream(request):
            return await _streamed(
                start,
                "http",
                refuse,
                lambda m: sse(m, "message"),
                lambda used: sse(answer(used), "result"),
                lambda e: sse({"error": {"code": INTERNAL_ERROR, "message": str(e)}}, "error"),
                self.heartbeat,
            )
        try:
            used = await start(None)
        except (SignedRequestError, ServeError) as e:
            return refuse(e)
        return _json(200, answer(used))

    # -- MCP ---------------------------------------------------------------

    async def _server(self, route: Route, request: HttpRequest, lenient: bool) -> HttpResponse:
        """One attached server's MCP endpoint."""
        try:
            message = parse_json(request.body)
        except ValueError, UnicodeDecodeError:
            return _rpc_error(None, PARSE_ERROR, "Parse error")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _rpc_error(None, INVALID_REQUEST, "a JSON-RPC 2.0 request", 400)
        method = message.get("method")
        request_id = message.get("id")
        if method == "initialize":
            return self._initialize_mcp(message, route)
        if method == "ping":
            return _rpc_result(request_id, {})
        if isinstance(method, str) and method.startswith("notifications/") and "id" not in message:
            return HttpResponse(202)
        if method not in ("tools/list", "tools/call"):
            return _rpc_error(request_id, METHOD_NOT_FOUND, "Method not found")
        params = message.get("params", {})
        if not isinstance(params, dict):
            return _rpc_error(request_id, INVALID_PARAMS, "params must be an object")
        token = _bearer(request)
        if lenient and token is None:
            return _rpc_error(request_id, DENIED, LENIENT_REFUSAL, 403)
        if method == "tools/list":
            return await self._list_mcp(route, request_id, params, token, lenient)
        return await self._serve_mcp(
            route, request_id, params, token, lenient, accepts_stream(request)
        )

    async def _serve_mcp(
        self,
        route: Route,
        request_id: Any,
        params: dict[str, Any],
        token: str | None,
        lenient: bool,
        stream: bool = False,
    ) -> HttpResponse:
        received_params = {k: v for k, v in params.items() if k != "_meta"}
        rest = _without_atp_keys(params.get("_meta"))
        if rest:
            received_params["_meta"] = rest
        if not isinstance(params.get("name"), str) or not params["name"]:
            return _rpc_error(request_id, INVALID_PARAMS, "tools/call names a tool")
        if not isinstance(params.get("arguments", {}), dict | None):
            return _rpc_error(request_id, INVALID_PARAMS, "arguments must be an object")
        received = mcp_tools_call_part(received_params)
        progress_token = rest.get("progressToken")
        start: Start
        refuse: Callable[[Exception], HttpResponse]
        if token is not None:
            bearer = token

            def start(sink: StreamSink | None) -> Awaitable[ServedUse]:
                return self.construct.serve_token(
                    bearer,
                    route,
                    params,
                    received=received,
                    lenient=lenient,
                    sink=sink,
                    progress_token=progress_token,
                )

            def refuse(e: Exception) -> HttpResponse:
                if isinstance(e, ServeError):
                    return _token_refusal(request_id, e)
                return _rpc_error(request_id, INVALID_PARAMS, str(e))

        else:
            try:
                signed, args = from_mcp_tools_call(params)
            except SignedRequestError as e:
                return _rpc_error(request_id, e.code, str(e))
            if signed is None:
                return _rpc_error(
                    request_id,
                    INVALID_SIGNED_REQUEST,
                    "unsigned request (§7.5): sign it, or present a token",
                )
            envelopes = signed

            def start(sink: StreamSink | None) -> Awaitable[ServedUse]:
                return self.construct.serve(
                    envelopes,
                    received=received,
                    args=args,
                    route=route,
                    sink=sink,
                    progress_token=progress_token,
                )

            def refuse(e: Exception) -> HttpResponse:
                return _rpc_error(request_id, getattr(e, "code", INVALID_PARAMS), str(e))

        if stream:
            return await _streamed(
                start,
                "mcp",
                refuse,
                lambda m: sse(m, "message"),
                lambda used: sse(
                    {"jsonrpc": "2.0", "id": request_id, "result": self._tool_result(used)},
                    "message",
                ),
                lambda e: sse(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": INTERNAL_ERROR, "message": str(e)},
                    },
                    "message",
                ),
                self.heartbeat,
            )
        try:
            used = await start(None)
        except (SignedRequestError, ServeError) as e:
            return refuse(e)
        return _rpc_result(request_id, self._tool_result(used))

    @staticmethod
    def _initialize_mcp(message: dict[str, Any], route: Route) -> HttpResponse:
        params = message.get("params")
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        return _rpc_result(
            message.get("id"),
            {
                "protocolVersion": requested
                if isinstance(requested, str)
                else MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": f"atp-construct{route.cmd}", "version": "0.3"},
            },
        )

    async def _list_mcp(
        self,
        route: Route,
        request_id: Any,
        params: dict[str, Any],
        token: str | None,
        lenient: bool,
    ) -> HttpResponse:
        if token is not None:
            try:
                tools = await self.construct.tools(route, token=token, lenient=lenient)
            except ServeError as e:
                return _token_refusal(request_id, e)
            return _rpc_result(request_id, {"tools": tools})
        meta = params.get("_meta")
        proofs = meta.get(META_PROOFS_KEY) if isinstance(meta, dict) else None
        if isinstance(proofs, str):
            proofs = [p for p in proofs.split(",") if p]
        if not isinstance(proofs, list) or not all(isinstance(p, str) for p in proofs):
            proofs = []
        tools = await self.construct.tools(route, proofs=proofs)
        return _rpc_result(request_id, {"tools": tools})

    @staticmethod
    def _tool_result(used: ServedUse) -> dict[str, Any]:
        response = (used.outcome.get("result") or {}).get("response")
        if isinstance(response, dict) and isinstance(response.get("content"), list):
            result = {k: v for k, v in response.items() if k != "_meta"}
        else:
            result = {"content": [{"type": "text", "text": json.dumps(response)}]}
            if isinstance(response, dict):
                result["structuredContent"] = response
        if used.outcome.get("status") == "error":
            result["isError"] = True
        result["_meta"] = {
            "_atp_task_id": used.task_id,
            RESPONSE_META_KEY: {"atp_metadata": used.context, "outcome": used.outcome},
        }
        return result

    # -- A2A ---------------------------------------------------------------

    async def _serve_a2a(self, message: dict[str, Any], *, stream: bool = False) -> HttpResponse:
        request_id = message.get("id")
        params = message.get("params")
        a2a = params.get("message") if isinstance(params, dict) else None
        if not isinstance(a2a, dict):
            return _rpc_error(request_id, INVALID_PARAMS, "params.message must be an object")
        try:
            signed = from_meta(a2a.get("metadata"))
        except SignedRequestError as e:
            return _rpc_error(request_id, e.code, str(e))
        if signed is None:
            return _rpc_error(request_id, INVALID_SIGNED_REQUEST, "unsigned request (§7.5)")
        received = {k: v for k, v in a2a.items() if k != "metadata"}
        rest = _without_atp_keys(a2a.get("metadata"))
        if rest:
            received["metadata"] = rest
        args: dict[str, Any] | None = None
        body: bytes | None = None
        if _digest_bound(signed):
            body = canonical_json(received).encode("utf-8")
        else:
            data = [
                p.get("data")
                for p in received.get("parts") or []
                if isinstance(p, dict) and p.get("kind") == "data"
            ]
            args = data[0] if data and isinstance(data[0], dict) else {}
        try:
            part = a2a_message_part(received)
        except ValueError as e:  # a malformed A2A message
            return _rpc_error(request_id, INVALID_PARAMS, str(e))

        def start(sink: StreamSink | None) -> Awaitable[ServedUse]:
            return self.construct.serve(signed, received=part, args=args, body=body, sink=sink)

        def refuse(e: Exception) -> HttpResponse:
            return _rpc_error(request_id, getattr(e, "code", INVALID_PARAMS), str(e))

        def event(result: Any) -> bytes:
            return sse({"jsonrpc": "2.0", "id": request_id, "result": result})

        if stream:
            return await _streamed(
                start,
                "a2a",
                refuse,
                event,
                lambda used: event(self._a2a_reply(used, a2a)),
                lambda e: sse(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": INTERNAL_ERROR, "message": str(e)},
                    }
                ),
                self.heartbeat,
            )
        try:
            used = await start(None)
        except (SignedRequestError, ServeError, ValueError) as e:
            return refuse(e)
        return _rpc_result(request_id, self._a2a_reply(used, a2a))

    @staticmethod
    def _a2a_reply(used: ServedUse, a2a: dict[str, Any]) -> dict[str, Any]:
        """The A2A reply message: the response as a part, the response context."""
        response = (used.outcome.get("result") or {}).get("response")
        part = (
            {"kind": "data", "data": response}
            if isinstance(response, dict)
            else {"kind": "text", "text": json.dumps(response)}
        )
        reply: dict[str, Any] = {
            "kind": "message",
            "role": "agent",
            "messageId": str(uuid.uuid4()),
            "parts": [part],
            "metadata": {
                RESPONSE_META_KEY: {"atp_metadata": used.context, "outcome": used.outcome}
            },
        }
        if "contextId" in a2a:
            reply["contextId"] = a2a["contextId"]
        return reply


class HttpApp(Protocol):
    """What ``asgi`` serves: ``ConstructApp``, or any other handler of ``HttpRequest``."""

    async def handle(self, request: HttpRequest) -> HttpResponse: ...


def asgi(app: HttpApp) -> Any:
    """An ASGI 3 application serving ``app`` (run it under any ASGI server)."""

    async def application(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        body = b""
        while True:
            event = await receive()
            body += event.get("body", b"")
            if not event.get("more_body"):
                break
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        query = scope.get("query_string", b"").decode("latin-1")
        response = await app.handle(
            HttpRequest(scope["method"], scope["path"], headers, body, query=query)
        )
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [(k.encode(), v.encode()) for k, v in response.headers.items()],
            }
        )
        if response.stream is None:
            await send({"type": "http.response.body", "body": response.body})
            return
        await _send_stream(response.stream, receive, send)

    return application


async def _send_stream(stream: AsyncGenerator[bytes], receive: Any, send: Any) -> None:
    """
    Send a streamed response chunk by chunk. When the client disconnects, the stream
    is closed: the call is interrupted, and its Task committed with what was received.
    """

    async def disconnected() -> None:
        while (await receive())["type"] != "http.disconnect":
            pass

    watch = asyncio.ensure_future(disconnected())
    try:
        while True:
            chunk = asyncio.ensure_future(stream.__anext__())
            done, _ = await asyncio.wait({chunk, watch}, return_when=asyncio.FIRST_COMPLETED)
            if chunk not in done:
                chunk.cancel()
                await asyncio.gather(chunk, return_exceptions=True)
                await stream.aclose()
                return
            try:
                data = chunk.result()
            except StopAsyncIteration:
                break
            try:
                await send({"type": "http.response.body", "body": data, "more_body": True})
            except OSError:
                await stream.aclose()
                return
        await send({"type": "http.response.body", "body": b""})
    finally:
        watch.cancel()


__all__ = ["ConstructApp", "HttpApp", "Mount", "asgi"]
