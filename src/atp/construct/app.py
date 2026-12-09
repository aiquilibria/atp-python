"""
The Construct's entry point — one handler for every inbound call (spec v0.3 §7.5, §12.2)

=====================================  ================================================
JSON-RPC ``atp.challenge``             the Challenge interface (§12.2), answered from
                                       the Construct's Proofs (``ChallengeHandler``)
HTTP, header ``ATP-Invocation``        a served call; ``args`` are the JSON body, or
                                       bind the body by digest
MCP ``tools/call``                     a served call; the signed request in
                                       ``params._meta["atp/invocation"]``, ``args`` the
                                       tool ``arguments``
MCP ``tools/list``                     the capabilities the caller's chain permits
                                       (``initialize`` and ``ping`` are answered too)
A2A ``message/send``                   a served call; the signed request in the
                                       message ``metadata["atp/invocation"]``, ``args``
                                       the first ``data`` part, or the canonical JSON
                                       of the message (without the signed request)
                                       by digest
=====================================  ================================================

A served call is answered with the response context of §7.3 —
``{"atp_metadata": {"responder_system_uri", "responder_task_id"[, "commit_pending"]},
"outcome": …}`` — at the top level of an HTTP response, under ``_meta["atp/response"]``
of an MCP ``CallToolResult`` (with ``_atp_task_id``, §7.4), or under
``metadata["atp/response"]`` of the A2A reply message (§7.5, response binding). Every other request is refused.

**One interface.** Every backend — a proxied MCP server (``McpProxy``), a proxied HTTP
API (``HttpProxy``, or ``OpenApiProxy`` for one an OpenAPI document describes), a
linked ATP Toolbox or Agent (``Link``) — reaches the agent the same way: as tools of
this MCP endpoint, listed by ``tools/list`` as its delegations permit, each called with
a signed ``tools/call`` that is recorded as a use. A delegation may be broad (``/crm``
over a whole attached server) or narrowed to some of its tools.

**Listing.** ``tools/list`` names one tool per command the delegation chains in
``params._meta["atp/proofs"]`` permit for their holder (``tool_name(cmd)``, with
``_meta["atp/cmd"]`` the command and ``_meta["atp/pol"]`` the chain's policies). For a
whole-server route the tools are its backend's own — the upstream MCP server's
``tools/list`` (all pages), or the operations of the OpenAPI document — with their
descriptions and ``inputSchema``, each at the command its name maps to
(``forward.command_path``); other routes are listed with the route's description and
``inputSchema`` ``{"type": "object"}``. A listing carries no invocation, is not a use,
and is not recorded (§7.5, capability listings); each chain is verified (§9.4 but the
policy step) and a chain that fails lists nothing, so a caller without valid chains is
listed no tools (``Construct.permitted``). A backend whose listing fails is listed as
if it listed nothing; the others are unaffected.
"""

import json
import logging
import uuid
from typing import Any

from atp.construct.forward import tool_name
from atp.construct.ports import HttpRequest, HttpResponse
from atp.construct.runtime import Construct, PermittedCapability, ServedUse, ServeError
from atp.core.challenge import CHALLENGE_METHOD, ChallengeHandler, ChallengePolicy
from atp.core.hashing import canonical_json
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


def _rpc_error(request_id: Any, code: int, message: str) -> HttpResponse:
    return _json(
        200, {"jsonrpc": "2.0", "error": {"code": code, "message": message}, "id": request_id}
    )


def _rpc_result(request_id: Any, result: Any) -> HttpResponse:
    return _json(200, {"jsonrpc": "2.0", "result": result, "id": request_id})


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


class ConstructApp:
    """
    The stateless request handler of a Construct.

    Args:
        construct: The runtime.
        challenge_policy: Optional policy that may bar registered challengers (§12.2).
    """

    def __init__(self, construct: Construct, *, challenge_policy: ChallengePolicy | None = None):
        self.construct = construct
        self.challenge_policy = challenge_policy
        self._challenges: ChallengeHandler | None = None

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

    async def handle(self, request: HttpRequest) -> HttpResponse:
        """Answer one inbound call."""
        if request.method.upper() != "POST":
            return _json(405, {"error": {"code": INVALID_REQUEST, "message": "POST only"}})
        try:
            signed = from_http_headers(request.headers)
        except SignedRequestError as e:
            return _json(401, {"error": {"code": e.code, "message": str(e)}})
        if signed is not None:
            return await self._serve_http(request, signed)
        try:
            message = json.loads(request.body)
        except (ValueError, UnicodeDecodeError):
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
        if method == "tools/call":
            return await self._serve_mcp(message)
        if method == "tools/list":
            return await self._list_mcp(message)
        if method == "initialize":
            return self._initialize_mcp(message)
        if method == "ping":
            return _rpc_result(message.get("id"), {})
        if isinstance(method, str) and method.startswith("notifications/") and "id" not in message:
            return HttpResponse(202)
        if method == "message/send":
            return await self._serve_a2a(message)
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
                args = json.loads(request.body) if request.body else {}
            except (ValueError, UnicodeDecodeError):
                args = None
            if not isinstance(args, dict):
                return _json(400, {"error": {"code": INVALID_PARAMS, "message": "a JSON object"}})
        try:
            used = await self.construct.serve(
                signed, received=received, args=args, body=body, content_type=content_type
            )
        except (SignedRequestError, ServeError) as e:
            return _json(_http_status(e.code), {"error": {"code": e.code, "message": str(e)}})
        return _json(200, {"atp_metadata": used.context, "outcome": used.outcome})

    # -- MCP ---------------------------------------------------------------

    async def _serve_mcp(self, message: dict[str, Any]) -> HttpResponse:
        request_id = message.get("id")
        params = message.get("params")
        if not isinstance(params, dict):
            return _rpc_error(request_id, INVALID_PARAMS, "params must be an object")
        try:
            signed = from_meta(params.get("_meta"))
        except SignedRequestError as e:
            return _rpc_error(request_id, e.code, str(e))
        if signed is None:
            return _rpc_error(request_id, INVALID_SIGNED_REQUEST, "unsigned request (§7.5)")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return _rpc_error(request_id, INVALID_PARAMS, "arguments must be an object")
        received_params = {k: v for k, v in params.items() if k != "_meta"}
        rest = _without_atp_keys(params.get("_meta"))
        if rest:
            received_params["_meta"] = rest
        try:
            used = await self.construct.serve(
                signed, received=mcp_tools_call_part(received_params), args=arguments
            )
        except (SignedRequestError, ServeError) as e:
            return _rpc_error(request_id, e.code, str(e))
        return _rpc_result(request_id, self._tool_result(used))

    @staticmethod
    def _initialize_mcp(message: dict[str, Any]) -> HttpResponse:
        params = message.get("params")
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        return _rpc_result(
            message.get("id"),
            {
                "protocolVersion": requested
                if isinstance(requested, str)
                else MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "atp-construct", "version": "0.3"},
            },
        )

    async def _list_mcp(self, message: dict[str, Any]) -> HttpResponse:
        request_id = message.get("id")
        params = message.get("params", {})
        if not isinstance(params, dict):
            return _rpc_error(request_id, INVALID_PARAMS, "params must be an object")
        meta = params.get("_meta")
        proofs = meta.get(META_PROOFS_KEY) if isinstance(meta, dict) else None
        if isinstance(proofs, str):
            proofs = [p for p in proofs.split(",") if p]
        if not isinstance(proofs, list) or not all(isinstance(p, str) for p in proofs):
            proofs = []
        permitted = await self.construct.permitted(proofs)
        return _rpc_result(request_id, {"tools": [self._tool(p) for p in permitted]})

    @staticmethod
    def _tool(permitted: PermittedCapability) -> dict[str, Any]:
        return {
            "name": tool_name(permitted.cmd),
            "description": permitted.description
            or permitted.route.description
            or f"The delegated capability {permitted.cmd} (ATP)",
            "inputSchema": permitted.input_schema or {"type": "object"},
            "_meta": {"atp/cmd": permitted.cmd, "atp/pol": permitted.pol},
        }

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

    async def _serve_a2a(self, message: dict[str, Any]) -> HttpResponse:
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
            used = await self.construct.serve(
                signed, received=a2a_message_part(received), args=args, body=body
            )
        except (SignedRequestError, ServeError) as e:
            return _rpc_error(request_id, e.code, str(e))
        except ValueError as e:  # a malformed A2A message
            return _rpc_error(request_id, INVALID_PARAMS, str(e))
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
        return _rpc_result(request_id, reply)


def asgi(app: ConstructApp) -> Any:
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
        response = await app.handle(HttpRequest(scope["method"], scope["path"], headers, body))
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [(k.encode(), v.encode()) for k, v in response.headers.items()],
            }
        )
        await send({"type": "http.response.body", "body": response.body})

    return application


__all__ = ["ConstructApp", "asgi"]
