"""
Forwarding a served call — spec v0.3 §4.3

A Construct serves each capability it grants by forwarding the call:

- **proxy** — to a service that is not ATP-compliant, with credentials the Construct
  holds for the operator (``HttpProxy`` for a plain HTTP service, ``McpProxy`` for
  an MCP server);
- **link** — to an ATP-compliant Toolbox or Agent (``Link``) over HTTP, MCP, or
  A2A, with a request the Construct signs in that transport's binding (§7.5); the
  downstream Task is verified (§8.2) and listed as a dependency of the use Task.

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
from atp.core.proof import build_request_context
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
    """What a forwarder needs: the verified request and the use Task ``use_task_id``."""

    construct: "Construct"
    invocation: Invocation
    args: dict[str, Any]
    use_task_id: str
    body: bytes | None = None
    content_type: str | None = None

    @property
    def cmd(self) -> str:
        return self.invocation.cmd


@dataclass
class Forwarded:
    """The result of forwarding: the response returned to the caller, and any dependency."""

    response: Any
    status: str = "success"
    error: dict[str, str] | None = None
    dependencies: list[Dependency] = field(default_factory=list)


class Forwarder(Protocol):
    async def forward(self, ctx: ForwardContext) -> Forwarded: ...


def credential_headers(ctx: ForwardContext, secret: str | None) -> dict[str, str]:
    """Headers carrying the held credential named ``secret`` (none when ``None``)."""
    if secret is None:
        return {}
    value = ctx.construct.secrets.get(secret)
    try:
        parsed = json.loads(value)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return {str(k): str(v) for k, v in parsed.items()}
    return {"Authorization": f"Bearer {value}"}


def tool_name(cmd: str) -> str:
    """
    The MCP tool name of a command: its segments joined with ``.``
    (``/crm/contacts/read`` → ``crm.contacts.read``), since MCP tool names do not
    take ``/``.
    """
    return cmd.strip("/").replace("/", ".") or "root"


def _body(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return response.text


def _upstream_error(response: httpx.Response) -> dict[str, str]:
    return {"code": f"upstream_{response.status_code}", "message": response.reason_phrase}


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
    """Proxy to an MCP server: ``tools/call`` of ``tool`` with the ``args`` as arguments."""

    url: str
    tool: str
    secret: str | None = None
    timeout: float = 30.0

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        request = {
            "jsonrpc": "2.0",
            "id": ctx.use_task_id,
            "method": "tools/call",
            "params": {"name": self.tool, "arguments": ctx.args},
        }
        headers = {
            **credential_headers(ctx, self.secret),
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
        }
        async with ctx.construct.http(self.url, self.timeout) as http:
            response = await http.post(self.url, json=request, headers=headers)
        if not response.is_success:
            return Forwarded(_body(response), "error", _upstream_error(response))
        body = _body(response)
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


def _mcp_response_context(body: Any) -> dict[str, Any] | None:
    """
    The response context (§7.3) of an MCP ``CallToolResult``: ``atp_metadata`` and
    ``outcome`` in its ``_meta`` (``_atp_task_id``, §7.4, names the Task).
    """
    result = body.get("result") if isinstance(body, dict) else None
    meta = result.get("_meta") if isinstance(result, dict) else None
    if not isinstance(meta, dict) or not isinstance(meta.get("atp_metadata"), dict):
        return None
    context = {"atp_metadata": meta["atp_metadata"], "outcome": meta.get("outcome")}
    task_id = meta.get("_atp_task_id")
    if task_id is not None and task_id != meta["atp_metadata"].get("responder_task_id"):
        return None
    return context


def _a2a_response_context(body: Any) -> dict[str, Any] | None:
    """The response context (§7.3) in the ``metadata`` of an A2A reply (message or task)."""
    result = body.get("result") if isinstance(body, dict) else None
    meta = result.get("metadata") if isinstance(result, dict) else None
    if not isinstance(meta, dict) or not isinstance(meta.get("atp_metadata"), dict):
        return None
    return {"atp_metadata": meta["atp_metadata"], "outcome": meta.get("outcome")}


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
    ``mcp``   ``tools/call`` of ``tool`` (default: ``tool_name(cmd)``) with the
              ``args`` as ``arguments``; the invocation and ``atp_metadata`` in
              ``params._meta``, its ``args`` the ``arguments``
    ``a2a``   ``message/send`` of a message whose first part is the ``args`` as
              data; the invocation and ``atp_metadata`` in the message
              ``metadata``, its ``args`` that data part
    ========  ================================================================

    The response context (§7.3) — the response body; the ``_meta`` of the MCP
    ``CallToolResult``; the ``metadata`` of the A2A reply — is verified against the
    committed Proof Sketch (§8.2), and the downstream Task is listed as a dependency
    of the use Task with its integrity evaluation.
    """

    url: str
    did: str
    timeout: float = 30.0
    transport: str = "http"
    tool: str | None = None

    def __post_init__(self) -> None:
        if self.transport not in LINK_TRANSPORTS:
            raise ValueError(f"a Link's transport is one of {LINK_TRANSPORTS}: {self.transport!r}")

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
                "name": self.tool or tool_name(ctx.cmd),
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
        if self.transport == "mcp":
            return result, _mcp_response_context(body), None
        return result, _a2a_response_context(body), None

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        construct = ctx.construct
        content, headers = self._request(ctx)
        async with construct.http(self.url, self.timeout) as http:
            response = await http.post(self.url, content=content, headers=headers)
        if not response.is_success:
            return Forwarded(_body(response), "error", _upstream_error(response))
        received, context, error = self._received(_body(response))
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
    "tool_name",
]
