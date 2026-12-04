"""
Forwarding a served call — spec v0.3 §4.3

A Construct serves each capability it grants by forwarding the call:

- **proxy** — to a service that is not ATP-compliant, with credentials the Construct
  holds for the operator (``HttpProxy`` for a plain HTTP service, ``McpProxy`` for
  an MCP server);
- **link** — to an ATP-compliant Toolbox or Agent (``Link``), with a request the
  Construct signs; the downstream Task is verified (§8.2) and listed as a
  dependency of the use Task.

A credential is the value of a secret: a JSON object of headers
(``{"Authorization": "Bearer …"}``) or a bare token, sent as
``Authorization: Bearer <token>``.
"""

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from atp.core.identity import did_from_system_uri, same_principal
from atp.core.models import Dependency, IntegrityAssessment
from atp.core.proof import build_request_context
from atp.core.signed_requests import SignedEnvelopes, body_digest, http_headers, invoke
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


@dataclass(frozen=True)
class Link:
    """
    Link to an ATP-compliant Toolbox or Agent at ``url`` (DID ``did``).

    The Construct sends the ``args`` as a JSON body with the request context of
    §7.2 (``caller_task_id`` is the use Task) and signs the request (§7.5) with
    ``args`` binding the body by digest. The response context (§7.3) is verified
    against the committed Proof Sketch (§8.2), and the downstream Task is listed as
    a dependency of the use Task with its integrity evaluation.
    """

    url: str
    did: str
    timeout: float = 30.0

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        construct = ctx.construct
        body = json.dumps(
            {
                **ctx.args,
                **build_request_context(ctx.use_task_id, requester_system_uri=construct.system_uri),
            }
        ).encode()
        signed = invoke(
            construct.signer,
            iss=construct.did,
            aud=self.did,
            cmd=ctx.cmd,
            args=body_digest(body),
            caller_task_id=ctx.use_task_id,
        )
        headers = {
            **http_headers(SignedEnvelopes.of(signed)),
            "content-type": "application/json",
        }
        async with construct.http(self.url, self.timeout) as http:
            response = await http.post(self.url, content=body, headers=headers)
        received = _body(response)
        if not response.is_success:
            return Forwarded(received, "error", _upstream_error(response))
        verified, message, dependency = await construct.client.verify_response_context(
            received if isinstance(received, dict) else {}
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
        return Forwarded(received, dependencies=deps)


__all__ = [
    "ForwardContext",
    "Forwarded",
    "Forwarder",
    "HttpProxy",
    "Link",
    "McpProxy",
    "credential_headers",
]
