"""
Proxying an HTTP API that an OpenAPI 3.x document describes — spec v0.3 §4.3

``OpenApiProxy`` serves a whole HTTP API as a set of tools, as ``McpProxy`` does an
MCP server (see ``atp.construct.forward``). The document — a URL or a file path,
JSON, or YAML when PyYAML is installed — is read when first needed and kept for the
listing TTL (``Settings.listing_ttl_seconds``). Each operation is a tool:

=================  ==============================================================
name               the ``operationId``, at the command path ``command_path(id)``
                   below the route's command (``listPets`` → ``<cmd>/list~pets``)
description        the operation's ``summary`` and ``description``
inputSchema        an object with one property per path, query, and header
                   parameter (its ``schema`` and ``description``), and ``body``
                   for a JSON request body; path parameters and required ones are
                   ``required``; local references (``$ref``) are resolved
=================  ==============================================================

A call is forwarded as the operation's HTTP request to the base URL (``url``, or the
document's first ``servers`` entry): path parameters substituted, query and header
parameters sent as given (a value that is not a string as JSON, a list as repeated
query parameters), ``body`` as the JSON request body, with the held credential
``secret`` as ``HttpProxy`` sends it. An argument the operation does not take, or a
missing path parameter, fails the call.

An operation is skipped, with a logged warning, when it has no ``operationId``, its
``operationId`` has no command, two of its parameters share a name (or one is named
``body`` beside a request body), or it requires a request body that is not JSON.
Cookie parameters, and the header parameters ``Accept``, ``Content-Type``, and
``Authorization`` (which OpenAPI ignores), are not taken.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urljoin, urlsplit

from atp.construct.forward import (
    ForwardContext,
    Forwarded,
    _body,
    _held_headers,
    _names_tool,
    _upstream_error,
    command_path,
    path_tool,
)

if TYPE_CHECKING:
    from atp.construct.runtime import Construct

logger = logging.getLogger(__name__)

METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")
_IGNORED_HEADERS = {"accept", "content-type", "authorization"}
BODY = "body"


@dataclass(frozen=True)
class Operation:
    """An operation of the document, as a tool."""

    operation_id: str
    method: str
    path: str
    parameters: tuple[tuple[str, str], ...]  # (name, in)
    has_body: bool
    tool: dict[str, Any] = field(compare=False, hash=False)


def _pointer(document: dict[str, Any], ref: str) -> Any:
    node: Any = document
    for token in ref[2:].split("/") if ref != "#" else []:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise ValueError(f"unresolved $ref {ref!r}")
    return node


def resolve(document: dict[str, Any], node: Any, seen: tuple[str, ...] = ()) -> Any:
    """
    ``node`` with every local ``$ref`` (``#/…``) replaced by what it names (its sibling
    members kept); a recursive or non-local reference becomes ``{}`` (any value).
    """
    if isinstance(node, list):
        return [resolve(document, v, seen) for v in node]
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if isinstance(ref, str):
        rest = {k: resolve(document, v, seen) for k, v in node.items() if k != "$ref"}
        if not ref.startswith("#") or ref in seen:
            return rest
        target = resolve(document, _pointer(document, ref), (*seen, ref))
        return {**target, **rest} if isinstance(target, dict) else target
    return {k: resolve(document, v, seen) for k, v in node.items()}


def _json_media(content: Any) -> dict[str, Any] | None:
    """The JSON media type object of a ``content`` map, if any."""
    if not isinstance(content, dict):
        return None
    for media, value in content.items():
        kind = media.split(";")[0].strip().lower()
        if kind == "application/json" or (
            kind.startswith("application/") and kind.endswith("+json")
        ):
            return dict(value) if isinstance(value, dict) else {}
    return None


def _described(schema: Any, description: Any) -> dict[str, Any]:
    described: dict[str, Any] = dict(schema) if isinstance(schema, dict) else {}
    if isinstance(description, str) and description and "description" not in described:
        described["description"] = description
    return described


def _operation(path: str, method: str, item: dict[str, Any], op: dict[str, Any]) -> Operation:
    """One operation as a tool; raises ``ValueError`` (the reason) when it is skipped."""
    operation_id = op.get("operationId")
    if not isinstance(operation_id, str) or not operation_id:
        raise ValueError("no operationId")
    command_path(operation_id)  # raises when it has no command
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for parameter in [*(item.get("parameters") or []), *(op.get("parameters") or [])]:
        if isinstance(parameter, dict) and isinstance(parameter.get("name"), str):
            merged[(parameter["name"], str(parameter.get("in")))] = parameter
    properties: dict[str, Any] = {}
    required: list[str] = []
    taken: list[tuple[str, str]] = []
    for (name, where), parameter in merged.items():
        if where == "cookie" or (where == "header" and name.lower() in _IGNORED_HEADERS):
            continue
        if where not in ("path", "query", "header"):
            raise ValueError(f"parameter {name!r} is in {where!r}")
        if name in properties:
            raise ValueError(f"two parameters are named {name!r}")
        value = parameter.get("schema")
        if value is None:
            value = (_json_media(parameter.get("content")) or {}).get("schema")
        properties[name] = _described(value, parameter.get("description"))
        if where == "path" or parameter.get("required") is True:
            required.append(name)
        taken.append((name, where))
    body = op.get("requestBody")
    has_body = False
    if isinstance(body, dict):
        media = _json_media(body.get("content"))
        if media is not None:
            if BODY in properties:
                raise ValueError(f"a parameter is named {BODY!r} beside the request body")
            properties[BODY] = _described(media.get("schema"), body.get("description"))
            if body.get("required") is True:
                required.append(BODY)
            has_body = True
        elif body.get("required") is True:
            raise ValueError("it requires a request body that is not JSON")
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    text = [t for t in (op.get("summary"), op.get("description")) if isinstance(t, str) and t]
    tool: dict[str, Any] = {"name": operation_id, "inputSchema": schema}
    if text:
        tool["description"] = "\n\n".join(text)
    return Operation(operation_id, method, path, tuple(taken), has_body, tool)


def operations(document: dict[str, Any]) -> dict[str, Operation]:
    """The document's operations that are tools, by ``operationId``."""
    if not isinstance(document, dict) or not str(document.get("openapi", "")).startswith("3."):
        raise ValueError("not an OpenAPI 3.x document")
    resolved = resolve(document, {k: v for k, v in document.items() if k != "components"})
    found: dict[str, Operation] = {}
    for path, item in (resolved.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            try:
                operation = _operation(path, method, item, op)
            except ValueError as e:
                logger.warning(f"OpenAPI operation {method.upper()} {path} is not served: {e}")
                continue
            if operation.operation_id in found:
                logger.warning(
                    f"OpenAPI operation {method.upper()} {path} is not served: "
                    f"operationId {operation.operation_id!r} is taken"
                )
                continue
            found[operation.operation_id] = operation
    return found


def _parse(text: str, where: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        import yaml  # type: ignore
    except ImportError:
        raise ValueError(f"{where}: not JSON (install PyYAML to read YAML)") from None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f"{where}: {e}") from None


def _is_url(value: str) -> bool:
    return urlsplit(value).scheme in ("http", "https")


def _same_origin(a: str, b: str) -> bool:
    x, y = urlsplit(a), urlsplit(b)
    return (x.scheme, x.hostname, x.port) == (y.scheme, y.hostname, y.port)


def _query_value(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value)


@dataclass(frozen=True)
class OpenApiProxy:
    """
    Proxy to an HTTP API described by the OpenAPI 3.x document ``openapi`` (a URL or
    a file path): each operation a tool (see the module docstring).

    ``url`` is the base URL (default: the document's first server, relative to the
    document's URL); ``secret`` the held credential, also sent to fetch the
    document when it shares the origin of ``url``.
    """

    openapi: str
    url: str | None = None
    secret: str | None = None
    timeout: float = 30.0

    def serves(self, path: str) -> bool:
        """Whether a call ``path`` below the route's command names a tool."""
        return _names_tool(path)

    async def _document(self, construct: "Construct") -> dict[str, Any]:
        if _is_url(self.openapi):
            headers = {"accept": "application/json, application/yaml;q=0.9, */*;q=0.1"}
            if self.url is not None and _same_origin(self.url, self.openapi):
                headers.update(_held_headers(construct, self.secret))
            async with construct.http(self.openapi, self.timeout) as http:
                response = await http.get(self.openapi, headers=headers)
            if not response.is_success:
                raise ValueError(f"{self.openapi}: HTTP {response.status_code}")
            text = response.text
        else:
            try:
                text = Path(self.openapi).read_text(encoding="utf-8")
            except OSError as e:
                raise ValueError(f"{self.openapi}: {e.strerror or e}") from None
        document = _parse(text, self.openapi)
        if not isinstance(document, dict):
            raise ValueError(f"{self.openapi}: not an OpenAPI 3.x document")
        return document

    async def _load(self, construct: "Construct") -> tuple[str, dict[str, Operation]]:
        document = await self._document(construct)
        found = operations(document)
        if self.url is not None:
            return self.url, found
        servers = document.get("servers") or []
        server = servers[0] if servers and isinstance(servers[0], dict) else {}
        base: str = server["url"] if isinstance(server.get("url"), str) else "/"
        for name, variable in (server.get("variables") or {}).items():
            if isinstance(variable, dict) and "default" in variable:
                base = base.replace(f"{{{name}}}", str(variable["default"]))
        if not _is_url(base):
            if not _is_url(self.openapi):
                raise ValueError(f"{self.openapi}: no absolute server URL; configure url")
            base = urljoin(self.openapi, base)
        return base, found

    async def loaded(self, construct: "Construct") -> tuple[str, dict[str, Operation]]:
        """The base URL and the operations, read once per listing TTL."""
        result: tuple[str, dict[str, Operation]] = await construct.cached(
            ("openapi", self), lambda: self._load(construct)
        )
        return result

    async def list_tools(self, construct: "Construct") -> list[dict[str, Any]]:
        """The operations as MCP tools, named by ``operationId``."""
        _, found = await self.loaded(construct)
        return [op.tool for op in found.values()]

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        base, found = await self.loaded(ctx.construct)
        operation_id = path_tool(ctx.path)
        operation = found.get(operation_id)
        if operation is None:
            raise ValueError(f"the API has no operation {operation_id!r}")
        args = dict(ctx.args)
        where = dict(operation.parameters)
        unknown = set(args) - set(where) - ({BODY} if operation.has_body else set())
        if unknown:
            raise ValueError(f"{operation_id} does not take {', '.join(sorted(unknown))}")
        path = operation.path
        params: dict[str, Any] = {}
        headers = _held_headers(ctx.construct, self.secret)
        for name, kind in operation.parameters:
            if name not in args:
                if kind == "path":
                    raise ValueError(f"{operation_id} needs the path parameter {name!r}")
                continue
            value = args[name]
            if kind == "path":
                path = path.replace(f"{{{name}}}", quote(_query_value(value), safe=""))
            elif kind == "query":
                params[name] = (
                    [_query_value(v) for v in value]
                    if isinstance(value, list)
                    else _query_value(value)
                )
            else:
                headers[name] = _query_value(value)
        content: bytes | None = None
        if operation.has_body and BODY in args:
            content = json.dumps(args[BODY]).encode()
            headers["content-type"] = "application/json"
        url = base.rstrip("/") + path
        async with ctx.construct.http(url, self.timeout) as http:
            response = await http.request(
                operation.method.upper(), url, params=params, headers=headers, content=content
            )
        if response.is_success:
            return Forwarded(_body(response))
        return Forwarded(_body(response), "error", _upstream_error(response))


__all__ = ["OpenApiProxy", "Operation", "operations", "resolve"]
