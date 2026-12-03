"""
Content parts — spec v0.3 §5.6

ATP keeps its envelope — ``invocation {method, trigger, input}`` and
``outcome {result, status, error}`` — and carries standard content inside it. An
``input`` MAY contain a ``parts`` array; each part is an object with a ``type`` and
its ``data``, and the order of parts is part of the recorded object (it is hashed
with it).

===============================  ===================================================
``ucan/delegation``              base64url of a UCAN delegation envelope (DAG-CBOR)
``ucan/invocation``              base64url of a UCAN invocation envelope (DAG-CBOR)
``mcp/tools-call``               ``params`` of an MCP ``tools/call`` request
``a2a/message``                  an A2A ``Message`` object
``http/request``                 ``{method, url, headers, body_digest}`` (RFC 9110)
``oauth/authorization-details``  an ``authorization_details`` array (RFC 9396)
===============================  ===================================================

A receiver that does not understand a part type it needs to act on MUST reject the
request; ``validate_parts`` refuses unknown types unless told which ones to skip.
"""

import hashlib
from collections.abc import Iterable
from typing import Any

from atp.core.exceptions import ATPError
from atp.core.ucan import Delegation, Invocation, UCANError, decode_delegation, decode_invocation

UCAN_DELEGATION = "ucan/delegation"
UCAN_INVOCATION = "ucan/invocation"
MCP_TOOLS_CALL = "mcp/tools-call"
A2A_MESSAGE = "a2a/message"
HTTP_REQUEST = "http/request"
OAUTH_AUTHORIZATION_DETAILS = "oauth/authorization-details"

PART_TYPES = (
    UCAN_DELEGATION,
    UCAN_INVOCATION,
    MCP_TOOLS_CALL,
    A2A_MESSAGE,
    HTTP_REQUEST,
    OAUTH_AUTHORIZATION_DETAILS,
)


class PartError(ATPError, ValueError):
    """A content part is malformed, or of a type the receiver does not understand."""


def _part(type_: str, data: Any) -> dict[str, Any]:
    part = {"type": type_, "data": data}
    validate_part(part)
    return part


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def delegation_part(delegation: Delegation) -> dict[str, Any]:
    """A ``ucan/delegation`` part."""
    return _part(UCAN_DELEGATION, delegation.to_base64url())


def invocation_part(invocation: Invocation) -> dict[str, Any]:
    """A ``ucan/invocation`` part (the signed request, §7.5)."""
    return _part(UCAN_INVOCATION, invocation.to_base64url())


def mcp_tools_call_part(params: dict[str, Any]) -> dict[str, Any]:
    """An ``mcp/tools-call`` part: the ``params`` of an MCP ``tools/call`` request."""
    return _part(MCP_TOOLS_CALL, params)


def a2a_message_part(message: dict[str, Any]) -> dict[str, Any]:
    """An ``a2a/message`` part: an A2A ``Message`` object."""
    return _part(A2A_MESSAGE, message)


def body_digest(body: bytes) -> str:
    """``sha256:`` + the hex SHA-256 of an HTTP body (§5.3 hash encoding)."""
    return "sha256:" + hashlib.sha256(body).hexdigest()


def http_request_part(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> dict[str, Any]:
    """An ``http/request`` part for a plain HTTP service; the body is recorded by digest."""
    data: dict[str, Any] = {"method": method, "url": url, "headers": dict(headers or {})}
    if body is not None:
        data["body_digest"] = body_digest(body)
    return _part(HTTP_REQUEST, data)


def oauth_authorization_details_part(details: list[dict[str, Any]]) -> dict[str, Any]:
    """An ``oauth/authorization-details`` part (RFC 9396), at the edge with OAuth services."""
    return _part(OAUTH_AUTHORIZATION_DETAILS, details)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PartError(message)


def _validate_data(type_: str, data: Any) -> None:
    if type_ == UCAN_DELEGATION:
        try:
            decode_delegation(data)
        except UCANError as e:
            raise PartError(f"{type_}: {e}") from e
    elif type_ == UCAN_INVOCATION:
        try:
            decode_invocation(data)
        except UCANError as e:
            raise PartError(f"{type_}: {e}") from e
    elif type_ == MCP_TOOLS_CALL:
        _require(isinstance(data, dict), f"{type_}: data is the tools/call params object")
        _require(isinstance(data.get("name"), str) and data["name"] != "", f"{type_}: name")
        _require(isinstance(data.get("arguments", {}), dict), f"{type_}: arguments is an object")
    elif type_ == A2A_MESSAGE:
        _require(isinstance(data, dict), f"{type_}: data is an A2A Message object")
        _require(data.get("role") in ("user", "agent"), f"{type_}: role is user or agent")
        _require(isinstance(data.get("parts"), list), f"{type_}: parts is an array")
        _require(isinstance(data.get("messageId"), str), f"{type_}: messageId")
    elif type_ == HTTP_REQUEST:
        _require(isinstance(data, dict), f"{type_}: data is an object")
        _require(
            set(data) <= {"method", "url", "headers", "body_digest"},
            f"{type_}: members are method, url, headers, body_digest",
        )
        _require(isinstance(data.get("method"), str) and data["method"] != "", f"{type_}: method")
        _require(isinstance(data.get("url"), str) and data["url"] != "", f"{type_}: url")
        headers = data.get("headers", {})
        _require(
            isinstance(headers, dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()),
            f"{type_}: headers map names to strings",
        )
        digest = data.get("body_digest")
        _require(
            digest is None
            or (
                isinstance(digest, str)
                and digest.startswith("sha256:")
                and len(digest) == 71
                and all(c in "0123456789abcdef" for c in digest[7:])
            ),
            f"{type_}: body_digest is sha256: and 64 lowercase hex digits",
        )
    elif type_ == OAUTH_AUTHORIZATION_DETAILS:
        _require(
            isinstance(data, list)
            and bool(data)
            and all(isinstance(d, dict) and isinstance(d.get("type"), str) for d in data),
            f"{type_}: an array of objects, each with a type (RFC 9396)",
        )


def validate_part(part: Any, *, skip: Iterable[str] = ()) -> None:
    """
    Raise ``PartError`` unless ``part`` is ``{"type": …, "data": …}`` with data of its
    type's form. A type outside §5.6 is refused unless listed in ``skip`` (types the
    receiver does not need to act on).
    """
    _require(isinstance(part, dict), "a part is an object")
    type_ = part.get("type")
    _require(isinstance(type_, str) and type_ != "", "a part has a type")
    _require("data" in part, "a part has data")
    if type_ in PART_TYPES:
        _validate_data(type_, part["data"])
    elif type_ not in set(skip):
        raise PartError(f"part type {type_!r} is not understood")


def validate_parts(parts: Any, *, skip: Iterable[str] = ()) -> None:
    """Validate an ``input.parts`` array (see ``validate_part``)."""
    _require(isinstance(parts, list), "parts is an array")
    skipped = set(skip)
    for part in parts:
        validate_part(part, skip=skipped)


def delegations_of(parts: list[dict[str, Any]]) -> list[Delegation]:
    """The delegations carried in ``parts``, in order."""
    return [decode_delegation(p["data"]) for p in parts if p.get("type") == UCAN_DELEGATION]


def invocations_of(parts: list[dict[str, Any]]) -> list[Invocation]:
    """The signed requests carried in ``parts``, in order."""
    return [decode_invocation(p["data"]) for p in parts if p.get("type") == UCAN_INVOCATION]


__all__ = [
    "A2A_MESSAGE",
    "HTTP_REQUEST",
    "MCP_TOOLS_CALL",
    "OAUTH_AUTHORIZATION_DETAILS",
    "PART_TYPES",
    "PartError",
    "UCAN_DELEGATION",
    "UCAN_INVOCATION",
    "a2a_message_part",
    "body_digest",
    "delegation_part",
    "delegations_of",
    "http_request_part",
    "invocation_part",
    "invocations_of",
    "mcp_tools_call_part",
    "oauth_authorization_details_part",
    "validate_part",
    "validate_parts",
]
