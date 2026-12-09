"""
The grants file of a Construct — the capabilities it can delegate and how each is served.

A small declarative file, JSON (``.json``) or TOML (``.toml``), validated on load::

    {
      "version": 1,
      "capabilities": [
        {
          "cmd": "/crm/contacts/read",
          "description": "Read CRM contacts",
          "proxy": {"url": "https://crm.internal/contacts", "method": "GET", "secret": "crm"},
          "pol": [["==", ".region", "EU"]],
          "max_depth": 2
        },
        {
          "cmd": "/notes/add",
          "mcp": {"url": "https://notes.internal/mcp", "tool": "add_note", "secret": "notes"}
        },
        {"cmd": "/github", "mcp": {"url": "https://mcp.github.example/", "secret": "gh"}},
        {"cmd": "/pets", "proxy": {"openapi": "https://pets.example/openapi.json", "secret": "pets"}},
        {
          "cmd": "/kb/search",
          "link": {"url": "https://kb.example.com/", "did": "did:web:exchange.example.com:systems:kb1",
                   "transport": "http"}
        }
      ]
    }

Each capability names its UCAN command ``cmd`` (spec §7.6) and exactly one way of
serving it (spec §4.3):

===========  ===================================================================
``proxy``    a plain HTTP service that is not ATP-compliant, called with the
             credential ``secret`` (``url``; ``method`` default ``POST``;
             ``secret`` optional; ``timeout`` seconds); or, with ``openapi``
             (an http(s) URL or a file path, relative to the grants file), the
             HTTP API that OpenAPI 3.x document describes, each operation a tool
             (``url`` the base URL, default the document's first server; no
             ``method``)
``mcp``      an MCP server that is not ATP-compliant (``url``; ``secret``
             optional; ``timeout``): ``tools/call`` of ``tool``, or, without
             ``tool``, of each of the server's tools
``link``     an ATP-compliant Toolbox or Agent (``url``, ``did``; ``transport``
             ``http``, ``mcp``, or ``a2a``; ``tool`` for ``mcp``, without which
             each of the Toolbox's tools; ``timeout``)
===========  ===================================================================

A capability served by a whole server or API — ``mcp`` without ``tool``, ``link``
over ``mcp`` without ``tool``, ``proxy`` with ``openapi`` — serves each of its tools
at ``<cmd>/<path>``, where the path is the tool's name (or ``operationId``) mapped to
a command (``atp.construct.forward.command_path``: ``.`` → ``/``, an upper-case
letter → ``~`` and the letter, so ``getContact`` is ``get~contact``). The agent sees
every backend the same way, as tools of the Construct's MCP endpoint: granting
``cmd`` covers all of them, and a narrower grant some.

``description`` is shown to holders that list their capabilities. ``pol`` (a UCAN
policy, the operator's constraints on ``args``) and ``max_depth`` are the defaults
the Construct grants the capability with (``Grant``); a narrower grant may be
chosen per Task. A secret named ``crm`` is read from ``ATP_SECRET_CRM`` by the local
backend and from Parameter Store (``/atp/construct/crm`` in the self-deploy stack,
``/atp/<user-id>/<construct-id>/crm`` when hosted) by the AWS backend.
"""

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from atp.construct.forward import LINK_TRANSPORTS
from atp.construct.runtime import Grant, Route, routes_from_config
from atp.core.exceptions import ATPError
from atp.core.policy import PolicyError, validate_policy
from atp.core.ucan import UCANError, validate_command

GRANTS_VERSION = 1

SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

_SERVED_BY = {
    # kind: (required members, optional members)
    "proxy": (set(), {"url", "method", "secret", "timeout", "openapi"}),
    "mcp": ({"url"}, {"tool", "secret", "timeout"}),
    "link": ({"url", "did"}, {"transport", "tool", "timeout"}),
}
_ENTRY_MEMBERS = {"cmd", "description", "pol", "max_depth", *_SERVED_BY}


class GrantsError(ATPError, ValueError):
    """A grants file that does not validate; the message names the entry and member."""


@dataclass(frozen=True)
class Capability:
    """One capability of the grants file: its route entry and its default grant."""

    cmd: str
    entry: dict[str, Any]
    grant: Grant

    @property
    def served_by(self) -> str:
        return next(k for k in _SERVED_BY if k in self.entry)

    @property
    def secret(self) -> str | None:
        value = self.entry[self.served_by].get("secret")
        return value if isinstance(value, str) else None


@dataclass(frozen=True)
class GrantsFile:
    """The validated capabilities of a grants file."""

    capabilities: tuple[Capability, ...]

    def route_entries(self) -> list[dict[str, Any]]:
        """The entries of ``routes_from_config`` (and of ``ATP_ROUTES`` on AWS)."""
        return [dict(c.entry) for c in self.capabilities]

    def routes(self) -> list[Route]:
        return routes_from_config(self.route_entries())

    def grants(self) -> list[Grant]:
        """Each capability granted with its default policy and depth."""
        return [c.grant for c in self.capabilities]

    def secrets(self) -> list[str]:
        """The credential names the proxied services need."""
        return sorted({c.secret for c in self.capabilities if c.secret})


def _http_url(where: str, value: Any) -> str:
    if not isinstance(value, str) or urlsplit(value).scheme not in ("http", "https"):
        raise GrantsError(f"{where}: an http(s) URL, got {value!r}")
    if not urlsplit(value).hostname:
        raise GrantsError(f"{where}: a URL with a host, got {value!r}")
    return value


def _served_by(where: str, kind: str, spec: Any, base: Path | None = None) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise GrantsError(f"{where}.{kind}: an object")
    required, optional = _SERVED_BY[kind]
    if kind == "proxy" and "openapi" not in spec:
        required = {"url"}
    missing = required - set(spec)
    unknown = set(spec) - required - optional
    if missing:
        raise GrantsError(f"{where}.{kind}: missing {', '.join(sorted(missing))}")
    if unknown:
        raise GrantsError(f"{where}.{kind}: unknown member {', '.join(sorted(unknown))}")
    if "url" in spec:
        _http_url(f"{where}.{kind}.url", spec["url"])
    served: dict[str, Any] = dict(spec)
    if "secret" in spec and (
        not isinstance(spec["secret"], str) or not SECRET_NAME.fullmatch(spec["secret"])
    ):
        raise GrantsError(
            f"{where}.{kind}.secret: a name of letters, digits, '-' and '_', got {spec['secret']!r}"
        )
    if "timeout" in spec and (
        isinstance(spec["timeout"], bool)
        or not isinstance(spec["timeout"], int | float)
        or spec["timeout"] <= 0
    ):
        raise GrantsError(f"{where}.{kind}.timeout: a positive number of seconds")
    if kind == "proxy" and "openapi" in spec:
        served["openapi"] = _openapi(f"{where}.proxy.openapi", spec["openapi"], base)
        if "method" in spec:
            raise GrantsError(f"{where}.proxy.method: the OpenAPI document gives each method")
    if kind == "proxy" and "method" in spec:
        if not isinstance(spec["method"], str) or spec["method"].upper() not in HTTP_METHODS:
            raise GrantsError(f"{where}.proxy.method: one of {', '.join(HTTP_METHODS)}")
    if kind == "mcp" and "tool" in spec and (not isinstance(spec["tool"], str) or not spec["tool"]):
        raise GrantsError(f"{where}.mcp.tool: a tool name")
    if kind == "link":
        did = spec["did"]
        if not isinstance(did, str) or not did.startswith("did:web:"):
            raise GrantsError(f"{where}.link.did: a did:web DID, got {did!r}")
        transport = spec.get("transport", "http")
        if transport not in LINK_TRANSPORTS:
            raise GrantsError(f"{where}.link.transport: one of {', '.join(LINK_TRANSPORTS)}")
        if "tool" in spec and (not isinstance(spec["tool"], str) or not spec["tool"]):
            raise GrantsError(f"{where}.link.tool: a tool name")
    return served


def _openapi(where: str, value: Any, base: Path | None) -> str:
    """An OpenAPI document: an http(s) URL, or a file (relative to ``base``) that exists."""
    if not isinstance(value, str) or not value:
        raise GrantsError(f"{where}: an http(s) URL or a file path")
    if urlsplit(value).scheme in ("http", "https"):
        return _http_url(where, value)
    if base is None:
        return value
    path = base / value
    if not path.is_file():
        raise GrantsError(f"{where}: no file {str(path)!r}")
    return str(path.resolve())


def _capability(index: int, entry: Any, base: Path | None = None) -> Capability:
    where = f"capabilities[{index}]"
    if not isinstance(entry, dict):
        raise GrantsError(f"{where}: an object")
    unknown = set(entry) - _ENTRY_MEMBERS
    if unknown:
        raise GrantsError(f"{where}: unknown member {', '.join(sorted(unknown))}")
    try:
        cmd = validate_command(entry.get("cmd"))
    except UCANError:
        raise GrantsError(
            f"{where}.cmd: a lowercase command beginning with '/', got {entry.get('cmd')!r}"
        ) from None
    if cmd == "/":
        raise GrantsError(f"{where}.cmd: '/' would delegate every capability; name one")
    where = f"capabilities[{index}] ({cmd})"
    kinds = [k for k in _SERVED_BY if k in entry]
    if len(kinds) != 1:
        raise GrantsError(f"{where}: name exactly one of proxy, mcp, link")
    route: dict[str, Any] = {
        "cmd": cmd,
        kinds[0]: _served_by(where, kinds[0], entry[kinds[0]], base),
    }
    if "description" in entry:
        if not isinstance(entry["description"], str):
            raise GrantsError(f"{where}.description: a string")
        route["description"] = entry["description"]
    pol = entry.get("pol", [])
    try:
        validate_policy(pol)
    except PolicyError as e:
        raise GrantsError(f"{where}.pol: {e}") from None
    max_depth = entry.get("max_depth")
    if max_depth is not None and (
        isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0
    ):
        raise GrantsError(f"{where}.max_depth: a non-negative integer")
    return Capability(cmd, route, Grant(cmd, pol=list(pol), max_depth=max_depth))


def parse_grants(data: Any, base: Path | None = None) -> GrantsFile:
    """
    Validate the contents of a grants file; a relative OpenAPI document path is
    resolved against ``base`` (the file's directory), and must name a file.
    """
    if not isinstance(data, dict):
        raise GrantsError("a grants file is an object with a 'capabilities' list")
    unknown = set(data) - {"version", "capabilities"}
    if unknown:
        raise GrantsError(f"unknown member {', '.join(sorted(unknown))}")
    if data.get("version", GRANTS_VERSION) != GRANTS_VERSION:
        raise GrantsError(f"version {data.get('version')!r} is not supported ({GRANTS_VERSION})")
    entries = data.get("capabilities", [])
    if not isinstance(entries, list):
        raise GrantsError("'capabilities' is a list")
    capabilities = tuple(_capability(i, e, base) for i, e in enumerate(entries))
    seen: set[str] = set()
    for c in capabilities:
        if c.cmd in seen:
            raise GrantsError(f"{c.cmd} is listed twice")
        seen.add(c.cmd)
    return GrantsFile(capabilities)


def load_grants(path: str | Path) -> GrantsFile:
    """Load and validate a grants file: TOML for ``.toml``, JSON otherwise."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise GrantsError(f"{path}: {e.strerror or e}") from None
    try:
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except (ValueError, tomllib.TOMLDecodeError) as e:
        raise GrantsError(f"{path}: {e}") from None
    try:
        return parse_grants(data, path.parent)
    except GrantsError as e:
        raise GrantsError(f"{path}: {e}") from None


def skeleton() -> dict[str, Any]:
    """A grants file to start from: one proxied service and one linked Toolbox."""
    return {
        "version": GRANTS_VERSION,
        "capabilities": [
            {
                "cmd": "/crm/contacts/read",
                "description": "Read CRM contacts (proxied with the credential ATP_SECRET_CRM)",
                "proxy": {
                    "url": "https://crm.internal.example/contacts",
                    "method": "GET",
                    "secret": "crm",
                },
                "pol": [["==", ".region", "EU"]],
                "max_depth": 1,
            },
            {
                "cmd": "/kb/search",
                "description": "Search the knowledge base (an ATP-compliant Toolbox)",
                "link": {
                    "url": "https://kb.example.com/",
                    "did": "did:web:exchange.example.com:systems:kb1",
                    "transport": "http",
                },
            },
        ],
    }


__all__ = [
    "Capability",
    "GrantsError",
    "GrantsFile",
    "load_grants",
    "parse_grants",
    "skeleton",
]
