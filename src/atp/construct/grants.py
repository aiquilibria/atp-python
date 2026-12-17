"""
The grants file of a Construct — its attached servers, the access it gives by default,
and the agents it may invoke.

A small declarative file, JSON (``.json``) or TOML (``.toml``), validated on load::

    {
      "version": 1,
      "capabilities": [
        {"cmd": "/crm", "description": "The CRM", "mcp": {"url": "https://crm.internal/mcp",
                                                           "secret": "crm"}},
        {
          "cmd": "/contacts",
          "description": "Read CRM contacts",
          "proxy": {"url": "https://crm.internal/contacts", "method": "GET", "secret": "crm",
                    "name": "readContacts"},
          "pol": [["==", ".region", "EU"]],
          "max_depth": 2
        },
        {"cmd": "/notes", "mcp": {"url": "https://notes.internal/mcp", "tool": "add_note"}},
        {"cmd": "/pets", "proxy": {"openapi": "https://pets.example/openapi.json", "secret": "pets"}},
        {"cmd": "/shell", "local": "shell", "cwd": "~/work/project", "env": {"PATH": "/usr/bin:/bin"}},
        {"cmd": "/git", "stdio": {"command": "/usr/local/bin/git-mcp", "args": ["--stdio"],
                                  "cwd": "~/work/project", "env": {}, "timeout": 60}},
        {
          "cmd": "/kb",
          "link": {"url": "https://kb.example.com/mcp", "did": "did:web:exchange.example.com:systems:kb1",
                   "transport": "mcp"}
        }
      ],
      "agents": [
        {"did": "did:web:exchange.example.com:systems:planner", "url": "https://planner.example/"},
        {"token": {"label": "Support bot", "lenient": false}, "url": "https://bot.example/run"}
      ]
    }

Each capability is one attached server: its command ``cmd`` (``/crm``; its MCP endpoint
is ``/mcp/crm``) and exactly one way of serving it (spec §4.3):

===========  ===================================================================
``proxy``    a plain HTTP service that is not ATP-compliant, called with the
             credential ``secret`` (``url``; ``method`` default ``POST``;
             ``secret`` optional; ``timeout`` seconds; ``name``, its one tool's
             name, default the last segment of ``cmd``); or, with ``openapi`` (an
             http(s) URL or a file path, relative to the grants file), the HTTP API
             that OpenAPI 3.x document describes, each operation a tool named by
             its ``operationId`` (``url`` the base URL, default the document's first
             server; no ``method`` or ``name``)
``mcp``      an MCP server that is not ATP-compliant (``url``; ``secret``
             optional; ``timeout``): each of the server's tools under its exact
             name, or only ``tool``
``link``     an ATP-compliant Toolbox or Agent (``url``, ``did``; ``transport``
             ``http``, ``mcp``, or ``a2a``; ``tool``, without which, over ``mcp``,
             each of the Toolbox's tools; ``timeout``)
``stdio``    a local server: an MCP server the Construct starts as a child
             process and speaks to over stdio, one process per Task
             (``atp.construct.stdio``): ``command`` (a path, or a name on the
             ``PATH`` given in ``env``), ``args`` (a list of strings), ``cwd``
             (the folder it starts in: it must exist; ``~`` is expanded, and a
             relative path is taken from the grants file's folder), ``env``
             (name: value; the process gets exactly these variables and nothing
             of the Construct's environment), ``timeout``; each of the server's
             tools under its exact name
``local``    a built-in local server, ``"shell"`` or ``"files"``
             (``atp.construct.servers``), with ``cwd``, ``env``, and ``timeout``
             beside it in the entry: shorthand for the ``stdio`` server that runs
             it with the current Python interpreter
===========  ===================================================================

Local servers (``stdio``, ``local``) run on the principal's computer with
``atp-construct serve``; a hosted Construct refuses a grants file that has one. A local
server can do whatever its ``command`` can do in ``cwd`` with ``env``: give it only the
folder and the variables it needs.

Every server reaches the agent the same way, as the tools of its MCP endpoint, under
the backend's exact tool names. ``description`` describes a single-tool server's tool
in listings. ``pol`` (a UCAN policy, the principal's constraints on ``args``: for the
MCP binding, ``.name`` and ``.arguments``) and ``max_depth`` are the defaults the
Construct gives access to the server with (``Grant``); narrower access may be chosen
per Task — one tool ``[["==", ".name", "getContact"]]``, a family ``[["like", ".name",
"contacts.*"]]``, arguments ``[["like", ".arguments.q", "atp*"]]``. A secret named
``crm`` is read from ``ATP_SECRET_CRM`` by the local backend and from Parameter Store
(``/atp/construct/crm`` in the self-deploy stack, ``/atp/<user-id>/<construct-id>/crm``
when hosted) by the AWS backend.

Each agent is either an ATP agent, ``{"did": "did:web:…"}``, which signs its calls under
the UCAN delegations the Construct signs for it, or an agent that is not ATP-compliant,
``{"token": {"label": "…", "lenient": false}}``, which the Construct gives a bearer token
when it invokes it (``label``: 1–128 characters naming the agent in the records;
``lenient``: whether the token is also valid on the lenient address, which needs
``Settings.lenient_hosts``). Never both: a registered agent MUST sign. ``url`` (where it
takes requests) and ``transport`` (``http`` or ``a2a``) are optional.
"""

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from atp.construct.forward import LINK_TRANSPORTS
from atp.construct.runtime import (
    LOCAL_KINDS,
    AgentTarget,
    Grant,
    Route,
    TokenAccess,
    routes_from_config,
)
from atp.construct.stdio import LOCAL_SERVERS
from atp.core.exceptions import ATPError
from atp.core.policy import PolicyError, validate_policy
from atp.core.ucan import UCANError, validate_command

GRANTS_VERSION = 1

SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

_SERVED_BY = {
    # kind: (required members, optional members)
    "proxy": (set(), {"url", "method", "secret", "timeout", "openapi", "name"}),
    "mcp": ({"url"}, {"tool", "secret", "timeout"}),
    "link": ({"url", "did"}, {"transport", "tool", "timeout"}),
    "stdio": ({"command", "cwd"}, {"args", "env", "timeout"}),
}
_LOCAL_MEMBERS = {"cwd", "env", "timeout"}  # beside "local" in an entry
_KINDS = (*_SERVED_BY, "local")
_ENTRY_MEMBERS = {"cmd", "description", "pol", "max_depth", *_KINDS, *_LOCAL_MEMBERS}
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class GrantsError(ATPError, ValueError):
    """A grants file that does not validate; the message names the entry and member."""


@dataclass(frozen=True)
class Capability:
    """One attached server of the grants file: its route entry and its default access."""

    cmd: str
    entry: dict[str, Any]
    grant: Grant

    @property
    def served_by(self) -> str:
        return next(k for k in _KINDS if k in self.entry)

    @property
    def local(self) -> bool:
        """Whether the server is a local server (``stdio`` or ``local``)."""
        return self.served_by in LOCAL_KINDS

    @property
    def secret(self) -> str | None:
        served = self.entry[self.served_by]
        value = served.get("secret") if isinstance(served, dict) else None
        return value if isinstance(value, str) else None


@dataclass(frozen=True)
class GrantsFile:
    """The validated servers (``capabilities``) and ``agents`` of a grants file."""

    capabilities: tuple[Capability, ...]
    agents: tuple[AgentTarget, ...] = ()

    def route_entries(self) -> list[dict[str, Any]]:
        """The entries of ``routes_from_config`` (and of ``ATP_ROUTES`` on AWS)."""
        return [dict(c.entry) for c in self.capabilities]

    def routes(self) -> list[Route]:
        return routes_from_config(self.route_entries())

    def local_servers(self) -> list[str]:
        """The commands of the local servers (which a hosted Construct cannot serve)."""
        return [c.cmd for c in self.capabilities if c.local]

    def grants(self) -> list[Grant]:
        """Access to each server with its default policy and depth."""
        return [c.grant for c in self.capabilities]

    def lenient_agents(self) -> list[AgentTarget]:
        """The agents whose token is also valid on the lenient address."""
        return [a for a in self.agents if a.token is not None and a.token.lenient]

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
    _timeout(f"{where}.{kind}", spec)
    if kind == "stdio":
        command = spec["command"]
        if not isinstance(command, str) or not command:
            raise GrantsError(f"{where}.stdio.command: the program to run")
        args = spec.get("args", [])
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise GrantsError(f"{where}.stdio.args: a list of strings")
        served["cwd"] = _folder(f"{where}.stdio.cwd", spec["cwd"], base)
        served["env"] = _env(f"{where}.stdio.env", spec.get("env", {}))
    if kind == "proxy" and "openapi" in spec:
        served["openapi"] = _openapi(f"{where}.proxy.openapi", spec["openapi"], base)
        if "method" in spec:
            raise GrantsError(f"{where}.proxy.method: the OpenAPI document gives each method")
        if "name" in spec:
            raise GrantsError(f"{where}.proxy.name: each operation is named by its operationId")
    if (
        kind == "proxy"
        and "name" in spec
        and (not isinstance(spec["name"], str) or not spec["name"])
    ):
        raise GrantsError(f"{where}.proxy.name: a tool name")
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


def _timeout(where: str, spec: dict[str, Any]) -> None:
    if "timeout" in spec and (
        isinstance(spec["timeout"], bool)
        or not isinstance(spec["timeout"], int | float)
        or spec["timeout"] <= 0
    ):
        raise GrantsError(f"{where}.timeout: a positive number of seconds")


def _folder(where: str, value: Any, base: Path | None) -> str:
    """
    The folder a local server starts in: ``~`` expanded, a relative path taken from
    ``base`` (the grants file's folder); with ``base``, it must exist.
    """
    if not isinstance(value, str) or not value:
        raise GrantsError(f"{where}: the folder the server starts in")
    path = Path(value).expanduser()
    if base is None:
        return str(path)
    path = path if path.is_absolute() else base / path
    if not path.is_dir():
        raise GrantsError(f"{where}: no folder {str(path)!r}")
    return str(path.resolve())


def _env(where: str, value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise GrantsError(f"{where}: an object of variable names and values")
    for name, text in value.items():
        if not isinstance(name, str) or not ENV_NAME.fullmatch(name):
            raise GrantsError(f"{where}: {name!r} is not a variable name")
        if not isinstance(text, str):
            raise GrantsError(f"{where}.{name}: a string")
    return dict(value)


def _local(where: str, entry: dict[str, Any], base: Path | None) -> dict[str, Any]:
    """The members of a built-in local server's entry: ``local``, ``cwd``, ``env``, ``timeout``."""
    name = entry["local"]
    if name not in LOCAL_SERVERS:
        raise GrantsError(f"{where}.local: one of {', '.join(LOCAL_SERVERS)}, got {name!r}")
    if "cwd" not in entry:
        raise GrantsError(f"{where}: a local server names the folder it starts in (cwd)")
    _timeout(where, entry)
    members: dict[str, Any] = {
        "local": name,
        "cwd": _folder(f"{where}.cwd", entry["cwd"], base),
        "env": _env(f"{where}.env", entry.get("env", {})),
    }
    if "timeout" in entry:
        members["timeout"] = entry["timeout"]
    return members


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
        raise GrantsError(f"{where}.cmd: '/' names every server; name this one")
    where = f"capabilities[{index}] ({cmd})"
    kinds = [k for k in _KINDS if k in entry]
    if len(kinds) != 1:
        raise GrantsError(f"{where}: name exactly one of {', '.join(_KINDS)}")
    route: dict[str, Any] = {"cmd": cmd}
    if kinds[0] == "local":
        route.update(_local(where, entry, base))
    else:
        beside = sorted(_LOCAL_MEMBERS & set(entry))
        if beside:
            raise GrantsError(
                f"{where}: {', '.join(beside)} beside 'local' only (a stdio server's are "
                "inside 'stdio')"
            )
        route[kinds[0]] = _served_by(where, kinds[0], entry[kinds[0]], base)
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


_AGENT_MEMBERS = {"did", "token", "url", "transport"}
AGENT_TRANSPORTS = ("http", "a2a")
MAX_LABEL = 128


def _agent(index: int, entry: Any) -> AgentTarget:
    where = f"agents[{index}]"
    if not isinstance(entry, dict):
        raise GrantsError(f"{where}: an object")
    unknown = set(entry) - _AGENT_MEMBERS
    if unknown:
        raise GrantsError(f"{where}: unknown member {', '.join(sorted(unknown))}")
    if ("did" in entry) == ("token" in entry):
        raise GrantsError(
            f"{where}: name exactly one of did (an ATP agent, which signs) and token "
            "(an agent that is not ATP-compliant)"
        )
    did: str | None = None
    access: TokenAccess | None = None
    if "did" in entry:
        did = entry["did"]
        if not isinstance(did, str) or not did.startswith("did:web:"):
            raise GrantsError(f"{where}.did: a did:web DID, got {did!r}")
    else:
        token = entry["token"]
        if not isinstance(token, dict):
            raise GrantsError(f"{where}.token: an object {{label, lenient}}")
        extra = set(token) - {"label", "lenient"}
        if extra:
            raise GrantsError(f"{where}.token: unknown member {', '.join(sorted(extra))}")
        label, lenient = token.get("label"), token.get("lenient", False)
        if not isinstance(label, str) or not label.strip() or len(label) > MAX_LABEL:
            raise GrantsError(f"{where}.token.label: 1-{MAX_LABEL} characters naming the agent")
        if not isinstance(lenient, bool):
            raise GrantsError(f"{where}.token.lenient: true or false")
        access = TokenAccess(label, lenient)
    url = entry.get("url")
    if url is not None:
        _http_url(f"{where}.url", url)
    transport = entry.get("transport", "http")
    if transport not in AGENT_TRANSPORTS:
        raise GrantsError(f"{where}.transport: one of {', '.join(AGENT_TRANSPORTS)}")
    return AgentTarget(did=did, url=url, transport=transport, token=access)


def parse_grants(data: Any, base: Path | None = None) -> GrantsFile:
    """
    Validate the contents of a grants file; a relative OpenAPI document path is
    resolved against ``base`` (the file's directory), and must name a file.
    """
    if not isinstance(data, dict):
        raise GrantsError("a grants file is an object with a 'capabilities' list")
    unknown = set(data) - {"version", "capabilities", "agents"}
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
    entries = data.get("agents", [])
    if not isinstance(entries, list):
        raise GrantsError("'agents' is a list")
    agents = tuple(_agent(i, e) for i, e in enumerate(entries))
    names: set[str] = set()
    for agent in agents:
        name = agent.did or (agent.token.label if agent.token is not None else "")
        if name in names:
            raise GrantsError(f"the agent {name} is listed twice")
        names.add(name)
    return GrantsFile(capabilities, agents)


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
                "cmd": "/contacts",
                "description": "Read CRM contacts (proxied with the credential ATP_SECRET_CRM)",
                "proxy": {
                    "url": "https://crm.internal.example/contacts",
                    "method": "GET",
                    "secret": "crm",
                    "name": "readContacts",
                },
                "pol": [["==", ".region", "EU"]],
                "max_depth": 1,
            },
            {
                "cmd": "/kb",
                "description": "Search the knowledge base (an ATP-compliant Toolbox)",
                "link": {
                    "url": "https://kb.example.com/",
                    "did": "did:web:exchange.example.com:systems:kb1",
                    "transport": "http",
                    "tool": "search",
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
