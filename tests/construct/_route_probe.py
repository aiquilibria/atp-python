"""
Probing a service's routes for authentication.

A service dispatches by comparing the request's path and method (and, for JSON-RPC,
the body's ``method``) with string literals in its source. ``candidate_paths`` harvests
those literals from the modules that dispatch, so a route added later is probed without
anyone listing it here; ``probe`` sends every candidate, with every method and a set of
unauthenticated bodies, carrying no credential of any kind; and ``open_routes`` returns
each answer that served something (a status below 400 that is not a JSON-RPC error)
which no entry of the service's allowlist names. A route added without authentication,
and not added to the allowlist with its reason, makes the service's test fail.
"""

import ast
import inspect
import json
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from types import ModuleType

METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
WORD = re.compile(r"^[a-z][a-z0-9_.-]{0,31}$")
PATHLIKE = re.compile(r"^/[A-Za-z0-9_./-]{0,63}$")
RPC_METHOD = re.compile(r"^(?:[a-z][A-Za-z]*/[A-Za-z/]+|atp\.[a-z_]+)$")

# Answer = (status, body bytes)
Send = Callable[[str, str, bytes], Awaitable[tuple[int, bytes]]]


def literals(*modules: ModuleType) -> set[str]:
    """Every string constant in the source of ``modules``."""
    found: set[str] = set()
    for module in modules:
        tree = ast.parse(inspect.getsource(module))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.add(node.value)
    return found


def candidate_paths(words: Iterable[str], prefixes: Iterable[str]) -> set[str]:
    """
    Paths to probe: each path-like literal, alone and below each prefix, and each
    word-like literal as a segment below each prefix (``/tenants`` from
    ``parts == ["tenants"]``).
    """
    prefixes = {p.rstrip("/") for p in prefixes} | {""}
    paths: set[str] = set()
    for w in words:
        if PATHLIKE.match(w):
            for p in prefixes:
                paths.add(p + w)
                paths.add((p + w).rstrip("/") + "/x")
        elif WORD.match(w):
            for p in prefixes:
                paths.add(f"{p}/{w}")
                paths.add(f"{p}/{w}/x")
    for p in prefixes:
        paths.add(p or "/")
        paths.add(p + "/")
    return paths


def rpc_bodies(words: Iterable[str]) -> list[bytes]:
    """Unauthenticated bodies for a POST: empty, ``{}``, and a JSON-RPC request (with
    and without ``id``) for each method-like literal."""
    bodies = [b"", b"{}"]
    for method in sorted(w for w in words if RPC_METHOD.match(w)):
        for request in (
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}},
            {"jsonrpc": "2.0", "method": method, "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": {"task_id": "00000000-0000-4000-8000-000000000000"},
            },
        ):
            bodies.append(json.dumps(request).encode())
    return bodies


@dataclass(frozen=True)
class Allowed:
    """A route served without authentication, and why."""

    methods: frozenset[str]
    path: str  # a regular expression, matched in full
    reason: str
    rpc: str | None = None  # the JSON-RPC method, when the route is one

    def matches(self, method: str, path: str, rpc: str | None) -> bool:
        return (
            method in self.methods
            and re.fullmatch(self.path, path) is not None
            and (self.rpc is None or self.rpc == rpc)
        )


def allowed(methods: str, path: str, reason: str, rpc: str | None = None) -> Allowed:
    return Allowed(frozenset(methods.split()), path, reason, rpc)


def _served(status: int, body: bytes) -> bool:
    if status >= 400:
        return False
    try:
        value = json.loads(body) if body else None
    except ValueError:
        return True
    return not (isinstance(value, dict) and "error" in value)


def _rpc_method(body: bytes) -> str | None:
    try:
        value = json.loads(body) if body else None
    except ValueError:
        return None
    method = value.get("method") if isinstance(value, dict) else None
    return method if isinstance(method, str) else None


async def open_routes(
    send: Send,
    paths: Iterable[str],
    bodies: list[bytes],
    allowlist: list[Allowed],
) -> tuple[list[str], set[Allowed]]:
    """
    Probe every path with every method (each body for POST, the empty body
    otherwise); return the answers that served something without authentication and
    are not allowed, and the allowlist entries that some probe reached.
    """
    unexpected: list[str] = []
    reached: set[Allowed] = set()
    for path in sorted(set(paths)):
        for method in METHODS:
            for body in bodies if method in ("POST", "PUT") else [b""]:
                status, answer = await send(method, path, body)
                if not _served(status, answer):
                    continue
                rpc = _rpc_method(body)
                entry = next((a for a in allowlist if a.matches(method, path, rpc)), None)
                if entry is None:
                    unexpected.append(f"{method} {path} {body[:80]!r} -> {status}")
                else:
                    reached.add(entry)
    return unexpected, reached


def report(service: str, unexpected: list[str]) -> str:
    return (
        f"{service}: served without authentication and not on its allowlist "
        f"(authenticate the route, or allow it with its reason):\n  " + "\n  ".join(unexpected)
    )


__all__ = [
    "Allowed",
    "allowed",
    "candidate_paths",
    "literals",
    "open_routes",
    "report",
    "rpc_bodies",
]
