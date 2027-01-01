"""
Every route of every service in the SDK is authenticated, or on its service's explicit
allowlist with the reason it need not be (``_route_probe``).

The Construct (``ConstructApp``, as ``atp-construct serve`` serves it) authenticates its
routes by signed requests (§7.5) on the base path (HTTP binding, A2A
``message/send``/``message/stream``, ``atp.challenge``), by signed requests or a token
on ``/mcp<cmd>``, and serves the lenient address only to a lenient token. A mount
(``ConstructApp(mounts=…)``) answers for its own routes: the probe below mounts one
that refuses everything, and checks that the app hands it only its own paths.

A probe carries no credential of any kind. A route that answers it with something
(below 400, not a JSON-RPC error) fails its test unless its allowlist names it.
"""

import json
import re

import pytest

from atp.construct import app as app_module
from atp.construct import runtime as runtime_module
from atp.construct.app import ConstructApp
from atp.construct.ports import HttpRequest, HttpResponse
from atp.core import challenge as challenge_module
from atp.core.proof import new_task_id

from ._route_probe import allowed, candidate_paths, literals, open_routes, report, rpc_bodies

# -- The Construct ----------------------------------------------------------------

BASE = "/support"
LENIENT = "compat.gateway.test"
MOUNT = "/status"
# The app answers below its base path, and at the same paths without it (behind a
# proxy that strips the base path); the server in front routes only the base path to it.
B = rf"(?:{BASE})?"

CONSTRUCT_ALLOWED = [
    # MCP's lifecycle on a server's endpoint (initialize, ping, notifications): the
    # protocol handshake a client makes before it can present its delegation or
    # token; they name the server's protocol version and nothing of its tools.
    allowed("POST", rf"{B}/mcp/.+", "MCP handshake", rpc="initialize"),
    allowed("POST", rf"{B}/mcp/.+", "MCP keep-alive", rpc="ping"),
    allowed("POST", rf"{B}/mcp/.+", "MCP notification", rpc="notifications/initialized"),
    allowed("POST", rf"{B}/mcp/.+", "MCP notification", rpc="notifications/cancelled"),
    # A capability listing (§7.5): it lists the tools a presented, verified delegation
    # chain (or token) permits, and nothing without one ({"tools": []}).
    allowed("POST", rf"{B}/mcp/.+", "listing: empty without a chain", rpc="tools/list"),
    # A JSON-RPC notification (no id) of atp.challenge is answered with nothing (204,
    # as JSON-RPC requires of a notification): no Proof is read or released. A
    # Challenge is a request (with an id), and unsigned it is denied (-32003, below).
    allowed("POST", r"/.*", "JSON-RPC notification", rpc="atp.challenge"),
]


class RefusingMount:
    """A mount that refuses every request, and notes the paths it was handed."""

    def __init__(self) -> None:
        self.paths: list[str] = []

    async def handle(self, request: HttpRequest, path: str) -> HttpResponse:
        self.paths.append(path)
        return HttpResponse(401, b'{"error": {"code": "unauthorized"}}')


@pytest.fixture
async def construct_app(make_gateway, router, tmp_path) -> ConstructApp:
    gateway = await make_gateway("probed", lenient_hosts=(LENIENT,))
    return ConstructApp(gateway.construct, base_path=BASE, mounts={MOUNT: RefusingMount()})


def construct_paths(app: ConstructApp) -> set[str]:
    words = literals(app_module, runtime_module)
    mcp = {runtime_module.MCP_PATH + r.cmd for r in app.construct.routes}
    return candidate_paths(words | mcp | {MOUNT, MOUNT + "/x"}, [BASE, BASE + MOUNT])


def construct_sender(app: ConstructApp, host: str):
    async def send(method: str, path: str, body: bytes) -> tuple[int, bytes]:
        response = await app.handle(
            HttpRequest(method, path, {"content-type": "application/json"}, body, host)
        )
        if response.stream is not None:
            chunks = [c async for c in response.stream]
            return response.status, b"".join(chunks)
        return response.status, response.body

    return send


@pytest.mark.parametrize("host", ["gateway.test", LENIENT], ids=["strict", "lenient"])
async def test_every_construct_route_is_authenticated_or_allowed(construct_app, host):
    words = literals(app_module, challenge_module, runtime_module)
    unexpected, reached = await open_routes(
        construct_sender(construct_app, host),
        construct_paths(construct_app),
        rpc_bodies(words),
        CONSTRUCT_ALLOWED,
    )
    assert not unexpected, report("Construct", unexpected)
    if host == "gateway.test":
        assert {a.reason for a in reached} >= {
            "listing: empty without a chain",
            "JSON-RPC notification",
        }
    mount = construct_app.mounts[MOUNT]
    assert mount.paths and all(p == MOUNT or p.startswith(MOUNT + "/") for p in mount.paths)


async def test_the_challenge_endpoint_refuses_an_unsigned_challenge(construct_app):
    """Spec §10, §12.2: an unsigned Challenge is denied before any Proof is looked up,
    and a presented challenger identity does not stand in for a signature."""
    send = construct_sender(construct_app, "gateway.test")
    for params in (
        {"task_id": new_task_id()},
        {"task_id": new_task_id(), "challenger": {"did": "did:web:exchange.test:systems:x"}},
    ):
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "atp.challenge", "params": params})
        status, answer = await send("POST", BASE + "/", body.encode())
        error = json.loads(answer)["error"]
        assert status == 200 and error["code"] == -32003 and "result" not in json.loads(answer)
    # A malformed invocation is an invalid signed request, never a pass.
    params = {"task_id": new_task_id(), "atp_invocation": "not-an-invocation"}
    body = json.dumps({"jsonrpc": "2.0", "id": 8, "method": "atp.challenge", "params": params})
    status, answer = await send("POST", BASE + "/", body.encode())
    assert json.loads(answer)["error"]["code"] in (-32006, -32003)


async def test_delegated_calls_refuse_an_unsigned_request(construct_app):
    """Spec §7.5: a served call without a signed request (or a token on an MCP
    endpoint) is refused in every binding."""
    send = construct_sender(construct_app, "gateway.test")
    status, answer = await send("POST", BASE + "/", b'{"q": 1}')
    assert status == 401 and json.loads(answer)["error"]["code"] == -32006
    a2a = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": {"message": {"kind": "message", "role": "user", "parts": [], "messageId": "m"}},
    }
    status, answer = await send("POST", BASE + "/", json.dumps(a2a).encode())
    assert json.loads(answer)["error"]["code"] == -32006
    for route in construct_app.construct.routes:
        call = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "x", "arguments": {}},
        }
        path = BASE + runtime_module.MCP_PATH + route.cmd
        status, answer = await send("POST", path, json.dumps(call).encode())
        error = json.loads(answer)["error"]
        assert error["code"] in (-32006, -32007), (route.cmd, error)
        assert "result" not in json.loads(answer)


def test_allowlists_are_explained():
    for entries in (CONSTRUCT_ALLOWED,):
        for entry in entries:
            assert entry.reason and re.compile(entry.path)
