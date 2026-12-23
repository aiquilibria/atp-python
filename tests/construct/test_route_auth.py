"""
Every route of every service in the SDK is authenticated, or on its service's explicit
allowlist with the reason it need not be (``_route_probe``).

Services and how their routes authenticate:

- the Construct (``ConstructApp``, served on AWS Lambda, by ``atp-construct serve``,
  and by each child of ``atp-construct-host``): signed requests (§7.5) on the base
  path (HTTP binding, A2A ``message/send``/``message/stream``, ``atp.challenge``),
  signed requests or a token on ``/mcp<cmd>``, the lenient address only to a lenient
  token, the conversation page's API by a page session cookie opened with a grant
  (and the custom header against cross-site requests);
- the Proof archive (``ArchiveService``): signed uploads and signed Challenges;
- ``atp-archive`` (``LocalArchive``): the admin API by its bearer token, each tenant's
  archive as above;
- ``atp-construct-host``: the admin API by its bearer token, a browser's credential
  write by an upload grant, the Constructs as above; each child's control by its
  control token on the loopback address.

A probe carries no credential of any kind. A route that answers it with something
(below 400, not a JSON-RPC error) fails its test unless its allowlist names it.
"""

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest

from atp.construct import app as app_module
from atp.construct import archive_local, archive_service, conversation, host_local
from atp.construct import runtime as runtime_module
from atp.construct.app import ConstructApp
from atp.construct.archive_local import ADMIN_TOKEN_ENV, LocalArchive
from atp.construct.archive_service import ArchiveService, ArchiveSettings, ExchangeReader
from atp.construct.conversation import ConversationConfig, Conversations
from atp.construct.host_local import ConstructHost, child_app
from atp.construct.local import FileObjectStore, SQLiteKeyValueStore
from atp.construct.ports import HttpRequest
from atp.core import challenge as challenge_module
from atp.core.proof import new_task_id

from ._route_probe import allowed, candidate_paths, literals, open_routes, report, rpc_bodies
from ._world import EXCHANGE, Participant

assert ADMIN_TOKEN_ENV  # the admin API is on in these probes (a token is configured)

# -- The Construct ----------------------------------------------------------------

BASE = "/support"
LENIENT = "compat.hosted.test"
# The app answers below its base path, and at the same paths without it (behind a
# proxy that strips the base path); the platform routes only the base path to it.
B = rf"(?:{BASE})?"

CONSTRUCT_ALLOWED = [
    # The conversation page's files: the bundled page (HTML, script, styles, fonts),
    # the same for everyone and holding no data. They are served before a page
    # session exists, because the page is what opens it: it takes the grant from its
    # URL fragment and hands it to POST …/conversation/api/session. Every call of
    # the API that reads or changes anything needs the session (the probes below).
    allowed("GET HEAD", rf"{B}/conversation/[A-Za-z0-9._/-]+", "the page's static files"),
    # …/conversation → 308 to …/conversation/: a redirect, no data.
    allowed("GET HEAD POST PUT DELETE PATCH OPTIONS", rf"{B}/conversation", "redirect"),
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


@pytest.fixture
async def construct_app(make_gateway, router, tmp_path) -> ConstructApp:
    gateway = await make_gateway("probed", lenient_hosts=(LENIENT,))
    construct = gateway.construct
    config = ConversationConfig(
        address=f"https://gateway.test{BASE}",
        construct_id=BASE.strip("/"),
        organization_id="org",
        owner_type="user",
        owner_user_id="owner",
        exchange_url=EXCHANGE,
    )
    return ConstructApp(construct, base_path=BASE, conversations=Conversations(construct, config))


def construct_paths(app: ConstructApp) -> set[str]:
    words = literals(app_module, conversation, runtime_module)
    ui = Path(conversation.__file__).parent / conversation.UI
    files = {"/conversation/" + str(p.relative_to(ui)) for p in ui.rglob("*") if p.is_file()}
    mcp = {runtime_module.MCP_PATH + r.cmd for r in app.construct.routes}
    return candidate_paths(words | files | mcp, [BASE, BASE + "/conversation/api"])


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
    words = literals(app_module, conversation, challenge_module, runtime_module)
    unexpected, reached = await open_routes(
        construct_sender(construct_app, host),
        construct_paths(construct_app),
        rpc_bodies(words),
        CONSTRUCT_ALLOWED,
    )
    assert not unexpected, report("Construct", unexpected)
    if host == "gateway.test":
        assert {a.reason for a in reached} >= {
            "the page's static files",
            "listing: empty without a chain",
            "JSON-RPC notification",
        }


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


async def test_the_conversation_api_needs_a_page_session(construct_app):
    """Every call of the page's API but opening a session needs the session; opening
    one needs a grant; and a request without the page's header is refused first."""
    for method, path in (
        ("GET", "state"),
        ("POST", "turns"),
        ("GET", "conversations/abcdefabcdefabcdefabcd"),
        ("POST", "conversations/abcdefabcdefabcdefabcd/stop"),
        ("POST", "conversations/abcdefabcdefabcdefabcd/close"),
        ("DELETE", "session"),
        ("POST", "session"),
    ):
        response = await construct_app.handle(
            HttpRequest(method, f"{BASE}/conversation/api/{path}", {}, b"{}", "gateway.test")
        )
        assert response.status in (401, 403), (method, path, response.status)


# -- The Proof archive -------------------------------------------------------------

ARCHIVE_URL = "https://acme.hosted.test/archive"

ARCHIVE_ALLOWED = [
    # The archive's own DID document: no key (it signs nothing), and where it is
    # challenged and uploaded to. Its DID is the aud of uploads; a did:web document is
    # served at its URL. It says nothing of the systems whose Proofs are kept.
    allowed("GET", r"/archive/did\.json", "the archive's DID document"),
    allowed("POST", r"/archive/?", "JSON-RPC notification", rpc="atp.challenge"),
]


def archive_sender(service: Any, host: str):
    async def send(method: str, path: str, body: bytes) -> tuple[int, bytes]:
        response = await service.handle(HttpRequest(method, path, {}, body, host))
        return response.status, response.body

    return send


async def test_every_archive_route_is_authenticated_or_allowed(tmp_path, router, exchange):
    service = ArchiveService(
        ArchiveSettings(url=ARCHIVE_URL),
        ExchangeReader(EXCHANGE, api_key="archive-api-key"),
        FileObjectStore(tmp_path / "objects"),
        SQLiteKeyValueStore(tmp_path / "archive.db"),
    )
    construct = await Participant("laptop", "construct", url=ARCHIVE_URL).register()
    task_id = new_task_id()
    words = literals(archive_service, challenge_module) | {f"/proofs/{task_id}"}
    unexpected, reached = await open_routes(
        archive_sender(service, "acme.hosted.test"),
        candidate_paths(words, ["/archive"]),
        rpc_bodies(words) + [b'{"atp_metadata": {"task_id": "%s"}}' % task_id.encode()],
        ARCHIVE_ALLOWED,
    )
    assert not unexpected, report("Proof archive", unexpected)
    assert len(reached) == len(ARCHIVE_ALLOWED)
    assert not any((tmp_path / "objects").rglob(task_id))
    assert construct.did  # registered with the archive as its url: still nothing stored


LOCAL_ARCHIVE_ALLOWED = [
    # Liveness for the Exchange's provider and the container's health check: {"ok"}.
    allowed("GET HEAD POST PUT DELETE PATCH OPTIONS", r"/healthz", "liveness"),
    *[allowed(" ".join(a.methods), r"/acme" + a.path, a.reason, a.rpc) for a in ARCHIVE_ALLOWED],
]


async def test_every_atp_archive_route_is_authenticated_or_allowed(tmp_path, exchange):
    local = LocalArchive(
        tmp_path / "data", "http://localhost:8090", ExchangeReader(EXCHANGE), admin_token="t" * 32
    )
    local.create_tenant("acme", 31, api_key="acme-key")
    words = literals(archive_local, archive_service, challenge_module)
    unexpected, reached = await open_routes(
        archive_sender(local, "localhost:8090"),
        candidate_paths(words, ["/_admin", "/_admin/tenants", "/acme/archive"]),
        rpc_bodies(words) + [json.dumps({"retention_days": 31}).encode()],
        LOCAL_ARCHIVE_ALLOWED,
    )
    assert not unexpected, report("atp-archive", unexpected)
    assert {a.reason for a in reached} >= {"liveness", "the archive's DID document"}
    assert [t.name for t in archive_local.list_tenants(tmp_path / "data")] == ["acme"]


# -- atp-construct-host ------------------------------------------------------------

HOST_ALLOWED = [
    allowed("GET HEAD POST PUT DELETE PATCH OPTIONS", r"/healthz", "liveness"),
    # The TLS terminator in front asks, before it issues a certificate for a hostname
    # (on-demand TLS), whether the host serves it: {"known": bool} for the hostname
    # it names, which the hostname's own TLS handshake would tell as well.
    allowed("GET HEAD POST PUT DELETE PATCH OPTIONS", r"/_atp-host/tls-ask", "TLS ask"),
    # The browser's CORS preflight before it writes a credential with an upload grant:
    # it carries no data and writes nothing; the PUT itself needs the grant.
    allowed("OPTIONS", r"/_atp-host/secrets", "CORS preflight"),
]


def asgi_sender(app: Any, host: str):
    async def send(method: str, path: str, body: bytes) -> tuple[int, bytes]:
        path, _, query = path.partition("?")
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "query_string": query.encode(),
            "headers": [(b"host", host.encode()), (b"content-type", b"application/json")],
            "client": ("127.0.0.1", 1),
        }
        sent = False
        out: dict[str, Any] = {"body": b""}

        async def receive() -> dict[str, Any]:
            nonlocal sent
            if sent:
                await asyncio.sleep(3600)
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def deliver(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
            elif message["type"] == "http.response.body":
                out["body"] += message.get("body", b"")

        await app(scope, receive, deliver)
        return out["status"], out["body"]

    return send


async def test_every_host_route_is_authenticated_or_allowed(tmp_path):
    host = ConstructHost(
        tmp_path / "data",
        exchange_url=EXCHANGE,
        public_port=8443,
        upstream_host="hosted-tls.atp.internal",
        admin_token="t" * 32,
        console_origins=["http://localhost:3000"],
    )
    words = literals(host_local)
    paths = candidate_paths(words, ["/_admin", "/_admin/orgs", "/_admin/orgs/acme", "/_atp-host"])
    paths |= {"/_atp-host/tls-ask?domain=acme.localhost"}
    unexpected, reached = await open_routes(
        asgi_sender(host.asgi(), "acme.localhost:8443"),
        paths,
        [b"", b"{}", json.dumps({"name": "/atp/x/y", "value": "v"}).encode()],
        HOST_ALLOWED,
    )
    assert not unexpected, report("atp-construct-host", unexpected)
    assert {a.reason for a in reached} >= {"liveness", "CORS preflight"}
    assert not (tmp_path / "data" / "orgs").exists() or not any(
        (tmp_path / "data" / "orgs").rglob("secrets/*")
    )


CHILD_ALLOWED = [
    # A child listens on the loopback address of the supervisor's container, reached
    # by the supervisor only: whether it is ready and registered, for its supervision.
    allowed("GET HEAD POST PUT DELETE PATCH OPTIONS", r"/_atp-host/ready", "readiness"),
    *CONSTRUCT_ALLOWED,
]


class _Runtime:
    """A child's runtime as ``child_app`` uses it, around a registered Construct."""

    def __init__(self, construct: Any):
        self.construct = construct
        self.registration = None
        self.events: list[Any] = []

        class _Scheduler:
            def arm(self) -> None:
                return None

        self.scheduler = _Scheduler()

    async def ensure_started(self) -> None:
        return None

    async def handle_event(self, event: Any) -> Any:
        self.events.append(event)
        return {}


async def test_every_child_route_is_authenticated_or_allowed(construct_app):
    runtime = _Runtime(construct_app.construct)
    app = child_app(lambda: runtime, BASE.strip("/"), "c" * 32)
    messages = iter([{"type": "lifespan.startup"}])

    async def receive() -> dict[str, Any]:
        try:
            return next(messages)
        except StopIteration:
            await asyncio.sleep(3600)
            raise

    started: list[str] = []

    async def deliver(message: dict[str, Any]) -> None:
        started.append(message["type"])

    lifespan = asyncio.ensure_future(app({"type": "lifespan"}, receive, deliver))
    while "lifespan.startup.complete" not in started:
        await asyncio.sleep(0.01)
    try:
        words = literals(host_local, app_module, conversation, challenge_module)
        unexpected, reached = await open_routes(
            asgi_sender(app, "127.0.0.1"),
            construct_paths(construct_app) | candidate_paths(literals(host_local), ["/_atp-host"]),
            rpc_bodies(words),
            CHILD_ALLOWED,
        )
    finally:
        lifespan.cancel()
    assert not unexpected, report("atp-construct-host child", unexpected)
    assert "readiness" in {a.reason for a in reached}
    assert runtime.events == []  # the control route ran nothing without its token


def test_allowlists_are_explained():
    for entries in (CONSTRUCT_ALLOWED, ARCHIVE_ALLOWED, HOST_ALLOWED, CHILD_ALLOWED):
        for entry in entries:
            assert entry.reason and re.compile(entry.path)
