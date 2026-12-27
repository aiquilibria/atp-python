"""
The conversation page of a hosted Construct and its API (atp.construct.conversation;
the contract conversation_ui/HOSTED.md, version 1), end to end in process: a fake
Exchange that also publishes its key and the public read of commits, the stand-in
agents of examples/standin_agents, and a page session from a grant signed as the
Exchange signs it (the integrator's decision D3; the golden vector of the Exchange's
repository is checked here too).
"""

import asyncio
import json
import logging
import os
import stat
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from atp.construct import AgentTarget, ConstructApp, Grant, HttpRequest, TokenAccess, asgi
from atp.construct import conversation as conv
from atp.construct.conversation import (
    ConversationAgent,
    ConversationConfig,
    Conversations,
    GrantError,
    verify_grant,
)
from atp.construct.local import FileObjectStore, LocalScheduler, SQLiteKeyValueStore
from atp.construct.runtime import Construct, Settings
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.hashing import canonical_json
from atp.core.identity import parse_key_list
from atp.core.keys import SigningKey, b64url_encode

from ._world import EXCHANGE, MemoryStore
from .conftest import CONSTRUCT_HOST, StaticSecrets, make_routes

sys.path.insert(0, str(Path(__file__).parents[2] / "examples"))

from standin_agents.atp_agent import StandinAtpAgent  # noqa: E402
from standin_agents.common import ToolSpec  # noqa: E402
from standin_agents.token_agent import StandinTokenAgent  # noqa: E402

CID = "support"
ADDRESS = f"https://{CONSTRUCT_HOST}/{CID}"
ORIGIN = f"https://{CONSTRUCT_HOST}"
ORG = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
OWNER = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
OTHER = "11111111-2222-4333-8444-555555555555"
CONSOLE = "https://console.test"
NOTES = "/notes/create"
NOTE_TOOL = ToolSpec(NOTES, "create_note", {"text": "{text}"})
AGENT_HOST = "agent.test"
BOT_HOST = "bot.test"
EXCHANGE_KEY = SigningKey.generate(kid="exchange-1")
UI = Path(conv.__file__).parent / "conversation_ui"
GOLDEN = (
    Path.home()
    / "Documents/aqlbr-desktop/backend/internal/hosted/testdata/conversation_grant_v1.json"
)


def golden_path() -> Path | None:
    repo = os.environ.get("ATP_EXCHANGE_REPO")
    path = (
        Path(repo).expanduser() / "backend/internal/hosted/testdata/conversation_grant_v1.json"
        if repo
        else GOLDEN
    )
    return path if path.is_file() else None


# ---------------------------------------------------------------------------
# The world
# ---------------------------------------------------------------------------


def sign_grant(key: SigningKey = EXCHANGE_KEY, **claims: Any) -> str:
    body = canonical_json(claims).encode()
    signature = key.sign(conv.GRANT_PREFIX + body)
    return b64url_encode(body) + "." + b64url_encode(signature)


def claims_for(now: float, **change: Any) -> dict[str, Any]:
    claims = {
        "typ": conv.GRANT_TYPE,
        "v": 1,
        "iss": EXCHANGE,
        "kid": EXCHANGE_KEY.kid,
        "aud": ADDRESS,
        "org": ORG,
        "sub": OWNER,
        "construct_id": CID,
        "iat": int(now),
        "exp": int(now) + 120,
        "jti": os.urandom(16).hex(),
    }
    claims.update(change)
    return {k: v for k, v in claims.items() if v is not None}


def mount_app(router, host: str, app) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        answer = await app.handle(
            HttpRequest(request.method, request.url.path, dict(request.headers), request.content)
        )
        if answer.stream is None:
            return httpx.Response(answer.status, headers=answer.headers, content=answer.body)
        return httpx.Response(answer.status, headers=answer.headers, content=answer.stream)

    router.mount(host, handler)


@pytest.fixture
def platform(router, exchange):
    """The Exchange also publishes its key (to a holder of a credential, §11.4)."""
    exchange.exchange_keys = [EXCHANGE_KEY.to_jwk()]
    return exchange


class World:
    def __init__(self, construct, app, kv, objects, scheduler, conversations):
        self.construct = construct
        self.app = app
        self.kv = kv
        self.objects = objects
        self.scheduler = scheduler
        self.conversations = conversations


async def build(
    tmp_path, clock, agents, *, kv=None, objects=None, key=None, n=1, owner_type="user"
):
    key = key or SigningKey.generate()
    client = ATPClient(
        ATPConfig(
            api_key="test-key", exchange_url=EXCHANGE, signing_key=key, proof_ttl_seconds=3600
        )
    )
    kv = kv or SQLiteKeyValueStore(tmp_path / "kv.db", clock=clock)
    objects = objects or FileObjectStore(tmp_path / "objects", clock=clock)
    scheduler = LocalScheduler(auto=False, clock=clock)
    construct = Construct(
        client=client,
        signer=key,
        kv=kv,
        objects=objects,
        secrets=StaticSecrets({}),
        scheduler=scheduler,
        routes=agents.routes,
        settings=Settings(
            hold_seconds=0.3, retry_initial=0.02, poll_seconds=0.05, agent_commit_seconds=0.3
        ),
        clock=clock,
        proof_prefix=f"proofs/{CID}/",
    )
    await construct.start("support desk", url=ADDRESS)
    config = ConversationConfig(
        address=ADDRESS,
        construct_id=CID,
        organization_id=ORG,
        owner_type=owner_type,
        owner_user_id=OWNER,
        exchange_url=EXCHANGE,
        console_url=CONSOLE,
        agents=tuple(agents.list),
        name="Support desk",
    )
    conversations = Conversations(construct, config)
    app = ConstructApp(construct, base_path=f"/{CID}", conversations=conversations)
    return World(construct, app, kv, objects, scheduler, conversations)


class Agents:
    def __init__(self, routes, items):
        self.routes = routes
        self.list = items


@pytest.fixture
async def standin(router, platform) -> StandinAtpAgent:
    key = SigningKey.generate()
    client = ATPClient(
        ATPConfig(
            api_key="test-key", exchange_url=EXCHANGE, signing_key=key, proof_ttl_seconds=3600
        )
    )
    agent = StandinAtpAgent(client, key, MemoryStore(), tool=NOTE_TOOL)
    await agent.start("helpdesk", f"https://{AGENT_HOST}/")
    mount_app(router, AGENT_HOST, agent)
    return agent


@pytest.fixture
async def world(tmp_path, router, platform, services, clock, standin) -> World:
    target = AgentTarget(did=standin.client.did, url=f"https://{AGENT_HOST}/")
    agents = Agents(
        make_routes(services), [ConversationAgent("Helpdesk agent", target, (Grant(NOTES),))]
    )
    w = await build(tmp_path, clock, agents)
    router.mount_asgi(CONSTRUCT_HOST, asgi(w.app))
    return w


class Page:
    """A browser tab on the page: its cookie, the custom header, its own origin."""

    def __init__(self, world: World):
        self.world = world
        self.cookie: str | None = None

    def headers(self, **more: str) -> dict[str, str]:
        h = {"x-aiquilibria-conversation": "1", "origin": ORIGIN, "host": CONSTRUCT_HOST}
        if self.cookie:
            h["cookie"] = f"atp_conversation={self.cookie}"
        h.update(more)
        return {k: v for k, v in h.items() if v != ""}

    async def call(self, method: str, path: str, body: Any = None, query: str = "", **headers: str):
        data = json.dumps(body).encode() if body is not None else b""
        if body is not None:
            headers.setdefault("content-type", "application/json")
        return await self.world.app.handle(
            HttpRequest(
                method,
                f"/{CID}/conversation/api/{path}",
                self.headers(**headers),
                data,
                query=query,
            )
        )

    async def json(self, method: str, path: str, body: Any = None, query: str = ""):
        response = await self.call(method, path, body, query)
        return response.status, (json.loads(response.body) if response.body else None)

    async def open(self, grant: str) -> int:
        response = await self.call("POST", "session", {"grant": grant})
        if response.status == 204:
            cookie = response.headers["set-cookie"]
            self.cookie = cookie.split(";")[0].split("=", 1)[1]
        return response.status

    async def turn(self, text: str, conversation_id: str | None = None, *, stop_when=None):
        response = await self.call(
            "POST",
            "turns",
            {"conversation_id": conversation_id, "text": text},
            accept="text/event-stream",
        )
        if response.stream is None:
            return response, []
        events = []
        buffer = b""
        async for chunk in response.stream:
            buffer += chunk
            while b"\n\n" in buffer:
                block, buffer = buffer.split(b"\n\n", 1)
                lines = block.decode().split("\n")
                if all(line.startswith(":") for line in lines):
                    continue
                event = next(line[7:] for line in lines if line.startswith("event: "))
                data = json.loads(next(line[6:] for line in lines if line.startswith("data: ")))
                events.append((event, data))
                if stop_when is not None and event == "view" and await stop_when(data):
                    stop_when = None
        return response, events


async def opened(world: World, clock, **change: Any) -> Page:
    page = Page(world)
    assert await page.open(sign_grant(**claims_for(clock(), **change))) == 204
    return page


def last_view(events):
    return [d for e, d in events if e == "view"][-1]


def turns_of(view):
    return [i for i in view["items"] if i["kind"] == "turn"]


# ---------------------------------------------------------------------------
# The grant
# ---------------------------------------------------------------------------


@pytest.mark.skipif(golden_path() is None, reason="the Exchange's golden vector is not here")
def test_the_golden_vector_verifies_and_its_seven_invalid_grants_are_refused():
    golden = json.loads(golden_path().read_text())  # type: ignore[union-attr]
    claims = golden["claims"]
    keys = parse_key_list({"keys": [golden["public_key"]]})
    assert canonical_json(claims) == golden["claims_canonical"]
    config = ConversationConfig(
        address=claims["aud"],
        construct_id=claims["construct_id"],
        organization_id=claims["org"],
        owner_type="user",
        owner_user_id=claims["sub"],
        exchange_url=claims["iss"],
    )
    now = claims["iat"] + 10
    assert verify_grant(golden["grant"], config=config, keys=keys, now=now) == claims
    assert len(golden["invalid"]) == 7
    for case in golden["invalid"]:
        with pytest.raises(GrantError) as refused:
            verify_grant(case["grant"], config=config, keys=keys, now=now)
        assert refused.value.code == "grant_invalid", case["name"]
    # Time, audience, and principal, with the golden grant itself.
    for when in (claims["exp"] + 61, claims["iat"] - 61):
        with pytest.raises(GrantError, match="validity") as refused:
            verify_grant(golden["grant"], config=config, keys=keys, now=when)
        assert refused.value.code == "grant_expired"
    assert verify_grant(golden["grant"], config=config, keys=keys, now=claims["exp"] + 59)
    elsewhere = ConversationConfig(
        **{**config.__dict__, "address": "https://acme.aiquilibria.net/other"}
    )
    with pytest.raises(GrantError) as refused:
        verify_grant(golden["grant"], config=elsewhere, keys=keys, now=now)
    assert refused.value.code == "grant_audience"
    someone = ConversationConfig(**{**config.__dict__, "owner_user_id": OTHER})
    with pytest.raises(GrantError) as refused:
        verify_grant(golden["grant"], config=someone, keys=keys, now=now)
    assert refused.value.code == "not_allowed"
    shared = ConversationConfig(**{**someone.__dict__, "owner_type": "shared"})
    assert verify_grant(golden["grant"], config=shared, keys=keys, now=now)


def test_grants_refused_for_their_form_lifetime_and_issuer(clock):
    config = ConversationConfig(ADDRESS, CID, ORG, "user", OWNER, EXCHANGE)
    keys = parse_key_list({"keys": [EXCHANGE_KEY.to_jwk()]})
    now = clock()

    def code(grant: Any) -> str:
        with pytest.raises(GrantError) as refused:
            verify_grant(grant, config=config, keys=keys, now=now)
        return refused.value.code

    assert verify_grant(sign_grant(**claims_for(now)), config=config, keys=keys, now=now)
    assert code(None) == code("") == code("a.b.c") == code("a b") == "grant_invalid"
    assert code(sign_grant(**claims_for(now, exp=int(now) + 301))) == "grant_invalid"
    assert code(sign_grant(**claims_for(now, iss="https://other.test"))) == "grant_invalid"
    assert code(sign_grant(**claims_for(now, jti="short"))) == "grant_invalid"
    assert code(sign_grant(**claims_for(now, v=True))) == "grant_invalid"
    assert code(sign_grant(**claims_for(now, construct_id="other"))) == "grant_audience"
    assert code(sign_grant(**claims_for(now, org=OTHER))) == "not_allowed"
    assert (
        code(sign_grant(SigningKey.generate(kid="exchange-1"), **claims_for(now)))
        == "grant_invalid"
    )
    unknown = sign_grant(SigningKey.generate(kid="exchange-9"), **claims_for(now, kid="exchange-9"))
    with pytest.raises(GrantError) as refused:
        verify_grant(unknown, config=config, keys=keys, now=now)
    assert refused.value.unknown_kid
    # Not the canonical form of the claims: refused, though signed.
    claims = claims_for(now)
    body = json.dumps(claims, indent=1).encode()
    loose = b64url_encode(body) + "." + b64url_encode(EXCHANGE_KEY.sign(conv.GRANT_PREFIX + body))
    assert code(loose) == "grant_invalid"


async def test_a_page_session_from_a_grant_and_the_grants_refused(world, clock):
    page = Page(world)
    # Fail closed: no page session, every call 401 with the console's addresses.
    for method, path in (
        ("GET", "state"),
        ("GET", "conversations/abc"),
        ("POST", "turns"),
        ("POST", "conversations/abc/stop"),
        ("DELETE", "session"),
    ):
        status, body = await page.json(method, path, {} if method == "POST" else None)
        assert status == 401 and body["error"]["code"] == "no_session", (method, path)
        assert body["console"]["platform"] == f"{CONSOLE}/"
    now = clock()
    refused = {
        "expired": (claims_for(now - 400, exp=int(now) - 280), "grant_expired"),
        "audience": (claims_for(now, aud=f"https://{CONSTRUCT_HOST}/other"), "grant_audience"),
        "not allowed": (claims_for(now, sub=OTHER), "not_allowed"),
        "another organization": (claims_for(now, org=OTHER), "not_allowed"),
    }
    for name, (claims, code) in refused.items():
        response = await page.call("POST", "session", {"grant": sign_grant(**claims)})
        assert response.status == 401, name
        assert json.loads(response.body)["error"]["code"] == code, name
        assert "set-cookie" not in response.headers
    grant = sign_grant(**claims_for(now))
    assert await page.open(grant) == 204
    cookie = page.cookie
    assert cookie and len(cookie) == 43  # 256 bits, base64url
    response = await Page(world).call("POST", "session", {"grant": grant})
    assert json.loads(response.body)["error"]["code"] == "grant_replayed"
    # Only the hash of the cookie is stored.
    assert world.kv.get(conv.PAGE_KEY + conv._digest(cookie)) is not None
    assert world.kv.get(conv.PAGE_KEY + cookie) is None
    status, state = await page.json("GET", "state")
    assert status == 200 and state["contract"] == 2
    assert state["construct"] == {
        "id": CID,
        "name": "Support desk",
        "agent": "Helpdesk agent",
        "status": "ready",
        "model_conversation": "agent",
        "tools": "carried",
    }
    assert "exchange" not in state  # the page connects to the Construct only
    system = world.construct.system_id
    assert state["console"] == {
        "platform": f"{CONSOLE}/",
        "settings": f"{CONSOLE}/constructs/{system}",
        "limits": f"{CONSOLE}/organization?view=usage",
        "construct": f"{CONSOLE}/constructs/{system}",
    }
    # Sign out: the cookie cleared, the session gone.
    response = await page.call("DELETE", "session")
    assert response.status == 204 and "Max-Age=0" in response.headers["set-cookie"]
    assert (await page.json("GET", "state"))[0] == 401


async def test_the_exchanges_keys_are_read_with_the_constructs_credential(
    world, platform, router, clock
):
    """Spec v0.3 §4.6, §11.4: an Exchange MAY serve its countersignature keys only with
    its credential, and this one does. The Construct reads them with its API key; when the Exchange refuses
    it, no grant is verified and no page session opens (503), never one unverified."""
    before = len(router.requests)
    assert await Page(world).open(sign_grant(**claims_for(clock()))) == 204
    reads = [r for r in router.requests[before:] if r.url.path == "/api/v1/exchange/keys"]
    assert reads and reads[0].headers["authorization"] == "Bearer test-key"

    platform.api_keys = {"another-key"}
    world.conversations._keys = None  # read the keys again
    page = Page(world)
    response = await page.call("POST", "session", {"grant": sign_grant(**claims_for(clock()))})
    assert response.status == 503
    assert json.loads(response.body)["error"]["code"] == "not_serving"
    assert "set-cookie" not in response.headers


async def test_the_cookie_and_the_lifetimes_of_a_page_session(world, clock):
    page = Page(world)
    response = await page.call("POST", "session", {"grant": sign_grant(**claims_for(clock()))})
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("atp_conversation=")
    for part in (f"Path=/{CID}/", "HttpOnly", "Secure", "SameSite=Strict", "Max-Age=28800"):
        assert part in cookie
    assert response.headers["cache-control"] == "no-store"
    page.cookie = cookie.split(";")[0].split("=", 1)[1]
    # Idle for an hour: ended. Each call renews the idle time.
    clock.advance(3000)
    assert (await page.json("GET", "state"))[0] == 200
    clock.advance(3000)
    assert (await page.json("GET", "state"))[0] == 200
    clock.advance(3601)
    assert (await page.json("GET", "state"))[0] == 401
    # Eight hours at most, however active.
    page = await opened(world, clock)
    for _ in range(9):
        clock.advance(3500)
        status = (await page.json("GET", "state"))[0]
    assert status == 401


async def test_the_custom_header_and_the_origin_are_required(world, clock):
    page = await opened(world, clock)
    for headers in ({"x-aiquilibria-conversation": ""}, {"origin": "https://evil.test"}):
        response = await page.call("GET", "state", **headers)
        assert response.status == 403, headers
        assert json.loads(response.body)["error"]["code"] == "csrf"
    # No CORS preflight is answered.
    response = await page.call("OPTIONS", "state", **{"x-aiquilibria-conversation": ""})
    assert response.status == 403 and not any(
        k.startswith("access-control") for k in response.headers
    )
    # A grant handed over without the header is refused too.
    response = await Page(world).call(
        "POST",
        "session",
        {"grant": sign_grant(**claims_for(clock()))},
        **{"x-aiquilibria-conversation": ""},
    )
    assert response.status == 403
    assert (await page.call("GET", "state", origin="")).status == 200  # no Origin: same-origin GET


# ---------------------------------------------------------------------------
# The page's files
# ---------------------------------------------------------------------------

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


async def test_the_page_and_its_files_with_their_headers(world):
    async def get(path: str, method: str = "GET"):
        return await world.app.handle(HttpRequest(method, f"/{CID}/conversation{path}", {}, b""))

    moved = await get("")
    assert moved.status == 308 and moved.headers["location"] == f"/{CID}/conversation/"
    files = {
        "/": ("text/html; charset=utf-8", "hosted.html"),
        "/hosted.js": ("text/javascript; charset=utf-8", "hosted.js"),
        "/app.js": ("text/javascript; charset=utf-8", "app.js"),
        "/transport-http.js": ("text/javascript; charset=utf-8", "transport-http.js"),
        "/markdown.js": ("text/javascript; charset=utf-8", "markdown.js"),
        "/icons.js": ("text/javascript; charset=utf-8", "icons.js"),
        "/theme.js": ("text/javascript; charset=utf-8", "theme.js"),
        "/app.css": ("text/css; charset=utf-8", "app.css"),
        "/fonts/inter-latin.woff2": ("font/woff2", "fonts/inter-latin.woff2"),
        "/fonts/OFL.txt": ("text/plain; charset=utf-8", "fonts/OFL.txt"),
    }
    for path, (content_type, name) in files.items():
        response = await get(path)
        assert response.status == 200, path
        assert response.headers["content-type"] == content_type
        assert response.body == (UI / name).read_bytes()
    head = await get("/app.js", "HEAD")
    assert head.status == 200 and head.body == b""
    for path in ("/HOSTED.md", "/SOURCE", "/../app.py", "/fonts/../SOURCE", "/nope.js", "/api"):
        response = await get(path)
        assert response.status in (403, 404), path
    assert (await get("/app.js", "POST")).status == 405
    # Every page response carries the policy, whatever its status.
    for path in ("", "/", "/app.css", "/fonts/inter-latin.woff2", "/HOSTED.md"):
        response = await get(path)
        assert response.headers["content-security-policy"] == CSP, path
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["x-content-type-options"] == "nosniff"
    # Without configuration the Construct serves no conversation page.
    bare = ConstructApp(world.construct, base_path=f"/{CID}", conversations=False)
    response = await bare.handle(HttpRequest("GET", f"/{CID}/conversation/", {}, b""))
    assert response.status == 404


async def test_the_api_answers_with_its_headers(world, clock):
    page = await opened(world, clock)
    response = await page.call("GET", "state")
    for name, value in (
        ("cache-control", "no-store"),
        ("content-type", "application/json"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ):
        assert response.headers[name] == value


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------


async def test_a_conversation_of_several_turns_with_a_tool(world, clock, platform, standin):
    standin.delay = 0.1  # the answer in three messages, a tenth of a second apart
    page = await opened(world, clock)
    response, events = await page.turn("hello there")
    assert response.status == 200
    assert response.headers["content-type"] == "text/event-stream"
    assert response.headers["cache-control"] == "no-store"
    first = events[0][1]
    assert events[0][0] == "view" and first["status"] == "working"
    (turn,) = turns_of(first)
    assert turn["working"] and turn["request"] == "hello there"
    assert events[-1][0] == "end"
    view = last_view(events)
    conversation_id = view["id"]
    assert events[-1][1] == {"conversation_id": conversation_id, "version": view["version"]}
    versions = [d["version"] for e, d in events if e == "view"]
    assert versions == sorted(set(versions))  # one version per view, increasing
    assert any(
        (t := turns_of(d)) and t[0]["working"] and t[0]["tools"] for e, d in events if e == "view"
    )
    # The answer as it is written (display only), then the recorded answer.
    previews = [turns_of(d)[0]["preview"] for e, d in events if e == "view"]
    assert any(p and p.startswith("Echo:") for p in previews)
    standin.delay = 0.0
    (done,) = turns_of(view)
    assert view["status"] == "idle" and not view["flagged"]
    assert done["answer"] == "Echo: hello there" and done["error"] is None
    assert done["commit"] == "green" and done["integrity"] == "green"
    (tool,) = done["tools"]
    assert tool["name"] == "create_note" and tool["server"] == NOTES
    assert tool["state"] == "committed" and tool["kind"] == "carried"
    # A signed call: verifiable by other parties, so no "integrity" on the tool entry.
    assert "integrity" not in tool
    assert all(
        "integrity" not in t
        for e, d in events
        if e == "view"
        for u in turns_of(d)
        for t in u["tools"]
    )
    assert "hello there" in tool["request"] and "noted: hello there" in tool["result"]
    # Only the tool's arguments: never the request context the use records (ids).
    assert "requester_system_uri" not in tool["request"] and "caller_task_id" not in tool["request"]
    assert "_meta" not in tool["request"]
    # Nothing of the protocol on the page: no hash, no Task id (but in the record link).
    record = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    r1 = record["requests"][0]["task_id"]
    text = json.dumps({k: v for k, v in view.items() if k != "record_url"})
    assert r1 not in text.replace(done["record_url"], "")
    assert "sha256:" not in text
    # A second request in the same conversation: a Task of its own, continuing the first.
    _, events = await page.turn("and again", conversation_id)
    view = last_view(events)
    assert [t["answer"] for t in turns_of(view)] == ["Echo: hello there", "Echo: and again"]
    assert [i["kind"] for i in view["items"]] == ["turn", "turn"]  # no divider
    record = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    assert len(record["requests"]) == 2 and "sessions" not in record
    r2 = record["requests"][1]["task_id"]
    assert r2 != r1 and world.construct.is_committed(r1) and world.construct.is_committed(r2)
    # The request is not kept in the conversation's record once it is recorded.
    assert all("request" not in t for t in record["requests"])
    status, state = await page.json("GET", "state")
    assert [(c["id"], c["title"], c["working"]) for c in state["conversations"]] == [
        (conversation_id, "hello there", False)
    ]
    # Another principal does not see it.
    shared = await build_shared(world, clock)
    other = await opened(shared, clock, sub=OTHER)
    assert (await other.json("GET", f"conversations/{conversation_id}", query="known=-1"))[0] == 404
    assert (await other.json("GET", "state"))[1]["conversations"] == []


async def build_shared(world: World, clock) -> World:
    """The same Construct, configured as shared (any member of the organization)."""
    config = ConversationConfig(**{**world.conversations.config.__dict__, "owner_type": "shared"})
    conversations = Conversations(world.construct, config)
    app = ConstructApp(world.construct, base_path=f"/{CID}", conversations=conversations)
    return World(world.construct, app, world.kv, world.objects, world.scheduler, conversations)


async def test_view_versions_and_the_long_poll(world, clock, monkeypatch):
    monkeypatch.setattr(conv, "LONG_POLL_SECONDS", 0.6)
    page = await opened(world, clock)
    _, events = await page.turn("first")
    conversation_id = last_view(events)["id"]
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    assert status == 200 and view["version"] == last_view(events)["version"]
    # Same version: answered after the poll's time with the same view.
    started = asyncio.get_running_loop().time()
    status, again = await page.json(
        "GET", f"conversations/{conversation_id}", query=f"known={view['version']}"
    )
    assert asyncio.get_running_loop().time() - started >= 0.5
    assert again["version"] == view["version"]
    # A change answers the poll at once.
    poll = asyncio.ensure_future(
        page.json("GET", f"conversations/{conversation_id}", query=f"known={view['version']}")
    )
    await asyncio.sleep(0.05)
    await page.turn("second", conversation_id)
    status, changed = await poll
    assert changed["version"] > view["version"]
    assert (await page.json("GET", f"conversations/{conversation_id}", query="known=x"))[0] == 400
    assert (await page.json("GET", "conversations/bad*id", query="known=-1"))[0] == 400
    assert (await page.json("GET", "conversations/nope", query="known=-1"))[0] == 404


async def test_requests_refused_before_a_turn_begins(world, clock):
    page = await opened(world, clock)
    for body, status, code in (
        ({"conversation_id": None}, 400, "invalid"),
        ({"conversation_id": None, "text": "  "}, 400, "invalid"),
        ({"conversation_id": None, "text": "x" * 100_001}, 413, "too_long"),
        ({"conversation_id": "nope", "text": "hi"}, 404, "not_found"),
    ):
        response = await page.call("POST", "turns", body)
        assert response.status == status and json.loads(response.body)["error"]["code"] == code


async def test_stop_ends_the_turn_and_the_conversation_goes_on(world, clock, standin):
    page = await opened(world, clock)
    standin.gate = asyncio.Event()
    asked = []

    async def stop_when(view):
        turn = turns_of(view)[0]
        if turn["working"] and turn["tools"] and turn["tools"][0]["state"] == "committed":
            status, body = await page.json("POST", f"conversations/{view['id']}/stop", {})
            asked.append((status, body))
            return True
        return False

    _, events = await page.turn("never finished", stop_when=stop_when)
    assert asked == [(202, {})]
    assert events[-1][0] == "end"
    view = last_view(events)
    (turn,) = turns_of(view)
    assert view["status"] == "idle" and not turn["working"]
    assert turn["error"] == "The request was stopped." and turn["answer"] is None
    assert turn["tools"][0]["state"] == "committed"  # what was done stays
    standin.gate = None
    _, events = await page.turn("now answer", view["id"])
    assert turns_of(last_view(events))[1]["answer"] == "Echo: now answer"
    # A stop with no turn under way answers 202 too.
    assert await page.json("POST", f"conversations/{view['id']}/stop", {}) == (202, {})


async def test_leaving_the_stream_does_not_stop_the_turn(world, clock, standin):
    page = await opened(world, clock)
    standin.gate = asyncio.Event()
    response = await page.call(
        "POST", "turns", {"conversation_id": None, "text": "keep going"}, accept="text/event-stream"
    )
    first = await response.stream.__anext__()
    conversation_id = json.loads(first.decode().split("data: ", 1)[1])["id"]
    await response.stream.aclose()  # the tab closed
    await asyncio.sleep(0.2)
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    assert view["status"] == "working"
    # The page opened again lists it as working.
    status, state = await page.json("GET", "state")
    assert state["conversations"][0]["working"] is True
    busy = await page.call("POST", "turns", {"conversation_id": conversation_id, "text": "more"})
    assert busy.status == 409 and json.loads(busy.body)["error"]["code"] == "busy"
    standin.gate.set()
    await world.app.settle()
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (turn,) = turns_of(view)
    assert view["status"] == "idle" and turn["answer"] == "Echo: keep going"
    assert turn["integrity"] == "green"


async def test_one_task_per_request_committed_when_the_answer_is_verified(
    world, clock, platform, standin
):
    """§8.5: each request of the principal is one Task R, opened on the request and
    committed when the agent's answer is verified; nothing stays open between requests,
    close has nothing to do, and the next R lists the one before as a dependency."""
    page = await opened(world, clock)
    _, events = await page.turn("note this")
    conversation_id = last_view(events)["id"]
    record = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    r1 = record["requests"][0]["task_id"]
    # Committed already: no close, no idle period.
    assert world.construct.task_record(r1)["state"] == "closed"
    assert world.construct.is_committed(r1)
    # No records are served to the page: the Construct verifies them.
    response = await page.call("GET", f"conversations/{conversation_id}/turns/1/records")
    assert response.status == 404
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (turn,) = turns_of(view)
    assert view["status"] == "idle" and turn["integrity"] == "green" and turn["turn"] == 1
    assert turn["commit"] == "green" and not turn["uncommitted"]
    # R records the agent's answer as received and lists the agent's Task (§8.5).
    proof = await world.construct.proofs.get_record(r1)
    r1_sketch = platform.sketch(world.construct.system_id, r1)
    [agent_dep] = r1_sketch["dependencies"]
    assert agent_dep["system_uri"] == standin.system_uri
    assert agent_dep["evaluations"][0]["evaluation_result"] == "verified"
    assert r1_sketch["atp_metadata"]["context"] == {}
    response_received = proof["outcome"]["result"]["response"]
    assert response_received["atp_metadata"]["responder_task_id"] == agent_dep["task_id"]
    # The agent's Task names R, lists the Task recorded for its call, and no earlier Task.
    agent_sketch = platform.sketch(standin.client.system_id, agent_dep["task_id"])
    assert agent_sketch["atp_metadata"]["context"] == {
        "invoked_by": {"system_uri": world.construct.system_uri, "task_id": r1}
    }
    [call_task] = [u["task_id"] for u in world.construct.task_record(r1)["uses"]]
    assert [d["task_id"] for d in agent_sketch["dependencies"]] == [call_task]
    # Nothing to close (contract 2 has no close): the API does not know it.
    status, body = await page.json("POST", f"conversations/{conversation_id}/close", {})
    assert status == 404 and body["error"]["code"] == "not_found"
    # The next request: a new R continuing r1, which it lists first (§8.5).
    _, events = await page.turn("after that", conversation_id)
    view = last_view(events)
    assert [i["kind"] for i in view["items"]] == ["turn", "turn"]
    # `turn` is 1 when R lists the agent's Task (HOSTED.md): each R invokes the agent once.
    assert [t["turn"] for t in turns_of(view)] == [1, 1]
    assert [t["n"] for t in turns_of(view)] == [1, 2]
    record = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    r2 = record["requests"][1]["task_id"]
    assert world.construct.task_record(r2)["continues"] == r1
    r2_sketch = platform.sketch(world.construct.system_id, r2)
    assert [d["task_id"] for d in r2_sketch["dependencies"]][0] == r1
    assert len(r2_sketch["dependencies"]) == 2  # [R_1, A_2]
    # The second agent Task does not list the first (§8.5).
    second_agent = r2_sketch["dependencies"][1]["task_id"]
    assert agent_dep["task_id"] not in [
        d["task_id"]
        for d in platform.sketch(standin.client.system_id, second_agent)["dependencies"]
    ]


async def test_no_idle_close_and_no_scheduled_event_between_requests(world, clock, platform):
    page = await opened(world, clock)
    _, events = await page.turn("before the pause")
    conversation_id = last_view(events)["id"]
    first = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value["requests"][0]["task_id"]
    # Nothing is scheduled for a request once its Task is committed.
    assert not [name for name in world.scheduler.pending if first in name]
    assert not [n for n in world.scheduler.pending if n.startswith("session")]
    clock.advance(301)
    assert await world.scheduler.run_due() == 0
    _, events = await page.turn("after the pause", conversation_id)
    view = last_view(events)
    assert [t["answer"] for t in turns_of(view)] == [
        "Echo: before the pause",
        "Echo: after the pause",
    ]
    second = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value["requests"][1]["task_id"]
    sketch = platform.sketch(world.construct.system_id, second)
    assert sketch["dependencies"][0]["task_id"] == first


async def test_a_restart_mid_turn_and_the_conversation_continues(
    world, clock, tmp_path, router, standin
):
    page = await opened(world, clock)
    gate = standin.gate = asyncio.Event()
    seen = asyncio.Event()

    async def tool_done(view):
        turn = turns_of(view)[0]
        if turn["tools"] and turn["tools"][0]["state"] == "committed":
            seen.set()
            return True
        return False

    streaming = asyncio.ensure_future(page.turn("crash here", stop_when=tool_done))
    await asyncio.wait_for(seen.wait(), 10)
    # The instance stops; a new one starts on the same stores (the organization's).
    old = world
    target = AgentTarget(did=standin.client.did, url=f"https://{AGENT_HOST}/")
    agents = Agents(
        old.construct.routes, [ConversationAgent("Helpdesk agent", target, (Grant(NOTES),))]
    )
    new = await build(
        tmp_path, clock, agents, kv=old.kv, objects=old.objects, key=old.construct.signer
    )
    router.mount_asgi(CONSTRUCT_HOST, asgi(new.app))
    done = await new.construct.recover_streams(orphaned=True)
    assert len(done) == 1  # the request's R, committed as interrupted
    page.world = new
    status, state = await page.json("GET", "state")  # the page session survives the restart
    assert status == 200
    conversation_id = state["conversations"][0]["id"]
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (turn,) = turns_of(view)
    assert view["status"] == "idle" and not turn["working"]
    assert turn["error"] == "The request was interrupted before the agent answered."
    # Nothing of the agent's to commit: a final state, and no number.
    assert turn["commit"] == turn["integrity"] == "none" and turn["turn"] is None
    record = new.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    r1 = record["requests"][0]["task_id"]
    assert new.construct.is_committed(r1)  # every R is committed
    proof = await new.construct.proofs.get_record(r1)
    assert proof["outcome"]["error"]["code"] == "stream_interrupted"
    standin.gate = None
    _, events = await page.turn("after the restart", conversation_id)
    view = last_view(events)
    assert turns_of(view)[1]["answer"] == "Echo: after the restart"
    record = new.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    assert len(record["requests"]) == 2
    assert new.construct.task_record(record["requests"][1]["task_id"])["continues"] == r1
    # The old instance's request, released, finds its R already committed.
    gate.set()
    await asyncio.wait_for(old.app.settle(), 10)
    streaming.cancel()
    await asyncio.gather(streaming, return_exceptions=True)
    assert new.construct.task_record(r1)["state"] == "closed"


async def test_history_is_verified_each_time_it_is_read(world, clock, tmp_path):
    page = await opened(world, clock)
    _, events = await page.turn("remember this")
    conversation_id = last_view(events)["id"]
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    assert not view["flagged"] and turns_of(view)[0]["integrity"] == "green"
    index = world.kv.get(f"{conv.TRANSCRIPT_KEY}{conversation_id}:1").value
    path = Path(world.objects.root) / index["key"]
    original = path.read_bytes()

    def rewrite(data: bytes) -> None:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        path.write_bytes(data)

    # A transcript changed in storage: its hash is not the one written.
    rewrite(original.replace(b"Echo: remember this", b"Echo: forget this!!"))
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    assert view["flagged"] and turns_of(view)[0]["integrity"] == "red"
    # Changed with its recorded hash too: the agent's commit at the Exchange disagrees.
    forged = original.replace(b"Echo: remember this", b"Echo: forget this!!")
    import hashlib

    world.kv.put(
        f"{conv.TRANSCRIPT_KEY}{conversation_id}:1",
        {**index, "sha256": hashlib.sha256(forged).hexdigest()},
        expect=world.kv.get(f"{conv.TRANSCRIPT_KEY}{conversation_id}:1").version,
    )
    rewrite(forged)
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (turn,) = turns_of(view)
    assert view["flagged"] and turn["integrity"] == "red"
    assert turn["answer"] == "Echo: remember this"  # R's record is shown, and flagged
    # Put back: verified again.
    world.kv.put(
        f"{conv.TRANSCRIPT_KEY}{conversation_id}:1",
        index,
        expect=world.kv.get(f"{conv.TRANSCRIPT_KEY}{conversation_id}:1").version,
    )
    rewrite(original)
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    assert not view["flagged"] and turns_of(view)[0]["integrity"] == "green"
    # R's own Proof changed in the Construct's store: it no longer matches its commit.
    task_id = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value["requests"][0]["task_id"]
    stored = await world.construct.proofs.get_record(task_id)
    forged_proof = json.loads(json.dumps(stored))
    forged_proof["outcome"]["result"]["response"]["text"] = "Echo: forget this!!"
    original_get = world.construct.proofs.get_record

    async def forged_get(tid):
        return forged_proof if tid == task_id else await original_get(tid)

    world.construct.proofs.get_record = forged_get  # type: ignore[method-assign]
    world.conversations._commits.clear()
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    assert view["flagged"] and turns_of(view)[0]["integrity"] == "red"
    world.construct.proofs.get_record = original_get  # type: ignore[method-assign]


async def test_a_transcript_gone_the_answer_is_read_from_rs_record(world, clock):
    page = await opened(world, clock)
    _, events = await page.turn("from the agent")
    conversation_id = last_view(events)["id"]
    key = f"{conv.TRANSCRIPT_KEY}{conversation_id}:1"
    item = world.kv.get(key)
    world.kv.put(key, item.value, expect=item.version, expires_at=clock() - 1)  # expired
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (turn,) = turns_of(view)
    assert turn["answer"] == "Echo: from the agent" and turn["integrity"] == "green"


async def test_a_turn_the_agent_did_not_commit_shows_the_answer_r_records(
    world, clock, platform, standin
):
    """§8.2: the agent answers without committing; after the bound (0.3 s here) R records
    the answer as received, lists the agent's Task with Integrity compromised, reports
    it, and is committed: the request shows the answer, red, not flagged."""
    page = await opened(world, clock)
    _, events = await page.turn("one")
    conversation_id = last_view(events)["id"]
    _, events = await page.turn("two [nocommit]", conversation_id)
    record = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    r2 = record["requests"][1]["task_id"]
    assert world.construct.is_committed(r2)  # every R is committed, without a close
    status, view = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (first, second) = turns_of(view)
    assert first["integrity"] == "green" and first["turn"] == 1
    assert second["uncommitted"] and second["integrity"] == "red"
    assert second["commit"] == "green" and second["turn"] == 1
    assert second["answer"] == "Echo: two [nocommit]"
    assert not view["flagged"]
    [uncommitted] = standin.uncommitted
    r2_sketch = platform.sketch(world.construct.system_id, r2)
    entry = next(d for d in r2_sketch["dependencies"] if d["task_id"] == uncommitted)
    assert entry["evaluations"][0]["evaluation_result"] == "compromised"
    assert any(
        a["assessed_task_id"] == uncommitted and a["assessment"] == "compromised"
        for a in platform.assessments
    )


async def test_a_conversation_with_an_agent_with_token_access(
    tmp_path, router, platform, services, clock
):
    bot = StandinTokenAgent(tool=NOTE_TOOL)
    mount_app(router, BOT_HOST, bot)
    target = AgentTarget(url=f"https://{BOT_HOST}/", token=TokenAccess("Support bot"))
    agents = Agents(
        make_routes(services), [ConversationAgent("Support bot", target, (Grant(NOTES),))]
    )
    world = await build(tmp_path, clock, agents)
    router.mount_asgi(CONSTRUCT_HOST, asgi(world.app))
    page = await opened(world, clock)
    _, events = await page.turn("hello bot")
    view = last_view(events)
    (turn,) = turns_of(view)
    assert turn["answer"] == "Echo: hello bot" and turn["tools"][0]["state"] == "committed"
    # A call made with a token: recorded by the Construct for an agent outside ATP, no
    # other party can verify it; neutral, while the request runs and once it is done.
    assert [t["integrity"] for t in turn["tools"]] == ["neutral"]
    running = [t for e, d in events if e == "view" for u in turns_of(d) for t in u["tools"]]
    assert running and all(t["integrity"] == "neutral" for t in running)
    # R records the answer and is committed when the request ends (no close). Served
    # with a token, R itself is recorded by the Construct for an agent outside ATP:
    # its integrity is neutral too, never a problem, and the conversation not flagged.
    assert turn["commit"] == "green" and turn["integrity"] == "neutral"
    assert not view["flagged"]
    # Read again from storage (not the cached view): the same.
    status, again = await page.json("GET", f"conversations/{view['id']}", query="known=-1")
    assert status == 200
    (read,) = turns_of(again)
    assert read["integrity"] == "neutral" and read["commit"] == "green"
    assert not again["flagged"]
    token = bot.requests[-1].metadata["mcp_servers"][0]["authorization_token"]
    # The token-access shape (§8.5): the call's Task names R; R lists it.
    task_id = world.kv.get(conv.CONVERSATION_KEY + view["id"]).value["requests"][0]["task_id"]
    [call_task] = [u["task_id"] for u in world.construct.task_record(task_id)["uses"]]
    r_sketch = platform.sketch(world.construct.system_id, task_id)
    assert [d["task_id"] for d in r_sketch["dependencies"]] == [call_task]
    call_sketch = platform.sketch(world.construct.system_id, call_task)
    assert call_sketch["atp_metadata"]["context"]["invoked_by"]["task_id"] == task_id
    # The token is in no transcript, no record, no view.
    index = world.kv.get(f"{conv.TRANSCRIPT_KEY}{view['id']}:1").value
    stored = (Path(world.objects.root) / index["key"]).read_text()
    assert token not in stored and token not in json.dumps(view)
    assert turn["turn"] == 1
    # A record that does not match is red and flagged, served with a token or not.
    path = Path(world.objects.root) / index["key"]
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    path.write_bytes(path.read_bytes().replace(b"Echo: hello bot", b"Echo: hello you"))
    status, changed = await page.json("GET", f"conversations/{view['id']}", query="known=-1")
    assert changed["flagged"] and turns_of(changed)[0]["integrity"] == "red"


def test_a_lenient_token_only_where_the_organization_enabled_it():
    entry = {"name": "bot", "url": "https://bot.test/", "token": {"label": "bot", "lenient": True}}
    assert ConversationAgent.from_json(entry, lenient_allowed=False).target.token.lenient is False
    assert ConversationAgent.from_json(entry, lenient_allowed=True).target.token.lenient is True
    strict = {"name": "bot", "url": "https://bot.test/", "token": {"label": "bot"}}
    assert ConversationAgent.from_json(strict, lenient_allowed=True).target.token.lenient is False


def test_the_configuration_from_the_environment():
    env = {
        "ATP_CONSTRUCT_URL": ADDRESS + "/",
        "ATP_ORGANIZATION_ID": ORG,
        "ATP_CONSTRUCT_OWNER_USER_ID": OWNER,
        "ATP_EXCHANGE_URL": "http://backend:8080",
        "ATP_EXCHANGE_PUBLIC_URL": "https://exchange.example/",
        "ATP_CONSOLE_URL": "https://console.example/",
        "ATP_CONSTRUCT_NAME": "Support desk",
        "ATP_CONSTRUCT_AGENTS": json.dumps(
            [
                {
                    "name": "Helpdesk",
                    "did": "did:web:x",
                    "url": "https://agent.example/",
                    "transport": "a2a",
                    "grants": [{"cmd": "/notes", "pol": []}],
                }
            ]
        ),
    }
    config = ConversationConfig.from_env(env)
    assert config is not None
    assert (
        config.address == ADDRESS
        and config.construct_id == CID
        and config.cookie_path == f"/{CID}/"
    )
    assert config.exchange_url == "https://exchange.example"
    assert "connect-src 'self';" in config.csp
    assert config.owner_type == "user" and config.owner_user_id == OWNER
    (agent,) = config.agents
    assert agent.name == "Helpdesk" and agent.target.transport == "a2a"
    assert agent.grants == (Grant("/notes"),)
    assert ConversationConfig.from_env({"ATP_CONSTRUCT_URL": ADDRESS}) is None
    # The Exchange's shape of a Construct's agents: no name or grants; one without a url
    # (a local agent) is not offered, the others are.
    env["ATP_CONSTRUCT_AGENTS"] = json.dumps(
        [
            {"local": {"program": "claude-code", "session": "reported"}},
            {"token": {"label": "Support bot", "lenient": False}, "url": "https://bot.example/"},
        ]
    )
    (agent,) = ConversationConfig.from_env(env).agents  # type: ignore[union-attr]
    assert agent.name == "Support bot" and agent.grants == (Grant("/"),)
    assert agent.target.token == TokenAccess("Support bot")


async def test_no_grant_and_no_cookie_in_the_logs(world, clock, caplog):
    caplog.set_level(logging.DEBUG)
    grant = sign_grant(**claims_for(clock()))
    page = Page(world)
    assert await page.open(grant) == 204
    await page.open(grant)  # replayed: refused, and logged without the grant
    await page.open(grant[:-4] + "AAAA")
    _, events = await page.turn("a private request")
    await page.json("GET", f"conversations/{last_view(events)['id']}", query="known=-1")
    text = caplog.text
    head, _, tail = grant.partition(".")
    assert head not in text and tail[:200] not in text
    assert page.cookie and page.cookie not in text
    assert "a private request" not in text


# ---------------------------------------------------------------------------
# Under Lambda, and behind a proxy that keeps the path
# ---------------------------------------------------------------------------


def rest_event(method: str, path: str, headers: dict[str, str], body: bytes = b"", query=None):
    import base64

    return {
        "path": path,
        "httpMethod": method,
        "headers": headers,
        "queryStringParameters": query,
        "multiValueQueryStringParameters": {k: [v] for k, v in (query or {}).items()} or None,
        "requestContext": {"httpMethod": method, "path": path, "domainName": CONSTRUCT_HOST},
        "body": base64.b64encode(body).decode() if body else None,
        "isBase64Encoded": bool(body),
    }


class StreamApi:
    """The Lambda Runtime API, reading ``read`` chunks of a streamed answer (all: None)."""

    def __init__(self, read: int | None = None) -> None:
        self.read = read
        self.chunks: list[bytes] = []

    async def stream(self, request_id, chunks, content_type) -> None:
        async for chunk in chunks:
            self.chunks.append(chunk)
            if self.read is not None and len(self.chunks) >= self.read:
                await chunks.aclose()  # the client went away
                return


async def test_under_lambda_the_page_streams_and_a_turn_left_is_finished(
    world, clock, standin, monkeypatch
):
    from atp.construct import lambda_runtime
    from atp.construct.aws import handle_lambda_event

    monkeypatch.setenv("ATP_PATH_PREFIX", f"/{CID}")
    font = (UI / "fonts/inter-latin.woff2").read_bytes()
    api = StreamApi()
    event = rest_event(
        "GET", f"/{CID}/conversation/fonts/inter-latin.woff2", {"host": CONSTRUCT_HOST}
    )
    await lambda_runtime.answer(api, lambda_runtime.Invocation("r1", event, None), world.app)
    prelude, _, rest = b"".join(api.chunks).partition(lambda_runtime.PRELUDE_DELIMITER)
    head = json.loads(prelude)
    assert head["statusCode"] == 200 and head["headers"]["content-type"] == "font/woff2"
    assert head["headers"]["content-security-policy"] == CSP
    assert rest == font
    # A buffered integration answers a font in base64.
    whole = await handle_lambda_event(event, world.app)
    import base64

    assert whole["isBase64Encoded"] and base64.b64decode(whole["body"]) == font
    # A turn whose stream the principal leaves: the invocation ends once it is recorded.
    page = await opened(world, clock)
    gate = standin.gate = asyncio.Event()
    body = json.dumps({"conversation_id": None, "text": "under lambda"}).encode()
    headers = {**page.headers(), "content-type": "application/json", "accept": "text/event-stream"}
    api = StreamApi(read=2)  # the prelude and the first view, then the client is gone

    async def release() -> None:
        await asyncio.sleep(0.3)
        gate.set()

    releasing = asyncio.ensure_future(release())
    event = rest_event("POST", f"/{CID}/conversation/api/turns", headers, body)
    await lambda_runtime.answer(api, lambda_runtime.Invocation("r2", event, None), world.app)
    assert releasing.done() and not world.conversations.running
    first = json.loads(api.chunks[1].decode().split("data: ", 1)[1])
    query = {"known": "-1"}
    event = rest_event(
        "GET", f"/{CID}/conversation/api/conversations/{first['id']}", page.headers(), query=query
    )
    api = StreamApi()
    await lambda_runtime.answer(api, lambda_runtime.Invocation("r3", event, None), world.app)
    view = json.loads(b"".join(api.chunks).partition(lambda_runtime.PRELUDE_DELIMITER)[2])
    assert turns_of(view)[0]["answer"] == "Echo: under lambda"


async def test_served_without_a_base_path_the_page_is_under_the_address_path(
    world, clock, monkeypatch
):
    # atp-construct serve: ConstructApp(construct), configured from the environment.
    for name, value in {
        "ATP_CONSTRUCT_URL": ADDRESS,
        "ATP_ORGANIZATION_ID": ORG,
        "ATP_CONSTRUCT_OWNER_USER_ID": OWNER,
        "ATP_EXCHANGE_PUBLIC_URL": EXCHANGE,
        "ATP_CONSTRUCT_AGENTS": json.dumps(
            {"name": "Helpdesk", "did": "did:web:x", "url": "https://a.test/"}
        ),
    }.items():
        monkeypatch.setenv(name, value)
    app = ConstructApp(world.construct)
    response = await app.handle(HttpRequest("GET", f"/{CID}/conversation/", {}, b""))
    assert response.status == 200 and response.headers["content-type"].startswith("text/html")
    assert app.conversations is not None and app.conversations.config.agents[0].name == "Helpdesk"


async def test_a_request_whose_commit_waits_is_amber_then_green(
    tmp_path, router, platform, services, clock
):
    """The platform does not take the commit of the call's Task for a while (it answers
    429, as at a rate limit), so R's commit waits behind it: when the answer arrives the
    request shows the answer with an amber commit icon ("not committed yet"), never
    "nothing to commit"; once R is committed the conversation's version changes and its
    commit is green. Served with a token, its integrity is neutral throughout."""
    bot = StandinTokenAgent(tool=NOTE_TOOL)
    mount_app(router, BOT_HOST, bot)
    target = AgentTarget(url=f"https://{BOT_HOST}/", token=TokenAccess("Support bot"))
    agents = Agents(
        make_routes(services), [ConversationAgent("Support bot", target, (Grant(NOTES),))]
    )
    world = await build(tmp_path, clock, agents)
    router.mount_asgi(CONSTRUCT_HOST, asgi(world.app))
    page = await opened(world, clock)
    commit = platform._commit
    limited = {"on": True}

    def rate_limited(body):
        if limited["on"] and body["proof"]["atp_metadata"].get("context"):
            return httpx.Response(429, json={"error": "Rate limit exceeded"})
        return commit(body)

    platform._commit = rate_limited
    _, events = await page.turn("hello bot")
    view = last_view(events)
    (turn,) = turns_of(view)
    assert turn["answer"] == "Echo: hello bot" and turn["error"] is None
    assert (turn["commit"], turn["integrity"]) == ("amber", "neutral")
    conversation_id = view["id"]
    task_id = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value["requests"][0]["task_id"]
    assert not world.construct.is_committed(task_id)
    limited["on"] = False
    for _ in range(10):  # the scheduled retries: the call's Task, then R
        clock.advance(60)
        await world.scheduler.run_due()
        if world.construct.is_committed(task_id):
            break
    assert world.construct.is_committed(task_id)
    await asyncio.sleep(0.2)  # the request's waiter sees R committed
    record = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value
    assert record["version"] > view["version"]  # a page waiting on the version is woken
    status, again = await page.json("GET", f"conversations/{conversation_id}", query="known=-1")
    (turn,) = turns_of(again)
    assert (turn["commit"], turn["integrity"]) == ("green", "neutral")
    assert turn["answer"] == "Echo: hello bot"


async def test_a_held_call_is_listed_compromised_by_the_agent_which_commits(
    world, clock, platform, standin
):
    """The commit of the call's Task is held (hold and release, §8.5): the Construct answers
    the call marked commit_pending, and the ATP agent treats it as an answer whose commit
    cannot be read (§8.1, §8.2): after its bound it records the answer as received, lists
    the call's Task with Integrity compromised, and commits its own Task, which the
    Exchange accepts (§8.4, §11.5: the one dependency on an uncommitted Task). Once the
    Exchange takes the Construct's commits, the call's Task and R are committed, R
    listing the agent's Task as verified."""
    standin.answer_commit_seconds = 0.1
    commit = platform._commit
    held = {"on": True}

    def holding(body):
        construct = body["system_id"] == world.construct.system_id
        if held["on"] and construct and body["proof"]["atp_metadata"].get("context"):
            return httpx.Response(503, json={"error": "unavailable"})
        return commit(body)

    platform._commit = holding
    page = await opened(world, clock)
    _, events = await page.turn("note this")
    conversation_id = last_view(events)["id"]
    r = world.kv.get(conv.CONVERSATION_KEY + conversation_id).value["requests"][0]["task_id"]
    [call_task] = [u["task_id"] for u in world.construct.task_record(r)["uses"]]
    assert platform.sketch(world.construct.system_id, call_task) is None
    proof = await world.construct.proofs.get_record(r)
    agent_task = proof["outcome"]["result"]["response"]["atp_metadata"]["responder_task_id"]
    agent_sketch = platform.sketch(standin.client.system_id, agent_task)
    assert agent_sketch is not None  # committed, not refused, not held
    [dep] = agent_sketch["dependencies"]
    assert dep["task_id"] == call_task
    assert dep["evaluations"][0]["evaluation_result"] == "compromised"
    assert "dependency on an uncommitted Task" not in platform.rejected
    held["on"] = False
    for _ in range(10):  # the scheduled retries: the call's Task, then R
        clock.advance(60)
        await world.scheduler.run_due()
        if world.construct.is_committed(r):
            break
    assert platform.sketch(world.construct.system_id, call_task) is not None
    [agent_dep] = platform.sketch(world.construct.system_id, r)["dependencies"]
    assert agent_dep["task_id"] == agent_task
    assert agent_dep["evaluations"][0]["evaluation_result"] == "verified"
