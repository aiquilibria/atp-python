"""Fixtures: a fake Exchange, an httpx router, a Construct on the local backend, and the
services it serves: a CRM over plain HTTP (proxied with a held credential), a notes
MCP server (proxied), and ATP-compliant Toolboxes it links to over HTTP (knowledge
base), MCP (docs), and A2A (wiki)."""

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from atp.construct import (
    AgentTarget,
    Construct,
    ConstructApp,
    HttpProxy,
    HttpRequest,
    Link,
    McpProxy,
    Route,
    Settings,
)
from atp.construct.local import FileObjectStore, LocalScheduler, SQLiteKeyValueStore, StaticSecrets
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.identity import ExchangeResolver
from atp.core.keys import SigningKey
from atp.core.proof import new_task_id
from atp.core.signed_requests import RequestVerifier, from_http_headers, from_meta
from atp.core.ucan import decode_invocation

from ._world import EXCHANGE, FakeExchange, Participant, Router

CRM_TOKEN = "crm-secret-token"
CONSTRUCT_HOST = "construct.test"


class Clock:
    """A wall clock that tests can move forward."""

    def __init__(self) -> None:
        self.offset = 0.0
        self.frozen: float | None = None

    def __call__(self) -> float:
        return (self.frozen if self.frozen is not None else time.time()) + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds

    def freeze(self) -> None:
        """
        Stop the wall clock where it is (``advance`` still moves it), at a whole
        millisecond: a scheduler keeps an event's time as a datetime, which has
        microseconds, so a time with finer digits could come back a fraction later
        than it went in, and an event due exactly at ``advance(n)`` would not be due.
        """
        self.frozen = round(time.time(), 3)


@pytest.fixture
def router(monkeypatch) -> Router:
    router = Router()
    original = httpx.AsyncClient.__init__

    def init(self, *args, **kwargs):
        kwargs.setdefault("transport", router)
        original(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
    return router


@pytest.fixture
def exchange(router):
    exchange = FakeExchange()
    router.mount("exchange.test", exchange)
    yield exchange
    # Every commit the runtime sent passed the Exchange's acceptance checks (§11.5).
    assert [r for r in exchange.rejected if r != "already committed"] == []


@pytest.fixture
def clock() -> Clock:
    return Clock()


@dataclass
class Services:
    crm_calls: list[httpx.Request] = field(default_factory=list)
    mcp_calls: list[dict[str, Any]] = field(default_factory=list)
    toolbox: Participant | None = None
    toolbox_calls: list[dict[str, Any]] = field(default_factory=list)
    linked_callers: list[str] = field(default_factory=list)
    linked_requests: list[dict[str, Any]] = field(default_factory=list)  # MCP and A2A
    linked_answers: list[dict[str, Any]] = field(default_factory=list)  # MCP, as sent
    tamper: bool = False  # the MCP and A2A Toolboxes return an outcome they did not commit
    uncommitted: bool = False  # the MCP and A2A Toolboxes answer without committing


@pytest.fixture
async def services(router, exchange) -> Services:
    services = Services()

    async def crm(request: httpx.Request) -> httpx.Response:
        services.crm_calls.append(request)
        if request.headers.get("authorization") != f"Bearer {CRM_TOKEN}":
            return httpx.Response(401, json={"error": "unauthorized"})
        region = request.url.params.get("region")
        return httpx.Response(
            200, json={"contacts": [{"name": "Ada", "region": region}], "count": 1}
        )

    async def mcp(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        services.mcp_calls.append(message)
        args = message["params"]["arguments"]
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"content": [{"type": "text", "text": f"noted: {args['text']}"}]},
            },
        )

    toolbox = await Participant("kb-toolbox", "toolbox").register()
    services.toolbox = toolbox

    async def kb(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        services.toolbox_calls.append(body)
        signed = from_http_headers(request.headers)
        assert signed is not None, "the Construct signs linked calls"
        # A request without delegations: checks 1-5, then the Toolbox's usual rules (§7.5).
        verifier = RequestVerifier(ExchangeResolver(toolbox.client), toolbox.did)
        verified = await verifier.verify(signed, body=request.content)
        assert verified.chain == []
        services.linked_callers.append(verified.invocation.iss)
        invocation = decode_invocation(signed.invocation)
        caller = body["atp_metadata"]["caller_task_id"]
        assert invocation.atp_meta["caller_task_id"] == caller
        task_id = new_task_id()
        proof = await toolbox.record(
            task_id,
            {"q": body.get("q")},
            {"hits": [f"doc about {body.get('q')}"]},
            signed=invocation,
        )
        return httpx.Response(
            200,
            json={
                "atp_metadata": {
                    "responder_system_uri": toolbox.system_uri,
                    "responder_task_id": task_id,
                },
                "outcome": proof.outcome,
            },
        )

    async def linked(
        request: httpx.Request, envelope: Any, args: dict[str, Any], mcp: dict | None = None
    ) -> tuple[str, dict[str, Any]]:
        """Verify a linked call as a Toolbox does (§7.5), record the Task, return it."""
        services.linked_requests.append(json.loads(request.content))
        signed = from_meta(envelope)
        assert signed is not None, "the Construct signs linked calls"
        verifier = RequestVerifier(ExchangeResolver(toolbox.client), toolbox.did)
        if mcp is not None:  # the MCP binding: cmd "/", args {"name", "arguments"}
            verified = await verifier.verify_mcp_tools_call(mcp)
        else:
            verified = await verifier.verify(signed, args=args)
        assert verified.chain == []
        services.linked_callers.append(verified.invocation.iss)
        caller = envelope["atp_metadata"]["caller_task_id"]
        assert verified.caller_task_id == caller
        task_id = new_task_id()
        proof = await toolbox.record(
            task_id,
            args,
            {"hits": [f"doc about {args.get('q')}"]},
            signed=verified.invocation,
            commit=not services.uncommitted,
        )
        outcome = proof.outcome
        if services.tamper:
            outcome = {**outcome, "result": {"response": {"hits": ["forged"]}}}
        context = {"responder_system_uri": toolbox.system_uri, "responder_task_id": task_id}
        return task_id, {"atp_metadata": context, "outcome": outcome}

    async def docs_mcp(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        assert message["method"] == "tools/call"
        params = message["params"]
        task_id, context = await linked(request, params["_meta"], params["arguments"], params)
        response = context["outcome"]["result"]["response"]
        result = {
            "content": [{"type": "text", "text": json.dumps(response)}],
            "structuredContent": response,
            "_meta": {"_atp_task_id": task_id, "atp/response": context},
        }
        answer = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        services.linked_answers.append(answer)
        return httpx.Response(200, json=answer)

    async def wiki_a2a(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        assert message["method"] == "message/send"
        sent = message["params"]["message"]
        _, context = await linked(request, sent["metadata"], sent["parts"][0]["data"])
        reply = {
            "kind": "message",
            "role": "agent",
            "messageId": "reply-1",
            "parts": [{"kind": "data", "data": context["outcome"]["result"]["response"]}],
            "metadata": {"atp/response": context},
        }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": reply})

    router.mount("crm.test", crm)
    router.mount("mcp.test", mcp)
    router.mount("kb.test", kb)
    router.mount("docs.test", docs_mcp)
    router.mount("wiki.test", wiki_a2a)
    return services


def make_routes(services: Services) -> list[Route]:
    assert services.toolbox is not None
    return [
        Route("/crm/contacts/read", HttpProxy("https://crm.test/contacts", "GET", secret="crm")),
        Route("/notes/create", McpProxy("https://mcp.test/", tool="create_note")),
        Route("/kb/search", Link("https://kb.test/", did=services.toolbox.did)),
        Route(
            "/docs/search",
            Link("https://docs.test/mcp", did=services.toolbox.did, transport="mcp", tool="search"),
            "Search the documentation",
        ),
        Route(
            "/wiki/search", Link("https://wiki.test/", did=services.toolbox.did, transport="a2a")
        ),
    ]


@dataclass
class Gateway:
    """A registered Construct, its entry point, and its local backend."""

    construct: Construct
    app: ConstructApp
    kv: SQLiteKeyValueStore
    objects: FileObjectStore
    scheduler: LocalScheduler

    async def call(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
        response = await self.app.handle(HttpRequest("POST", "/", headers, body))
        return response.status, json.loads(response.body)


@pytest.fixture
async def make_gateway(tmp_path, router, exchange, services, clock):
    count = 0

    async def make(
        name: str = "gateway", routes: list[Route] | None = None, **settings: Any
    ) -> Gateway:
        nonlocal count
        count += 1
        key = SigningKey.generate()
        client = ATPClient(
            ATPConfig(
                api_key="test-key",
                exchange_url=EXCHANGE,
                signing_key=key,
                proof_ttl_seconds=3600,
            )
        )
        kv = SQLiteKeyValueStore(tmp_path / f"kv{count}.db", clock=clock)
        objects = FileObjectStore(tmp_path / f"objects{count}", clock=clock)
        scheduler = LocalScheduler(auto=False, clock=clock)
        settings.setdefault("hold_seconds", 0.2)
        settings.setdefault("retry_initial", 0.02)
        construct = Construct(
            client=client,
            signer=key,
            kv=kv,
            objects=objects,
            secrets=StaticSecrets({"crm": CRM_TOKEN}),
            scheduler=scheduler,
            routes=make_routes(services) if routes is None else routes,
            settings=Settings(**settings),
            clock=clock,
        )
        await construct.start(name, url=f"https://{CONSTRUCT_HOST}/")
        app = ConstructApp(construct)
        return Gateway(construct, app, kv, objects, scheduler)

    return make


@pytest.fixture
async def gateway(make_gateway, router) -> Gateway:
    gateway = await make_gateway()
    from atp.construct import asgi

    router.mount_asgi(CONSTRUCT_HOST, asgi(gateway.app))
    return gateway


@pytest.fixture
async def agent(exchange) -> Participant:
    return await Participant("agent", "agent", url="https://agent.test/challenge").register()


@pytest.fixture
async def subagent(exchange) -> Participant:
    return await Participant("subagent", "agent", url="https://subagent.test/challenge").register()


def agent_target(agent: Participant) -> AgentTarget:
    return AgentTarget(did=agent.did, url="https://agent.test/")
