"""Attached servers (spec v0.3 §4.3, §7.5): a proxied MCP server, a linked ATP Toolbox
over MCP, and an HTTP API an OpenAPI document describes, each one command with its own
MCP endpoint ``/mcp<cmd>`` that lists the backend's tools under their exact names —
narrowed by policies on ``.name`` (three-valued at listing) and ``.arguments`` — and
serves each call as a signed (MCP binding) or token use."""

import json
from typing import Any

import httpx
import pytest

from atp.construct import (
    Grant,
    HttpProxy,
    HttpRequest,
    Link,
    McpProxy,
    OpenApiProxy,
    Route,
    routes_from_config,
)
from atp.construct.grants import GrantsError, load_grants, parse_grants
from atp.construct.openapi import operations
from atp.core.ucan import decode_invocation

from .conftest import CRM_TOKEN, agent_target
from .test_link_and_listing import mcp_call, names, tools_list
from .test_runtime import call, deadline, sketch

# ---------------------------------------------------------------------------
# Fakes: an MCP server (paged tools/list), and an HTTP API with an OpenAPI document
# ---------------------------------------------------------------------------

UPSTREAM_TOOLS = [
    {
        "name": "contacts.read",
        "description": "Read contacts",
        "inputSchema": {"type": "object", "properties": {"region": {"type": "string"}}},
    },
    {"name": "contacts.write", "description": "Write a contact", "inputSchema": {"type": "object"}},
    {
        "name": "getAccount",
        "description": "One account",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "integer"}},
            "required": ["id"],
        },
    },
    {"name": "deals.list", "inputSchema": {"type": "object"}},
    {"name": "Find-Deal_v2", "title": "Find a deal", "annotations": {"readOnlyHint": True}},
]
PAGE = 2


class McpServer:
    """A plain MCP server: tools/list in pages of two, tools/call echoing its arguments."""

    def __init__(self, tools: list[dict[str, Any]], sse: bool = False):
        self.tools = tools
        self.sse = sse
        self.lists: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []
        self.failing = False

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.failing:
            return httpx.Response(500)
        assert request.headers.get("authorization") == f"Bearer {CRM_TOKEN}"
        message = json.loads(request.content)
        if message["method"] == "tools/list":
            self.lists.append(message)
            start = int(message["params"].get("cursor") or 0)
            result: dict[str, Any] = {"tools": self.tools[start : start + PAGE]}
            if start + PAGE < len(self.tools):
                result["nextCursor"] = str(start + PAGE)
        else:
            assert message["method"] == "tools/call"
            self.calls.append(message)
            params = message["params"]
            text = json.dumps({"tool": params["name"], "arguments": params["arguments"]})
            result = {"content": [{"type": "text", "text": text}]}
        answer = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        if self.sse:
            stream = f"event: message\ndata: {json.dumps(answer)}\n\n"
            return httpx.Response(200, text=stream, headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=answer)


PETS_DOCUMENT: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Pets", "version": "1"},
    "servers": [{"url": "/v1"}],
    "paths": {
        "/pets": {
            "get": {
                "operationId": "listPets",
                "summary": "List pets",
                "description": "All the pets, a page at a time.",
                "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                    {
                        "name": "tags",
                        "in": "query",
                        "description": "Tags to match",
                        "schema": {"type": "array", "items": {"type": "string"}},
                    },
                    {"name": "session", "in": "cookie", "schema": {"type": "string"}},
                ],
            },
            "post": {
                "operationId": "createPet",
                "summary": "Create a pet",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}
                    },
                },
            },
        },
        "/pets/{petId}": {
            "parameters": [{"$ref": "#/components/parameters/PetId"}],
            "get": {
                "operationId": "showPetById",
                "parameters": [
                    {"name": "X-Request-Id", "in": "header", "schema": {"type": "string"}},
                    {"name": "Accept", "in": "header", "schema": {"type": "string"}},
                ],
            },
        },
        "/health": {"get": {"summary": "Health (no operationId)"}},
        "/upload": {
            "put": {
                "operationId": "upload",
                "requestBody": {
                    "required": True,
                    "content": {"application/octet-stream": {"schema": {"type": "string"}}},
                },
            }
        },
    },
    "components": {
        "parameters": {
            "PetId": {
                "name": "petId",
                "in": "path",
                "required": True,
                "description": "The pet",
                "schema": {"type": "string"},
            }
        },
        "schemas": {
            "Pet": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {"type": "string"},
                    "owner": {"$ref": "#/components/schemas/Person"},
                },
            },
            "Person": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "pets": {"type": "array", "items": {"$ref": "#/components/schemas/Pet"}},
                },
            },
        },
    },
}


class PetsApi:
    """An HTTP API that is not ATP-compliant, describing itself at /openapi.json."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.document_fetches = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            self.document_fetches += 1
            return httpx.Response(200, json=PETS_DOCUMENT)
        self.requests.append(request)
        if request.headers.get("authorization") != f"Bearer {CRM_TOKEN}":
            return httpx.Response(401, json={"error": "unauthorized"})
        if request.url.path == "/v1/pets/missing":
            return httpx.Response(404, json={"error": "no such pet"})
        return httpx.Response(200, json={"ok": True, "path": request.url.path})


@pytest.fixture
def upstream(router) -> McpServer:
    server = McpServer(UPSTREAM_TOOLS)
    router.mount("crm-mcp.test", server)
    return server


@pytest.fixture
def pets(router) -> PetsApi:
    api = PetsApi()
    router.mount("pets.test", api)
    return api


async def open_grants(gateway, agent, clock, *grants: Grant):
    return await gateway.construct.open_task(
        agent_target(agent), "work", list(grants), deadline=deadline(clock)
    )


def tools_by_name(answer: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {t["name"]: t for t in answer["result"]["tools"]}


def uses(gateway, opened) -> list[dict[str, Any]]:
    return gateway.construct.task_record(opened.task_id)["uses"]


# ---------------------------------------------------------------------------
# A proxied MCP server: exact names, per-server endpoint
# ---------------------------------------------------------------------------


@pytest.fixture
async def crm_gateway(make_gateway, upstream, pets):
    return await make_gateway(
        routes=[
            Route("/crm", McpProxy("https://crm-mcp.test/mcp", secret="crm"), "The CRM"),
            Route("/pets", OpenApiProxy("https://pets.test/openapi.json", secret="crm")),
        ]
    )


async def test_a_broad_delegation_lists_every_upstream_tool_exactly(
    crm_gateway, agent, upstream, clock
):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    answer = await tools_list(crm_gateway, opened.delegations, server="/crm")
    # Every page was fetched; every tool is listed under its exact upstream name.
    assert [m["params"] for m in upstream.lists] == [{}, {"cursor": "2"}, {"cursor": "4"}]
    assert names(answer) == [t["name"] for t in UPSTREAM_TOOLS]
    tools = tools_by_name(answer)
    assert tools["getAccount"] == UPSTREAM_TOOLS[2]
    assert tools["contacts.read"] == UPSTREAM_TOOLS[0]
    # No description is invented; title and annotations pass through; a missing
    # inputSchema is the empty object schema; no ATP members are added.
    assert tools["deals.list"] == {"name": "deals.list", "inputSchema": {"type": "object"}}
    assert tools["Find-Deal_v2"] == {
        "name": "Find-Deal_v2",
        "title": "Find a deal",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object"},
    }
    # Listing is not a use.
    assert uses(crm_gateway, opened) == [] and upstream.calls == []
    # Another server's endpoint lists nothing for a delegation of /crm.
    assert names(await tools_list(crm_gateway, opened.delegations, server="/pets")) == []


@pytest.mark.parametrize(
    ("pol", "listed"),
    [
        ([["==", ".name", "getAccount"]], ["getAccount"]),
        (
            [["!=", ".name", "getAccount"]],
            ["contacts.read", "contacts.write", "deals.list", "Find-Deal_v2"],
        ),
        ([["like", ".name", "contacts.*"]], ["contacts.read", "contacts.write"]),
        (
            [["or", [["==", ".name", "getAccount"], ["like", ".name", "deals.*"]]]],
            ["getAccount", "deals.list"],
        ),
        ([["not", ["like", ".name", "contacts.*"]]], ["getAccount", "deals.list", "Find-Deal_v2"]),
        # A statement on the arguments is unknown at listing: it hides nothing.
        ([["like", ".arguments.region", "E*"]], [t["name"] for t in UPSTREAM_TOOLS]),
        ([["==", ".name", "getAccount"], ["<", ".arguments.id", 10]], ["getAccount"]),
        (
            [["or", [["==", ".name", "getAccount"], ["==", ".arguments.id", 1]]]],
            [t["name"] for t in UPSTREAM_TOOLS],
        ),
        ([["and", [["==", ".name", "getAccount"], ["==", ".arguments.id", 1]]]], ["getAccount"]),
        ([["==", ".name", "nothing"]], []),
    ],
)
async def test_policies_on_the_name_narrow_the_listing(crm_gateway, agent, clock, pol, listed):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm", pol=pol))
    assert names(await tools_list(crm_gateway, opened.delegations, server="/crm")) == listed


async def test_a_broad_delegation_of_every_server(crm_gateway, agent, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/"))
    assert len(names(await tools_list(crm_gateway, opened.delegations, server="/crm"))) == 5
    assert names(await tools_list(crm_gateway, opened.delegations, server="/pets")) == [
        "listPets",
        "createPet",
        "showPetById",
    ]


async def test_exact_names_are_called_and_recorded(crm_gateway, agent, upstream, exchange, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    for name, arguments in (("getAccount", {"id": 7}), ("contacts.read", {"region": "EU"})):
        status, answer = await mcp_call(
            crm_gateway, agent, opened.delegations, "/crm", name, arguments
        )
        assert status == 200 and "isError" not in answer["result"], answer
        assert upstream.calls[-1]["params"] == {"name": name, "arguments": arguments}
        text = json.loads(answer["result"]["content"][0]["text"])
        assert text == {"tool": name, "arguments": arguments}
        use = answer["result"]["_meta"]["_atp_task_id"]
        sketch(exchange, crm_gateway.construct.system_id, use)  # committed
        proof = await crm_gateway.construct.proofs.get(use)
        invocation = decode_invocation(proof.invocation["input"]["parts"][0]["data"])
        assert invocation.cmd == "/crm"
        assert invocation.args == {"name": name, "arguments": arguments}
    assert len(uses(crm_gateway, opened)) == 2


async def test_narrowing_is_enforced_on_calls(crm_gateway, agent, upstream, clock):
    pol = [["==", ".name", "getAccount"], ["<", ".arguments.id", 10]]
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm", pol=pol))
    chain = opened.delegations
    status, answer = await mcp_call(crm_gateway, agent, chain, "/crm", "getAccount", {"id": 7})
    assert "result" in answer, answer
    for name, arguments in (("getAccount", {"id": 70}), ("contacts.read", {})):
        status, answer = await mcp_call(crm_gateway, agent, chain, "/crm", name, arguments)
        assert status == 200 and answer["error"]["code"] == -32007, answer
    assert [c["params"]["name"] for c in upstream.calls] == ["getAccount"]
    assert len(uses(crm_gateway, opened)) == 1


async def test_a_signed_call_names_the_endpoint_server(crm_gateway, agent, upstream, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/"))
    chain = opened.delegations
    # cmd must be the endpoint's server: /pets is not /crm, and / is not either.
    for cmd in ("/pets", "/"):
        status, answer = await mcp_call(
            crm_gateway, agent, chain, "/crm", "getAccount", {"id": 1}, cmd=cmd
        )
        assert answer["error"]["code"] == -32006, answer
    assert upstream.calls == [] and uses(crm_gateway, opened) == []


async def test_a_whole_server_over_the_http_binding(crm_gateway, agent, upstream, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    chain = opened.delegations
    args = {"name": "getAccount", "arguments": {"id": 7}}
    status, body = await call(crm_gateway, agent, chain, "/crm", args, clock=clock)
    assert status == 200 and body["outcome"]["status"] == "success", body
    assert upstream.calls[-1]["params"] == args
    # A call of a whole server that names no tool, or of a command below the server
    # (no longer a tool), is refused and not recorded.
    for cmd, args in (("/crm", {"id": 7}), ("/crm/get~account", {"id": 7})):
        status, body = await call(crm_gateway, agent, chain, cmd, args, clock=clock)
        assert status == 403, body
    assert len(uses(crm_gateway, opened)) == 1


async def test_upstream_listings_are_kept_for_the_ttl(crm_gateway, agent, upstream, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    await tools_list(crm_gateway, opened.delegations, server="/crm")
    await tools_list(crm_gateway, opened.delegations, server="/crm")
    assert len(upstream.lists) == 3  # one listing of three pages
    clock.advance(crm_gateway.construct.settings.listing_ttl_seconds + 1)
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    await tools_list(crm_gateway, opened.delegations, server="/crm")
    assert len(upstream.lists) == 6


async def test_a_failing_upstream_does_not_break_other_listings(
    crm_gateway, agent, upstream, clock
):
    upstream.failing = True
    opened = await open_grants(crm_gateway, agent, clock, Grant("/"))
    chain = opened.delegations
    assert names(await tools_list(crm_gateway, chain, server="/crm")) == []
    assert len(names(await tools_list(crm_gateway, chain, server="/pets"))) == 3
    # A failure is not kept: once the server answers, it is listed.
    upstream.failing = False
    assert len(names(await tools_list(crm_gateway, chain, server="/crm"))) == 5


async def test_mcp_listing_and_calls_over_server_sent_events(make_gateway, router, agent, clock):
    server = McpServer(UPSTREAM_TOOLS[:3], sse=True)
    router.mount("crm-mcp.test", server)
    gateway = await make_gateway(
        routes=[Route("/crm", McpProxy("https://crm-mcp.test/", secret="crm"))]
    )
    opened = await open_grants(gateway, agent, clock, Grant("/crm"))
    assert names(await tools_list(gateway, opened.delegations, server="/crm")) == [
        "contacts.read",
        "contacts.write",
        "getAccount",
    ]
    status, answer = await mcp_call(
        gateway, agent, opened.delegations, "/crm", "contacts.write", {"n": 1}
    )
    assert "isError" not in answer["result"], answer
    assert json.loads(answer["result"]["content"][0]["text"])["tool"] == "contacts.write"


async def test_a_single_tool_server(make_gateway, upstream, agent, clock):
    gateway = await make_gateway(
        routes=[
            Route(
                "/notes",
                McpProxy("https://crm-mcp.test/mcp", tool="getAccount", secret="crm"),
                "Accounts",
            ),
            Route("/plain", HttpProxy("https://crm.test/contacts", "GET", secret="crm")),
            Route(
                "/named",
                HttpProxy("https://crm.test/contacts", "GET", secret="crm", name="readContacts"),
            ),
        ]
    )
    opened = await open_grants(gateway, agent, clock, Grant("/"))
    chain = opened.delegations
    # The one tool is the configured tool, as the upstream server lists it.
    assert (await tools_list(gateway, chain, server="/notes"))["result"]["tools"] == [
        UPSTREAM_TOOLS[2]
    ]
    assert names(await tools_list(gateway, chain, server="/plain")) == ["plain"]
    assert names(await tools_list(gateway, chain, server="/named")) == ["readContacts"]
    status, answer = await mcp_call(gateway, agent, chain, "/notes", "getAccount", {"id": 1})
    assert "isError" not in answer["result"], answer
    assert upstream.calls[-1]["params"] == {"name": "getAccount", "arguments": {"id": 1}}
    # Over HTTP, a single-tool server's args are the tool's arguments.
    status, body = await call(gateway, agent, chain, "/notes", {"id": 2}, clock=clock)
    assert status == 200 and upstream.calls[-1]["params"]["arguments"] == {"id": 2}
    # Another name is not a tool of the server: refused, not recorded.
    status, answer = await mcp_call(gateway, agent, chain, "/notes", "contacts.read", {})
    assert answer["error"]["code"] == -32602
    assert len(uses(gateway, opened)) == 2
    # When the upstream cannot be listed, the tool is still listed, described by the route.
    upstream.failing = True
    gateway.construct._cache.clear()
    assert (await tools_list(gateway, chain, server="/notes"))["result"]["tools"] == [
        {"name": "getAccount", "description": "Accounts", "inputSchema": {"type": "object"}}
    ]


# ---------------------------------------------------------------------------
# A linked ATP Toolbox over MCP
# ---------------------------------------------------------------------------


@pytest.fixture
async def docs_gateway(make_gateway, router, services):
    """The docs Toolbox (conftest) served whole at /docs, answering tools/list too."""
    docs = router.handlers["docs.test"]
    listed: list[dict[str, Any]] = []

    async def toolbox(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        if message["method"] != "tools/list":
            return await docs(request)
        listed.append(message)
        tools = [
            {
                "name": "search",
                "description": "Search the documentation",
                "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
            },
            {"name": "docs.fetchPage", "inputSchema": {"type": "object"}},
        ]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": message["id"], "result": {"tools": tools}}
        )

    router.mount("docs2.test", toolbox)
    assert services.toolbox is not None
    gateway = await make_gateway(
        routes=[
            Route(
                "/docs", Link("https://docs2.test/mcp", did=services.toolbox.did, transport="mcp")
            )
        ]
    )
    gateway.listed = listed  # type: ignore[attr-defined]
    return gateway


async def test_a_linked_toolbox_is_called_in_the_mcp_binding(
    docs_gateway, agent, services, exchange, clock
):
    opened = await open_grants(docs_gateway, agent, clock, Grant("/docs"))
    status, answer = await mcp_call(
        docs_gateway, agent, opened.delegations, "/docs", "search", {"q": "atp"}
    )
    assert "isError" not in answer["result"], answer
    params = services.linked_requests[-1]["params"]
    assert params["name"] == "search" and params["arguments"] == {"q": "atp"}
    # The onward call is signed by the Construct in the MCP binding: cmd "/" (the
    # Toolbox's endpoint), args {name, arguments} (the Toolbox verified it so).
    invocation = decode_invocation(params["_meta"]["atp/invocation"])
    assert invocation.cmd == "/" and invocation.iss == docs_gateway.construct.did
    assert invocation.args == {"name": "search", "arguments": {"q": "atp"}}
    use = answer["result"]["_meta"]["_atp_task_id"]
    deps = sketch(exchange, docs_gateway.construct.system_id, use)["dependencies"]
    assert deps[-1]["evaluations"][0]["evaluation_result"] == "verified"


async def test_a_linked_toolbox_lists_its_own_tools(docs_gateway, agent, clock):
    opened = await open_grants(docs_gateway, agent, clock, Grant("/docs"))
    tools = (await tools_list(docs_gateway, opened.delegations, server="/docs"))["result"]["tools"]
    assert [t["name"] for t in tools] == ["search", "docs.fetchPage"]
    assert tools[0]["description"] == "Search the documentation"
    assert tools[0]["inputSchema"]["properties"] == {"q": {"type": "string"}}
    assert docs_gateway.listed[0]["params"] == {}
    assert "_meta" not in docs_gateway.listed[0]["params"]  # an unsigned listing


def test_single_tool_names():
    assert Link("https://x/", did="did:web:x", transport="mcp").single_tool("/docs") is None
    assert Link("https://x/", did="did:web:x", transport="mcp", tool="t").single_tool("/d") == "t"
    assert Link("https://x/", did="did:web:x").single_tool("/kb/search") == "search"
    assert Link("https://x/", did="did:web:x", tool="find").single_tool("/kb") == "find"
    assert McpProxy("https://x/").single_tool("/crm") is None
    assert HttpProxy("https://x/").single_tool("/crm/contacts/read") == "read"
    assert OpenApiProxy("https://x/o.json").single_tool("/pets") is None


# ---------------------------------------------------------------------------
# An HTTP API described by OpenAPI: each operation a tool named by its operationId
# ---------------------------------------------------------------------------


def test_openapi_operations_become_tools(caplog):
    with caplog.at_level("WARNING"):
        found = operations(PETS_DOCUMENT)
    assert sorted(found) == ["createPet", "listPets", "showPetById"]
    warnings = caplog.text
    assert "GET /health is not served: no operationId" in warnings
    assert "PUT /upload is not served" in warnings and "not JSON" in warnings

    listing = found["listPets"].tool
    assert listing["description"] == "List pets\n\nAll the pets, a page at a time."
    assert listing["inputSchema"] == {
        "type": "object",
        "properties": {
            "limit": {"type": "integer"},
            "tags": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Tags to match",
            },
        },
    }  # the cookie parameter is not taken

    show = found["showPetById"]
    assert show.tool["inputSchema"] == {
        "type": "object",
        "properties": {
            "petId": {"type": "string", "description": "The pet"},
            "X-Request-Id": {"type": "string"},
        },
        "required": ["petId"],
    }  # Accept is ignored, as OpenAPI ignores it
    assert show.method == "get" and show.path == "/pets/{petId}"
    assert "description" not in show.tool

    body = found["createPet"].tool["inputSchema"]
    assert body["required"] == ["body"]
    pet = body["properties"]["body"]
    assert pet["required"] == ["name"]
    owner = pet["properties"]["owner"]
    assert owner["properties"]["name"] == {"type": "string"}
    assert owner["properties"]["pets"]["items"] == {}  # a recursive reference: any value


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            {
                "operationId": "x",
                "parameters": [
                    {"name": "q", "in": "query"},
                    {"name": "q", "in": "header"},
                ],
            },
            "two parameters",
        ),
        (
            {
                "operationId": "x",
                "parameters": [{"name": "body", "in": "query"}],
                "requestBody": {"content": {"application/json": {"schema": {}}}},
            },
            "beside the request body",
        ),
    ],
)
def test_openapi_operations_that_are_skipped(change, reason, caplog):
    document = {"openapi": "3.1.0", "paths": {"/x": {"post": change}}}
    with caplog.at_level("WARNING"):
        assert operations(document) == {}
    assert reason in caplog.text


def test_not_an_openapi_3_document():
    with pytest.raises(ValueError, match="OpenAPI 3"):
        operations({"swagger": "2.0", "paths": {}})


async def test_openapi_calls_are_forwarded_as_http_requests(
    crm_gateway, agent, pets, exchange, clock
):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/pets"))
    chain = opened.delegations

    async def pet_call(name, arguments):
        status, answer = await mcp_call(crm_gateway, agent, chain, "/pets", name, arguments)
        assert status == 200, answer
        return answer["result"]

    result = await pet_call("createPet", {"body": {"name": "Rex"}})
    assert "isError" not in result, result
    sent = pets.requests[-1]
    assert sent.method == "POST" and str(sent.url) == "https://pets.test/v1/pets"
    assert sent.headers["content-type"] == "application/json"
    assert sent.headers["authorization"] == f"Bearer {CRM_TOKEN}"
    assert json.loads(sent.content) == {"name": "Rex"}
    sketch(exchange, crm_gateway.construct.system_id, result["_meta"]["_atp_task_id"])

    result = await pet_call("showPetById", {"petId": "a b/c", "X-Request-Id": "r1"})
    assert "isError" not in result, result
    sent = pets.requests[-1]
    assert sent.method == "GET" and sent.url.raw_path == b"/v1/pets/a%20b%2Fc"
    assert sent.headers["x-request-id"] == "r1" and sent.content == b""

    result = await pet_call("listPets", {"limit": 5, "tags": ["dog", "cat"]})
    sent = pets.requests[-1]
    assert sent.url.params.multi_items() == [("limit", "5"), ("tags", "dog"), ("tags", "cat")]

    # An upstream error is recorded as the use's error.
    result = await pet_call("showPetById", {"petId": "missing"})
    outcome = result["_meta"]["atp/response"]["outcome"]
    assert result["isError"] and outcome["error"]["code"] == "upstream_404"

    # The document was read once, for the listing TTL.
    assert pets.document_fetches == 1
    assert len(uses(crm_gateway, opened)) == 4


async def test_openapi_calls_that_do_not_fit_the_operation_fail(crm_gateway, agent, pets, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/pets"))
    chain = opened.delegations
    before = len(pets.requests)
    for name, args, message in (
        ("listPets", {"color": "red"}, "does not take color"),
        ("showPetById", {}, "path parameter 'petId'"),
        ("nothing", {}, "no operation 'nothing'"),
        ("list~pets", {}, "no operation 'list~pets'"),
    ):
        status, answer = await mcp_call(crm_gateway, agent, chain, "/pets", name, args)
        outcome = answer["result"]["_meta"]["atp/response"]["outcome"]
        assert outcome["error"]["code"] == "forward_failed"
        assert message in outcome["error"]["message"]
    assert len(pets.requests) == before


async def test_openapi_from_a_file_with_a_base_url(make_gateway, pets, agent, clock, tmp_path):
    document = {**PETS_DOCUMENT, "servers": []}
    path = tmp_path / "pets.json"
    path.write_text(json.dumps(document))
    gateway = await make_gateway(
        routes=[Route("/pets", OpenApiProxy(str(path), url="https://pets.test/v1/", secret="crm"))]
    )
    pol = [["==", ".name", "listPets"]]
    opened = await open_grants(gateway, agent, clock, Grant("/pets", pol=pol))
    [tool] = (await tools_list(gateway, opened.delegations, server="/pets"))["result"]["tools"]
    assert tool["name"] == "listPets" and tool["description"].startswith("List pets")
    status, answer = await mcp_call(gateway, agent, opened.delegations, "/pets", "listPets", {})
    assert "isError" not in answer["result"], answer
    assert str(pets.requests[-1].url) == "https://pets.test/v1/pets"
    assert pets.document_fetches == 0


async def test_openapi_document_without_an_absolute_server(make_gateway, agent, clock, tmp_path):
    path = tmp_path / "pets.json"
    path.write_text(json.dumps(PETS_DOCUMENT))  # servers: /v1, relative to a file
    gateway = await make_gateway(routes=[Route("/pets", OpenApiProxy(str(path)))])
    opened = await open_grants(gateway, agent, clock, Grant("/pets"))
    assert names(await tools_list(gateway, opened.delegations, server="/pets")) == []


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_whole_server_routes_from_config():
    server, toolbox, api, plain = routes_from_config(
        [
            {"cmd": "/crm", "mcp": {"url": "https://crm-mcp.test/mcp", "secret": "crm"}},
            {"cmd": "/docs", "link": {"url": "https://d/", "did": "did:web:d", "transport": "mcp"}},
            {"cmd": "/pets", "proxy": {"openapi": "https://pets.test/openapi.json", "secret": "p"}},
            {
                "cmd": "/crm2",
                "proxy": {"url": "https://crm.test/contacts", "method": "GET", "name": "read"},
            },
        ]
    )
    assert isinstance(server.forward, McpProxy) and server.forward.tool is None
    assert isinstance(toolbox.forward, Link) and toolbox.forward.tool is None
    assert isinstance(api.forward, OpenApiProxy) and api.forward.url is None
    assert api.forward.secret == "p"
    assert isinstance(plain.forward, HttpProxy) and plain.single_tool == "read"
    assert [r.single_tool for r in (server, toolbox, api)] == [None, None, None]
    assert [r.endpoint for r in (server, toolbox, api, plain)] == [
        "/mcp/crm",
        "/mcp/docs",
        "/mcp/pets",
        "/mcp/crm2",
    ]


def test_grants_file_with_whole_server_routes(tmp_path):
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "pets.json").write_text(json.dumps(PETS_DOCUMENT))
    grants = {
        "version": 1,
        "capabilities": [
            {"cmd": "/crm", "mcp": {"url": "https://crm-mcp.test/mcp", "secret": "crm"}},
            {
                "cmd": "/pets",
                "proxy": {"openapi": "specs/pets.json", "url": "https://pets.test/v1"},
            },
            {"cmd": "/remote", "proxy": {"openapi": "https://pets.test/openapi.json"}},
        ],
    }
    path = tmp_path / "grants.json"
    path.write_text(json.dumps(grants))
    loaded = load_grants(path)
    crm, pets, remote = loaded.routes()
    assert isinstance(crm.forward, McpProxy) and crm.forward.tool is None
    assert isinstance(pets.forward, OpenApiProxy)
    assert pets.forward.openapi == str((tmp_path / "specs" / "pets.json").resolve())
    assert isinstance(remote.forward, OpenApiProxy)
    assert loaded.secrets() == ["crm"]

    def one(**entry: Any) -> dict[str, Any]:
        return {"version": 1, "capabilities": [{"cmd": "/a", **entry}]}

    for entry, message in (
        (one(proxy={"openapi": "missing.json"}), "no file"),
        (one(proxy={"openapi": ""}), "a file path"),
        (one(proxy={"openapi": "https://a.example/o.json", "method": "GET"}), "gives each method"),
        (one(proxy={"method": "GET"}), "missing url"),
    ):
        with pytest.raises(GrantsError, match=message):
            parse_grants(entry, tmp_path)


def test_the_endpoint_path_under_a_base_path():
    from atp.construct import ConstructApp

    app = ConstructApp(None, base_path="/c1")  # type: ignore[arg-type]
    assert app.endpoint("/c1") == "/" and app.endpoint("/c1/") == "/"
    assert app.endpoint("/c1/mcp/crm") == "/mcp/crm"
    assert app.endpoint("/c1/mcp/crm/") == "/mcp/crm"
    assert app.endpoint("/mcp/crm", "") == "/mcp/crm"
    assert app.endpoint("/c10/mcp/crm") == "/c10/mcp/crm"  # not below the base path
    assert HttpRequest("POST", "/", {"Host": "a.example:443"}).hostname == "a.example:443"
    assert HttpRequest("POST", "/", {"Host": "a"}, b"", "b.example").hostname == "b.example"
