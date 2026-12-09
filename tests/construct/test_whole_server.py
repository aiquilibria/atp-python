"""Whole-server routes (spec v0.3 §4.3, §7.5 capability listings): a proxied MCP server, a
linked ATP Toolbox over MCP, and an HTTP API an OpenAPI document describes, each presented
to the agent as tools of the Construct's MCP endpoint — listed as its delegations permit,
each call a signed, recorded use — and the reversible mapping of tool names to commands."""

import json
from typing import Any

import httpx
import pytest

from atp.construct import (
    Grant,
    HttpRequest,
    Link,
    McpProxy,
    OpenApiProxy,
    Route,
    command_path,
    path_tool,
    routes_from_config,
    tool_name,
)
from atp.construct.grants import GrantsError, load_grants, parse_grants
from atp.construct.openapi import operations
from atp.core.proof import new_task_id
from atp.core.signed_requests import SignedEnvelopes, invoke, with_meta
from atp.core.ucan import decode_invocation, validate_command

from .conftest import CRM_TOKEN, agent_target
from .test_link_and_listing import names, tools_list
from .test_runtime import call, deadline, sketch

# ---------------------------------------------------------------------------
# Tool names and commands
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("search", "search"),
        ("list_issues", "list_issues"),
        ("brave-web-search", "brave-web-search"),
        ("getContact", "get~contact"),
        ("contacts.read", "contacts/read"),
        ("CRM.v2.GetURL", "~c~r~m/v2/~get~u~r~l"),
        ("a_B-c.D9", "a_~b-c/~d9"),
        ("x" * 128, "x" * 128),
    ],
)
def test_tool_names_map_to_commands_and_back(tool, path):
    assert command_path(tool) == path
    assert path_tool(path) == tool
    validate_command(f"/crm/{path}")  # a UCAN command: lowercase, no empty segment
    assert tool_name(f"/crm/{path}") == f"crm.{tool}"


@pytest.mark.parametrize(
    "tool", ["", ".a", "a.", "a..b", "a b", "a/b", "a~b", "a:b", "café", "x" * 129, None]
)
def test_a_tool_name_without_a_command_is_refused(tool):
    with pytest.raises(ValueError):
        command_path(tool)


@pytest.mark.parametrize(
    "path", ["", "A", "a//b", "/a", "a/", "~", "a~", "~1", "~~a", "a.b", "a b", "~a" + "a" * 128]
)
def test_a_command_path_that_names_no_tool_is_refused(path):
    with pytest.raises(ValueError):
        path_tool(path)


def test_tool_name_of_a_command_that_names_no_tool():
    assert tool_name("/") == "root"
    assert tool_name("/crm/contacts/read") == "crm.contacts.read"
    assert tool_name("/a.b/c") == "a.b.c"  # not a tool's command: segments joined with "."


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
    {"name": "bad name!", "description": "unmappable", "inputSchema": {"type": "object"}},
    {"name": "deals.list", "inputSchema": {"type": "object"}},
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


# ---------------------------------------------------------------------------
# A proxied MCP server
# ---------------------------------------------------------------------------


@pytest.fixture
async def crm_gateway(make_gateway, upstream, pets):
    return await make_gateway(
        routes=[
            Route("/crm", McpProxy("https://crm-mcp.test/mcp", secret="crm"), "The CRM"),
            Route("/pets", OpenApiProxy("https://pets.test/openapi.json", secret="crm")),
        ]
    )


async def test_a_broad_delegation_lists_every_upstream_tool(crm_gateway, agent, upstream, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    answer = await tools_list(crm_gateway, opened.delegations)
    # Every page was fetched; the tool without a command is skipped.
    assert [m["params"] for m in upstream.lists] == [{}, {"cursor": "2"}, {"cursor": "4"}]
    assert names(answer) == [
        "crm.contacts.read",
        "crm.contacts.write",
        "crm.deals.list",
        "crm.getAccount",
    ]
    tools = tools_by_name(answer)
    account = tools["crm.getAccount"]
    assert account["description"] == "One account"
    assert account["inputSchema"] == UPSTREAM_TOOLS[2]["inputSchema"]
    assert account["_meta"] == {"atp/cmd": "/crm/get~account", "atp/pol": [[]]}
    # A tool without a description is described by the route.
    assert tools["crm.deals.list"]["description"] == "The CRM"
    # Listing is not a use.
    record = crm_gateway.construct.task_record(opened.task_id)
    assert record["uses"] == [] and record["head"] is None and upstream.calls == []


async def test_a_narrowed_delegation_lists_a_subset(crm_gateway, agent, clock):
    opened = await open_grants(
        crm_gateway, agent, clock, Grant("/crm/contacts"), Grant("/crm/get~account")
    )
    contacts, account = opened.delegations
    assert names(await tools_list(crm_gateway, [contacts])) == [
        "crm.contacts.read",
        "crm.contacts.write",
    ]
    assert names(await tools_list(crm_gateway, [account])) == ["crm.getAccount"]
    # A command below the server that names no upstream tool lists nothing.
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm/nothing"))
    assert names(await tools_list(crm_gateway, opened.delegations)) == []


async def test_a_call_through_a_broad_grant_is_forwarded_and_recorded(
    crm_gateway, agent, upstream, exchange, clock
):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    status, body = await call(
        crm_gateway, agent, opened.delegations, "/crm/get~account", {"id": 7}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    [sent] = upstream.calls
    assert sent["params"] == {"name": "getAccount", "arguments": {"id": 7}}
    use = body["atp_metadata"]["responder_task_id"]
    [recorded] = crm_gateway.construct.task_record(opened.task_id)["uses"]
    assert recorded["task_id"] == use
    sketch(exchange, crm_gateway.construct.system_id, use)  # committed


async def test_an_mcp_caller_lists_then_calls_an_upstream_tool(crm_gateway, agent, upstream, clock):
    """The one interface: tools/list, then a signed tools/call of a listed tool."""
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm/contacts"))
    [tool, _] = (await tools_list(crm_gateway, opened.delegations))["result"]["tools"]
    arguments = {"region": "EU"}
    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=crm_gateway.construct.did,
        cmd=tool["_meta"]["atp/cmd"],
        args=arguments,
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    params = {
        "name": tool["name"],
        "arguments": arguments,
        "_meta": with_meta({}, SignedEnvelopes.of(invocation, opened.delegations)),
    }
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    response = await crm_gateway.app.handle(
        HttpRequest("POST", "/", {}, json.dumps(request).encode())
    )
    result = json.loads(response.body)["result"]
    assert "isError" not in result
    assert json.loads(result["content"][0]["text"]) == {
        "tool": "contacts.read",
        "arguments": arguments,
    }
    assert upstream.calls[-1]["params"]["name"] == "contacts.read"
    assert len(crm_gateway.construct.task_record(opened.task_id)["uses"]) == 1


async def test_a_command_that_names_no_tool_is_refused_and_not_recorded(
    crm_gateway, agent, upstream, clock
):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    for cmd in ("/crm", "/crm/a~1"):
        status, body = await call(crm_gateway, agent, opened.delegations, cmd, {}, clock=clock)
        assert status == 403, body
    assert upstream.calls == []
    assert crm_gateway.construct.task_record(opened.task_id)["uses"] == []


async def test_upstream_listings_are_kept_for_the_ttl(crm_gateway, agent, upstream, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    await tools_list(crm_gateway, opened.delegations)
    await tools_list(crm_gateway, opened.delegations)
    assert len(upstream.lists) == 3  # one listing of three pages
    clock.advance(crm_gateway.construct.settings.listing_ttl_seconds + 1)
    opened = await open_grants(crm_gateway, agent, clock, Grant("/crm"))
    await tools_list(crm_gateway, opened.delegations)
    assert len(upstream.lists) == 6


async def test_a_failing_upstream_does_not_break_the_listing(crm_gateway, agent, upstream, clock):
    upstream.failing = True
    opened = await open_grants(
        crm_gateway, agent, clock, Grant("/crm"), Grant("/pets"), Grant("/crm/get~account")
    )
    crm, pets, account = opened.delegations
    # The failing server lists nothing; the API beside it is listed.
    assert names(await tools_list(crm_gateway, [crm], [pets])) == [
        "pets.createPet",
        "pets.listPets",
        "pets.showPetById",
    ]
    # A grant of one tool is listed by its command, though the server cannot be listed.
    [tool] = (await tools_list(crm_gateway, [account]))["result"]["tools"]
    assert tool["name"] == "crm.getAccount" and tool["inputSchema"] == {"type": "object"}
    # A failure is not kept: once the server answers, it is listed.
    upstream.failing = False
    assert len(names(await tools_list(crm_gateway, [crm]))) == 4


async def test_mcp_listing_and_calls_over_server_sent_events(make_gateway, router, agent, clock):
    server = McpServer(UPSTREAM_TOOLS[:3], sse=True)
    router.mount("crm-mcp.test", server)
    gateway = await make_gateway(
        routes=[Route("/crm", McpProxy("https://crm-mcp.test/", secret="crm"))]
    )
    opened = await open_grants(gateway, agent, clock, Grant("/crm"))
    assert names(await tools_list(gateway, opened.delegations)) == [
        "crm.contacts.read",
        "crm.contacts.write",
        "crm.getAccount",
    ]
    status, body = await call(
        gateway, agent, opened.delegations, "/crm/contacts/write", {"n": 1}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    response = body["outcome"]["result"]["response"]
    assert json.loads(response["content"][0]["text"])["tool"] == "contacts.write"


async def test_a_narrower_route_inside_a_whole_server_route(make_gateway, upstream, agent, clock):
    from atp.construct import HttpProxy

    gateway = await make_gateway(
        routes=[
            Route("/crm", McpProxy("https://crm-mcp.test/mcp", secret="crm")),
            Route(
                "/crm/get~account",
                HttpProxy("https://crm.test/contacts", "GET", secret="crm"),
                "Accounts over HTTP",
            ),
        ]
    )
    opened = await open_grants(gateway, agent, clock, Grant("/crm"))
    tools = tools_by_name(await tools_list(gateway, opened.delegations))
    # The narrower route serves (and describes) the command the upstream tool maps to.
    assert tools["crm.getAccount"]["description"] == "Accounts over HTTP"
    assert tools["crm.getAccount"]["inputSchema"] == {"type": "object"}
    assert len(tools) == 4


async def test_the_single_tool_form_still_forwards_every_call_to_its_tool(
    make_gateway, upstream, agent, clock
):
    gateway = await make_gateway(
        routes=[
            Route("/notes", McpProxy("https://crm-mcp.test/mcp", tool="getAccount", secret="crm"))
        ]
    )
    opened = await open_grants(gateway, agent, clock, Grant("/notes"))
    assert names(await tools_list(gateway, opened.delegations)) == ["notes"]
    assert upstream.lists == []  # a single-tool route is not listed upstream
    status, body = await call(gateway, agent, opened.delegations, "/notes", {"id": 1}, clock=clock)
    assert status == 200 and body["outcome"]["status"] == "success"
    assert upstream.calls[-1]["params"]["name"] == "getAccount"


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
            }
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


async def test_a_linked_toolbox_is_called_with_the_route_prefix_stripped(
    docs_gateway, agent, services, exchange, clock
):
    opened = await open_grants(docs_gateway, agent, clock, Grant("/docs"))
    status, body = await call(
        docs_gateway, agent, opened.delegations, "/docs/search", {"q": "atp"}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    params = services.linked_requests[-1]["params"]
    assert params["name"] == "search" and params["arguments"] == {"q": "atp"}
    # The onward call is signed by the Construct for the command called.
    invocation = decode_invocation(params["_meta"]["atp/invocation"])
    assert invocation.cmd == "/docs/search" and invocation.iss == docs_gateway.construct.did
    use = body["atp_metadata"]["responder_task_id"]
    deps = sketch(exchange, docs_gateway.construct.system_id, use)["dependencies"]
    assert deps[-1]["evaluations"][0]["evaluation_result"] == "verified"


async def test_a_linked_toolbox_lists_its_own_tools(docs_gateway, agent, clock):
    opened = await open_grants(docs_gateway, agent, clock, Grant("/docs"))
    [tool] = (await tools_list(docs_gateway, opened.delegations))["result"]["tools"]
    assert tool["name"] == "docs.search" and tool["description"] == "Search the documentation"
    assert tool["inputSchema"]["properties"] == {"q": {"type": "string"}}
    assert tool["_meta"]["atp/cmd"] == "/docs/search"
    assert docs_gateway.listed[0]["params"] == {}
    assert "_meta" not in docs_gateway.listed[0]["params"]  # an unsigned listing


def test_link_tool_names():
    link = Link("https://x/", did="did:web:x", transport="mcp")
    assert link.serves("") and link.serves("search") and not link.serves("a~1")
    assert Link("https://x/", did="did:web:x").serves("a~1")  # over HTTP: any command
    assert Link("https://x/", did="did:web:x", transport="mcp", tool="t").serves("a~1")


# ---------------------------------------------------------------------------
# An HTTP API described by OpenAPI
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
        ({"operationId": "a b"}, "no command"),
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

    status, body = await call(
        crm_gateway, agent, chain, "/pets/create~pet", {"body": {"name": "Rex"}}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    sent = pets.requests[-1]
    assert sent.method == "POST" and str(sent.url) == "https://pets.test/v1/pets"
    assert sent.headers["content-type"] == "application/json"
    assert sent.headers["authorization"] == f"Bearer {CRM_TOKEN}"
    assert json.loads(sent.content) == {"name": "Rex"}
    sketch(exchange, crm_gateway.construct.system_id, body["atp_metadata"]["responder_task_id"])

    args = {"petId": "a b/c", "X-Request-Id": "r1"}
    status, body = await call(crm_gateway, agent, chain, "/pets/show~pet~by~id", args, clock=clock)
    assert status == 200 and body["outcome"]["status"] == "success", body
    sent = pets.requests[-1]
    assert sent.method == "GET" and sent.url.raw_path == b"/v1/pets/a%20b%2Fc"
    assert sent.headers["x-request-id"] == "r1" and sent.content == b""

    args = {"limit": 5, "tags": ["dog", "cat"]}
    status, body = await call(crm_gateway, agent, chain, "/pets/list~pets", args, clock=clock)
    assert status == 200 and body["outcome"]["status"] == "success", body
    sent = pets.requests[-1]
    assert sent.url.params.multi_items() == [("limit", "5"), ("tags", "dog"), ("tags", "cat")]

    # An upstream error is recorded as the use's error.
    status, body = await call(
        crm_gateway, agent, chain, "/pets/show~pet~by~id", {"petId": "missing"}, clock=clock
    )
    assert body["outcome"]["status"] == "error"
    assert body["outcome"]["error"]["code"] == "upstream_404"

    # The document was read once, for the listing TTL.
    assert pets.document_fetches == 1
    assert len(crm_gateway.construct.task_record(opened.task_id)["uses"]) == 4


async def test_openapi_calls_that_do_not_fit_the_operation_fail(crm_gateway, agent, pets, clock):
    opened = await open_grants(crm_gateway, agent, clock, Grant("/pets"))
    chain = opened.delegations
    before = len(pets.requests)
    for cmd, args, message in (
        ("/pets/list~pets", {"color": "red"}, "does not take color"),
        ("/pets/show~pet~by~id", {}, "path parameter 'petId'"),
        ("/pets/nothing", {}, "no operation 'nothing'"),
    ):
        status, body = await call(crm_gateway, agent, chain, cmd, args, clock=clock)
        assert status == 200
        assert body["outcome"]["error"]["code"] == "forward_failed"
        assert message in body["outcome"]["error"]["message"]
    assert len(pets.requests) == before


async def test_openapi_from_a_file_with_a_base_url(make_gateway, pets, agent, clock, tmp_path):
    document = {**PETS_DOCUMENT, "servers": []}
    path = tmp_path / "pets.json"
    path.write_text(json.dumps(document))
    gateway = await make_gateway(
        routes=[Route("/pets", OpenApiProxy(str(path), url="https://pets.test/v1/", secret="crm"))]
    )
    opened = await open_grants(gateway, agent, clock, Grant("/pets/list~pets"))
    [tool] = (await tools_list(gateway, opened.delegations))["result"]["tools"]
    assert tool["name"] == "pets.listPets" and tool["description"].startswith("List pets")
    status, body = await call(
        gateway, agent, opened.delegations, "/pets/list~pets", {}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    assert str(pets.requests[-1].url) == "https://pets.test/v1/pets"
    assert pets.document_fetches == 0


async def test_openapi_document_without_an_absolute_server(make_gateway, agent, clock, tmp_path):
    path = tmp_path / "pets.json"
    path.write_text(json.dumps(PETS_DOCUMENT))  # servers: /v1, relative to a file
    gateway = await make_gateway(routes=[Route("/pets", OpenApiProxy(str(path)))])
    opened = await open_grants(gateway, agent, clock, Grant("/pets"))
    assert names(await tools_list(gateway, opened.delegations)) == []


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_whole_server_routes_from_config():
    server, toolbox, api, plain = routes_from_config(
        [
            {"cmd": "/crm", "mcp": {"url": "https://crm-mcp.test/mcp", "secret": "crm"}},
            {"cmd": "/docs", "link": {"url": "https://d/", "did": "did:web:d", "transport": "mcp"}},
            {"cmd": "/pets", "proxy": {"openapi": "https://pets.test/openapi.json", "secret": "p"}},
            {"cmd": "/crm2", "proxy": {"url": "https://crm.test/contacts", "method": "GET"}},
        ]
    )
    assert isinstance(server.forward, McpProxy) and server.forward.tool is None
    assert isinstance(toolbox.forward, Link) and toolbox.forward.tool is None
    assert isinstance(api.forward, OpenApiProxy) and api.forward.url is None
    assert api.forward.secret == "p"
    assert not isinstance(plain.forward, OpenApiProxy)
    assert server.serves("/crm/get~account") and not server.serves("/crm")
    assert not server.serves("/crm/a~1") and not server.serves("/other")
    assert plain.serves("/crm2") and plain.serves("/crm2/anything~1")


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
