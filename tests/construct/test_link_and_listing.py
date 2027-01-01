"""Linking to ATP systems over MCP and A2A (spec v0.3 §4.3, §7.5), and MCP ``tools/list`` on
each server's endpoint: the tools the caller's delegation chains permit."""

import json
from typing import Any

from atp.construct import Grant, HttpRequest, Link, routes_from_config
from atp.core.proof import new_task_id
from atp.core.signed_requests import (
    SignedEnvelopes,
    invoke,
    mcp_args,
    mcp_tools_call_params,
)
from atp.core.ucan import decode_invocation

from .conftest import CONSTRUCT_HOST, agent_target
from .test_runtime import call, deadline, dep_ids, sketch


async def open_grants(gateway, agent, clock, *grants: Grant):
    return await gateway.construct.open_task(
        agent_target(agent), "work", list(grants), deadline=deadline(clock)
    )


# ---------------------------------------------------------------------------
# Link over MCP and A2A (§4.3, §7.5 transport bindings)
# ---------------------------------------------------------------------------


async def test_link_over_mcp_signs_tools_call_and_lists_the_toolbox_task(
    gateway, agent, exchange, services, clock
):
    opened = await open_grants(gateway, agent, clock, Grant("/docs/search"))
    status, body = await call(
        gateway, agent, opened.delegations, "/docs/search", {"q": "atp"}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    use = body["atp_metadata"]["responder_task_id"]

    sent = services.linked_requests[-1]
    assert sent["method"] == "tools/call"
    params = sent["params"]
    assert params["name"] == "search" and params["arguments"] == {"q": "atp"}
    # The MCP binding (§7.5): cmd is the Toolbox endpoint's ("/"), args name the tool.
    invocation = decode_invocation(params["_meta"]["atp/invocation"])
    assert invocation.args == {"name": "search", "arguments": {"q": "atp"}}
    assert invocation.cmd == "/" and invocation.prf == []
    assert params["_meta"]["atp_metadata"]["caller_task_id"] == use
    assert services.linked_callers == [gateway.construct.did]

    result = body["outcome"]["result"]["response"]
    toolbox_task = result["_meta"]["_atp_task_id"]
    assert result["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"] == toolbox_task
    assert result["structuredContent"] == {"hits": ["doc about atp"]}
    deps = sketch(exchange, gateway.construct.system_id, use)["dependencies"]
    assert dep_ids({"dependencies": deps}) == [toolbox_task]
    assert deps[0]["system_uri"] == services.toolbox.system_uri
    assert deps[0]["evaluations"][0]["evaluation_result"] == "verified"


async def test_link_over_a2a_signs_message_metadata(gateway, agent, exchange, services, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/wiki/search"))
    status, body = await call(
        gateway, agent, opened.delegations, "/wiki/search", {"q": "ucan"}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success", body
    use = body["atp_metadata"]["responder_task_id"]

    sent = services.linked_requests[-1]
    assert sent["method"] == "message/send"
    message = sent["params"]["message"]
    assert message["parts"] == [{"kind": "data", "data": {"q": "ucan"}}]
    invocation = decode_invocation(message["metadata"]["atp/invocation"])
    assert invocation.args == {"q": "ucan"}  # the first data part (§7.5)
    assert message["metadata"]["atp_metadata"]["caller_task_id"] == use

    reply = body["outcome"]["result"]["response"]
    toolbox_task = reply["metadata"]["atp/response"]["atp_metadata"]["responder_task_id"]
    deps = sketch(exchange, gateway.construct.system_id, use)["dependencies"]
    assert dep_ids({"dependencies": deps}) == [toolbox_task]
    assert deps[0]["evaluations"][0]["evaluation_result"] == "verified"


async def test_mcp_caller_reaches_an_mcp_linked_toolbox(gateway, agent, services, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/docs/search"))
    status, answer = await mcp_call(
        gateway, agent, opened.delegations, "/docs/search", "search", {"q": "chains"}
    )
    assert status == 200, answer
    result = answer["result"]
    assert result["structuredContent"] == {"hits": ["doc about chains"]}
    assert "isError" not in result
    response = result["_meta"]["atp/response"]
    assert result["_meta"]["_atp_task_id"] == response["atp_metadata"]["responder_task_id"]


async def test_unverified_linked_outcome_is_not_returned(gateway, agent, exchange, services, clock):
    services.tamper = True
    opened = await open_grants(gateway, agent, clock, Grant("/docs"), Grant("/wiki"))
    for cmd in ("/docs/search", "/wiki/search"):
        chain = [d for d in opened.delegations if cmd.startswith(d.cmd)]
        status, body = await call(gateway, agent, chain, cmd, {"q": "x"}, clock=clock)
        assert status == 200
        outcome = body["outcome"]
        assert outcome["status"] == "error", outcome
        assert outcome["error"]["code"] == "dependency_unverified"
        assert outcome["result"]["response"] is None  # §8.2: not incorporated
        use = body["atp_metadata"]["responder_task_id"]
        toolbox_dep = sketch(exchange, gateway.construct.system_id, use)["dependencies"][-1]
        assert toolbox_dep["system_uri"] == services.toolbox.system_uri
        assert toolbox_dep["evaluations"][0]["evaluation_result"] == "compromised"


async def test_a_linked_answer_whose_commit_cannot_be_read_is_recorded_and_not_returned(
    make_gateway, router, agent, exchange, services, clock
):
    """§8.2, for the Construct as the caller of a linked system: the answer is recorded as
    received, complete (the whole JSON-RPC response, in ``outcome.received``), the linked
    Task listed with Integrity compromised and reported, the call's Task committed; the
    call fails with ``dependency_uncommitted`` and no result."""
    services.uncommitted = True
    from atp.construct import asgi

    gateway = await make_gateway(agent_commit_seconds=0.05)
    router.mount_asgi(CONSTRUCT_HOST, asgi(gateway.app))
    opened = await open_grants(gateway, agent, clock, Grant("/docs/search"))
    status, body = await call(
        gateway, agent, opened.delegations, "/docs/search", {"q": "x"}, clock=clock
    )
    assert status == 200
    outcome = body["outcome"]
    assert outcome["status"] == "error" and outcome["error"]["code"] == "dependency_uncommitted"
    assert outcome["result"]["response"] is None  # not returned as a result
    [sent] = services.linked_answers
    toolbox_task = sent["result"]["_meta"]["_atp_task_id"]
    assert outcome["received"] == [
        {"system_uri": services.toolbox.system_uri, "task_id": toolbox_task, "answer": sent}
    ]
    use = body["atp_metadata"]["responder_task_id"]
    [dep] = sketch(exchange, gateway.construct.system_id, use)["dependencies"]
    assert dep["task_id"] == toolbox_task
    assert dep["evaluations"][0]["evaluation_result"] == "compromised"
    [finding] = exchange.assessments
    assert (finding["assessed_task_id"], finding["assessment"]) == (toolbox_task, "compromised")
    assert finding["assessor_task_id"] == use


async def test_linked_json_rpc_error_is_recorded(gateway, agent, router, clock):
    async def failing(request):
        import httpx

        message = json.loads(request.content)
        error = {"code": -32601, "message": "Method not found"}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "error": error})

    router.mount("docs.test", failing)
    opened = await open_grants(gateway, agent, clock, Grant("/docs/search"))
    status, body = await call(
        gateway, agent, opened.delegations, "/docs/search", {"q": "x"}, clock=clock
    )
    assert status == 200
    assert body["outcome"]["status"] == "error"
    assert body["outcome"]["error"]["code"] == "mcp_-32601"


def test_link_transport_from_config():
    [mcp, a2a] = routes_from_config(
        [
            {
                "cmd": "/docs/search",
                "description": "Docs",
                "link": {"url": "https://d/", "did": "did:web:d", "transport": "mcp"},
            },
            {"cmd": "/wiki", "link": {"url": "https://w/", "did": "did:web:w", "transport": "a2a"}},
        ]
    )
    assert isinstance(mcp.forward, Link) and mcp.forward.transport == "mcp"
    assert mcp.description == "Docs"
    assert isinstance(a2a.forward, Link) and a2a.forward.transport == "a2a"
    try:
        Link("https://x/", did="did:web:x", transport="grpc")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown transport is refused")


# ---------------------------------------------------------------------------
# tools/list
# ---------------------------------------------------------------------------


def mcp_request(method: str, params: dict[str, Any], request_id: int = 9) -> bytes:
    return json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    ).encode()


async def mcp_post(
    gateway,
    server: str,
    body: bytes,
    headers: dict[str, str] | None = None,
    host: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """POST to the MCP endpoint of ``server`` (``/mcp<cmd>``)."""
    response = await gateway.app.handle(
        HttpRequest("POST", "/mcp" + server, dict(headers or {}), body, host)
    )
    return response.status, json.loads(response.body) if response.body else {}


async def mcp_call(
    gateway,
    holder,
    chain,
    server: str,
    name: str,
    arguments: dict[str, Any],
    *,
    cmd: str | None = None,
    host: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """A signed tools/call in the MCP binding: cmd the server's, args {name, arguments}."""
    invocation = invoke(
        holder.key,
        iss=holder.did,
        aud=gateway.construct.did,
        cmd=cmd or server,
        args=mcp_args(name, arguments),
        chain=chain,
        caller_task_id=new_task_id(),
    )
    params = mcp_tools_call_params(name, arguments, SignedEnvelopes.of(invocation, chain))
    return await mcp_post(gateway, server, mcp_request("tools/call", params), host=host)


async def tools_list(
    gateway,
    *chains,
    server: str = "/crm/contacts/read",
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A listing: no invocation, the chains concatenated in the proofs binding (§7.5)."""
    params: dict[str, Any] = {}
    if chains or meta is not None:
        proofs = [d.to_base64url() for chain in chains for d in chain]
        params["_meta"] = {"atp/proofs": proofs, **(meta or {})}
    status, answer = await mcp_post(gateway, server, mcp_request("tools/list", params))
    assert status == 200
    return answer


def names(answer: dict[str, Any]) -> list[str]:
    return [t["name"] for t in answer["result"]["tools"]]


async def test_tools_list_names_what_each_chain_permits(gateway, agent, clock):
    policy = [["==", ".region", "EU"]]
    opened = await open_grants(
        gateway, agent, clock, Grant("/crm/contacts/read", pol=policy), Grant("/docs")
    )
    crm, docs = opened.delegations

    answer = await tools_list(gateway, [crm])
    # A single-tool HTTP server: its tool is the command's last segment, described by
    # the route; a policy on the arguments is unknown at listing, so the tool is listed.
    assert answer["result"]["tools"] == [
        {
            "name": "read",
            "description": "The server /crm/contacts/read (ATP Construct)",
            "inputSchema": {"type": "object"},
        }
    ]
    # A chain that does not cover the server lists nothing on its endpoint.
    assert names(await tools_list(gateway, [docs])) == []
    # Several chains in one proofs array; each server has its own endpoint.
    assert names(await tools_list(gateway, [crm], [docs])) == ["read"]
    answer = await tools_list(gateway, [crm], [docs], server="/docs/search")
    [tool] = answer["result"]["tools"]
    assert tool["name"] == "search" and tool["description"] == "Search the documentation"

    # Listing is not a call: nothing forwarded or recorded.
    record = gateway.construct.task_record(opened.task_id)
    assert record["uses"] == []


async def test_tools_list_under_a_broad_delegation_lists_every_server(gateway, agent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/"))
    listed = {
        route.cmd: names(await tools_list(gateway, opened.delegations, server=route.cmd))
        for route in gateway.construct.routes
    }
    assert listed == {
        "/crm/contacts/read": ["read"],
        "/notes/create": ["create_note"],
        "/kb/search": ["search"],
        "/docs/search": ["search"],
        "/wiki/search": ["search"],
    }


async def test_tools_list_for_an_onward_holder(gateway, agent, subagent, clock):
    from atp.core.signed_requests import delegate

    opened = await open_grants(gateway, agent, clock, Grant("/kb", max_depth=2), Grant("/crm"))
    kb, crm = opened.delegations
    onward = delegate(
        agent.key,
        iss=agent.did,
        aud=subagent.did,
        cmd="/kb/search",
        exp=kb.exp,
        root_task_id=opened.task_id,
        issuer_task_id=new_task_id(),
        chain=[kb],
        pol=[["like", ".q", "atp*"]],
    )
    assert names(await tools_list(gateway, [kb, onward], server="/kb/search")) == ["search"]
    # A policy definitely false for the name hides the tool.
    hidden = delegate(
        agent.key,
        iss=agent.did,
        aud=subagent.did,
        cmd="/kb/search",
        exp=kb.exp,
        root_task_id=opened.task_id,
        issuer_task_id=new_task_id(),
        chain=[kb],
        pol=[["==", ".name", "other"]],
    )
    assert names(await tools_list(gateway, [kb, hidden], server="/kb/search")) == []
    # The agent's chain names another holder than the subagent's: not listed with it.
    assert names(await tools_list(gateway, [kb, onward], [crm], server="/kb/search")) == ["search"]
    assert names(await tools_list(gateway, [kb, onward], [crm])) == []


async def test_tools_list_without_valid_chains_lists_nothing(gateway, agent, subagent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/"))
    empty = {"jsonrpc": "2.0", "result": {"tools": []}, "id": 9}
    assert await tools_list(gateway) == empty
    assert await tools_list(gateway, meta={"atp/proofs": ["not-a-delegation"]}) == empty
    # A chain rooted in another Construct.
    from atp.core.signed_requests import delegate

    foreign = delegate(
        subagent.key,
        iss=subagent.did,
        aud=agent.did,
        cmd="/",
        exp=opened.delegations[0].exp,
        root_task_id=opened.task_id,
    )
    assert await tools_list(gateway, [foreign]) == empty
    # An onward delegation presented without the root of its chain.
    onward = delegate(
        agent.key,
        iss=agent.did,
        aud=subagent.did,
        cmd="/kb",
        exp=opened.delegations[0].exp,
        root_task_id=opened.task_id,
        issuer_task_id=new_task_id(),
        chain=opened.delegations,
    )
    assert await tools_list(gateway, [onward], server="/kb/search") == empty


async def test_tools_list_ignores_an_invocation(gateway, agent, clock):
    """A listing carries no invocation (§7.5); one sent along changes nothing."""
    opened = await open_grants(gateway, agent, clock, Grant("/crm/contacts/read"))
    answer = await tools_list(gateway, opened.delegations, meta={"atp/invocation": "garbage"})
    assert names(answer) == ["read"]


async def test_tools_list_lists_nothing_for_a_chain_r_no_longer_permits(gateway, agent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/crm/contacts/read"))
    chain = opened.delegations
    assert names(await tools_list(gateway, chain)) == ["read"]
    gateway.construct.withdraw_grant(opened.task_id, chain[0])
    assert names(await tools_list(gateway, chain)) == []


async def test_tools_list_after_r_closes_lists_nothing(gateway, agent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/crm/contacts/read"))
    await gateway.construct.close_task(opened.task_id, None, error={"code": "x", "message": "x"})
    assert names(await tools_list(gateway, opened.delegations)) == []


async def test_tools_list_after_expiry_lists_nothing(gateway, agent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/crm/contacts/read"))
    clock.advance(3600)
    assert names(await tools_list(gateway, opened.delegations)) == []


async def test_mcp_initialize_and_ping(gateway):
    for method, expected in (("initialize", "capabilities"), ("ping", None)):
        status, answer = await mcp_post(gateway, "/kb/search", mcp_request(method, {}))
        result = answer["result"]
        if expected:
            assert result["capabilities"] == {"tools": {"listChanged": False}}
            assert result["serverInfo"]["name"] == "atp-construct/kb/search"
        else:
            assert result == {}
    note = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
    response = await gateway.app.handle(HttpRequest("POST", "/mcp/kb/search", {}, note))
    assert response.status == 202


async def test_the_base_path_serves_no_mcp_tools_and_unknown_servers_are_not_found(gateway):
    for method in ("tools/list", "tools/call"):
        response = await gateway.app.handle(
            HttpRequest("POST", "/", {}, mcp_request(method, {"name": "x"}))
        )
        assert json.loads(response.body)["error"]["code"] == -32601
    for path in ("/mcp", "/mcp/", "/mcp/nothing", "/mcp/crm/contacts"):
        response = await gateway.app.handle(HttpRequest("POST", path, {}, mcp_request("ping", {})))
        assert response.status == 404, path
    # A trailing slash names the same endpoint.
    response = await gateway.app.handle(
        HttpRequest("POST", "/mcp/kb/search/", {}, mcp_request("ping", {}))
    )
    assert json.loads(response.body)["result"] == {}
