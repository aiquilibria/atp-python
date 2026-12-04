"""Linking to ATP systems over MCP and A2A (spec v0.3 §4.3, §7.5), and MCP ``tools/list`` on
the Construct's entry point: the capabilities the caller's delegation chain permits."""

import json
from typing import Any

from atp.construct import Grant, HttpRequest, Link, routes_from_config
from atp.core.proof import new_task_id
from atp.core.signed_requests import SignedEnvelopes, invoke, with_meta
from atp.core.ucan import decode_invocation

from .conftest import agent_target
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
    assert params["name"] == "docs.search" and params["arguments"] == {"q": "atp"}
    invocation = decode_invocation(params["_meta"]["atp/invocation"])
    assert invocation.args == {"q": "atp"}  # args are the tool arguments (§7.5)
    assert invocation.cmd == "/docs/search" and invocation.prf == []
    assert params["_meta"]["atp_metadata"]["caller_task_id"] == use
    assert services.linked_callers == [gateway.construct.did]

    result = body["outcome"]["result"]["response"]
    toolbox_task = result["_meta"]["_atp_task_id"]
    assert result["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"] == toolbox_task
    assert result["structuredContent"] == {"hits": ["doc about atp"]}
    deps = sketch(exchange, gateway.construct.system_id, use)["dependencies"]
    assert dep_ids({"dependencies": deps}) == [opened.task_id, toolbox_task]
    assert deps[1]["system_uri"] == services.toolbox.system_uri
    assert deps[1]["evaluations"][0]["evaluation_result"] == "verified"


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
    assert dep_ids({"dependencies": deps}) == [opened.task_id, toolbox_task]
    assert deps[1]["evaluations"][0]["evaluation_result"] == "verified"


async def test_mcp_caller_reaches_an_mcp_linked_toolbox(gateway, agent, services, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/docs/search"))
    arguments = {"q": "chains"}
    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=gateway.construct.did,
        cmd="/docs/search",
        args=arguments,
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    params = {
        "name": "docs.search",
        "arguments": arguments,
        "_meta": with_meta({}, SignedEnvelopes.of(invocation, opened.delegations)),
    }
    request = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": params}
    response = await gateway.app.handle(HttpRequest("POST", "/", {}, json.dumps(request).encode()))
    result = json.loads(response.body)["result"]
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


async def tools_list(gateway, *chains, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """A listing: no invocation, the chains concatenated in the proofs binding (§7.5)."""
    params: dict[str, Any] = {}
    if chains or meta is not None:
        proofs = [d.to_base64url() for chain in chains for d in chain]
        params["_meta"] = {"atp/proofs": proofs, **(meta or {})}
    request = {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": params}
    response = await gateway.app.handle(HttpRequest("POST", "/", {}, json.dumps(request).encode()))
    assert response.status == 200
    answer: dict[str, Any] = json.loads(response.body)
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
    [tool] = answer["result"]["tools"]
    assert tool["name"] == "crm.contacts.read"
    assert tool["inputSchema"] == {"type": "object"}
    assert tool["_meta"] == {"atp/cmd": "/crm/contacts/read", "atp/pol": [policy]}

    # Several chains in one proofs array.
    answer = await tools_list(gateway, [crm], [docs])
    assert names(answer) == ["crm.contacts.read", "docs.search"]
    assert answer["result"]["tools"][1]["description"] == "Search the documentation"

    # Listing is not a use: nothing forwarded, recorded, or chained.
    record = gateway.construct.task_record(opened.task_id)
    assert record["uses"] == [] and record["head"] is None


async def test_tools_list_under_a_broad_grant_lists_every_route_within_it(gateway, agent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/"))
    assert names(await tools_list(gateway, opened.delegations)) == [
        "crm.contacts.read",
        "docs.search",
        "kb.search",
        "notes.create",
        "wiki.search",
    ]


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
    answer = await tools_list(gateway, [kb, onward])
    [tool] = answer["result"]["tools"]
    assert tool["_meta"] == {"atp/cmd": "/kb/search", "atp/pol": [[], [["like", ".q", "atp*"]]]}
    # The agent's chain names another holder than the subagent's: not listed with it.
    assert names(await tools_list(gateway, [kb, onward], [crm])) == ["kb.search"]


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
    assert await tools_list(gateway, [onward]) == empty


async def test_tools_list_ignores_an_invocation(gateway, agent, clock):
    """A listing carries no invocation (§7.5); one sent along changes nothing."""
    opened = await open_grants(gateway, agent, clock, Grant("/crm/contacts/read"))
    answer = await tools_list(gateway, opened.delegations, meta={"atp/invocation": "garbage"})
    assert names(answer) == ["crm.contacts.read"]


async def test_tools_list_lists_nothing_for_a_chain_r_no_longer_permits(gateway, agent, clock):
    opened = await open_grants(gateway, agent, clock, Grant("/crm/contacts/read"))
    chain = opened.delegations
    assert names(await tools_list(gateway, chain)) == ["crm.contacts.read"]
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
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}
        response = await gateway.app.handle(
            HttpRequest("POST", "/", {}, json.dumps(request).encode())
        )
        result = json.loads(response.body)["result"]
        if expected:
            assert result["capabilities"] == {"tools": {"listChanged": False}}
        else:
            assert result == {}
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    response = await gateway.app.handle(HttpRequest("POST", "/", {}, json.dumps(note).encode()))
    assert response.status == 202
