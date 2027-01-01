"""Token access for agents that are not ATP-compliant, and the lenient address (spec v0.3
§4.3, §7.5, §8.5): issuance, hash-only storage, checks, each call recorded as a Task whose
context names R, invalidation once R is committed, R listing those Tasks in place of an
agent Task, and which address serves which caller."""

import hashlib
import json
from typing import Any

import httpx
import pytest

from atp.construct import (
    AgentTarget,
    Grant,
    HttpRequest,
    Settings,
    TokenAccess,
    TokenStore,
    asgi,
)
from atp.construct.local import SQLiteKeyValueStore
from atp.core.proof import new_task_id

from ._world import Participant
from .conftest import CONSTRUCT_HOST, agent_target
from .test_link_and_listing import mcp_call, mcp_post, mcp_request, names
from .test_runtime import ARGS, CRM, call, deadline, dep_ids, sketch

COMPAT = "compat.construct.test"
CRM_POL = [["==", ".arguments.region", "EU"]]


def bot(label: str = "Support bot", lenient: bool = False, url: str | None = None) -> AgentTarget:
    return AgentTarget(url=url, token=TokenAccess(label, lenient))


@pytest.fixture
async def lenient_gateway(make_gateway, router):
    gateway = await make_gateway(lenient_hosts=(COMPAT,))
    router.mount_asgi(CONSTRUCT_HOST, asgi(gateway.app))
    return gateway


async def open_bot(gateway, clock, *grants: Grant, **access: Any):
    grants = grants or (Grant(CRM, CRM_POL), Grant("/docs/search"))
    return await gateway.construct.open_task(
        bot(**access), {"q": "find EU contacts"}, list(grants), deadline=deadline(clock)
    )


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def token_call(
    gateway,
    token: str,
    server: str = CRM,
    name: str = "read",
    arguments: dict[str, Any] | None = None,
    host: str | None = None,
) -> tuple[int, dict[str, Any]]:
    params = {"name": name, "arguments": ARGS if arguments is None else arguments}
    return await mcp_post(
        gateway, server, mcp_request("tools/call", params), bearer(token), host=host
    )


async def token_list(
    gateway, token: str, server: str = CRM, host: str | None = None
) -> tuple[int, dict[str, Any]]:
    return await mcp_post(gateway, server, mcp_request("tools/list", {}), bearer(token), host)


# ---------------------------------------------------------------------------
# Issuance and storage
# ---------------------------------------------------------------------------


async def test_issuing_returns_the_token_and_the_endpoints(lenient_gateway, clock):
    opened = await open_bot(lenient_gateway, clock)
    access = opened.access
    assert access is not None and opened.delegations == []
    assert access.token.startswith("atp_") and len(access.token) >= 4 + 43  # 256 bits
    assert access.label == "Support bot" and access.lenient is False
    assert access.expires_at == int(opened.deadline.timestamp())
    assert access.endpoints == {
        CRM: f"https://{CONSTRUCT_HOST}/mcp{CRM}",
        "/docs/search": f"https://{CONSTRUCT_HOST}/mcp/docs/search",
    }
    assert access.lenient_endpoints == {}
    # The agent is told of its servers and the token in the request it is sent.
    body = json.loads(opened.body)
    assert body["mcp_servers"] == [
        {
            "type": "url",
            "name": "crm-contacts-read",
            "url": access.endpoints[CRM],
            "authorization_token": access.token,
        },
        {
            "type": "url",
            "name": "docs-search",
            "url": access.endpoints["/docs/search"],
            "authorization_token": access.token,
        },
    ]
    assert "ATP-Proofs" not in opened.headers and "parts" not in body
    # R records the label and the permitted cmd/pol, and the request without the token.
    record = lenient_gateway.construct.task_record(opened.task_id)
    invocation = record["invocation"]
    assert invocation["input"]["label"] == "Support bot"
    assert invocation["input"]["permitted"] == [
        {"cmd": CRM, "pol": CRM_POL},
        {"cmd": "/docs/search", "pol": []},
    ]
    [part] = invocation["input"]["parts"]
    assert part["type"] == "http/request"
    assert part["data"]["body_digest"] != "sha256:" + hashlib.sha256(opened.body).hexdigest()
    assert access.token not in json.dumps(record)
    assert record["grants"] == [] and record["agent"]["did"] is None


async def test_the_token_is_stored_only_as_its_hash(lenient_gateway, clock, tmp_path):
    opened = await open_bot(lenient_gateway, clock)
    assert opened.access is not None
    token = opened.access.token
    digest = "sha256:" + hashlib.sha256(token.encode()).hexdigest()
    stored = lenient_gateway.kv.get("token:" + digest)
    assert stored is not None and stored.value["task_id"] == opened.task_id
    assert lenient_gateway.construct.task_record(opened.task_id)["token"] == digest
    # Nowhere in the store, nor in a recorded use.
    status, answer = await token_call(lenient_gateway, token)
    assert status == 200, answer
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert token.encode() not in path.read_bytes(), path


def test_token_store_issue_lookup_and_expiry(tmp_path):
    now = [1000.0]
    kv = SQLiteKeyValueStore(tmp_path / "kv.db", clock=lambda: now[0])
    tokens = TokenStore(kv, clock=lambda: now[0])
    token, digest = tokens.issue(
        task_id="r", permitted=[{"cmd": "/a", "pol": []}], label="x", lenient=True, expires_at=1100
    )
    assert token != digest and digest.startswith("sha256:")
    found = tokens.lookup(token)
    assert found is not None and found[0] == digest and found[1]["lenient"] is True
    assert tokens.lookup(token + "x") is None and tokens.lookup("") is None
    other, _ = tokens.issue(task_id="r", permitted=[], label="x", lenient=False, expires_at=1100)
    assert other != token
    now[0] = 1100.0
    assert tokens.lookup(token) is None


async def test_a_lenient_token_needs_a_lenient_address(gateway, clock):
    with pytest.raises(ValueError, match="lenient address"):
        await open_bot(gateway, clock, lenient=True)


async def test_lenient_tokens_name_the_lenient_endpoints(lenient_gateway, clock):
    opened = await open_bot(lenient_gateway, clock, lenient=True)
    assert opened.access is not None
    assert opened.access.lenient_endpoints[CRM] == f"https://{COMPAT}/mcp{CRM}"
    # The agent is told of the lenient address's endpoints.
    body = json.loads(opened.body)
    assert body["mcp_servers"][0]["url"] == f"https://{COMPAT}/mcp{CRM}"


def test_agents_identified_by_did_are_never_issued_tokens():
    with pytest.raises(ValueError, match="never issued a token"):
        AgentTarget(did="did:web:x", url="https://a/", token=TokenAccess("x"))
    record = {"did": None, "url": None, "transport": "http", "token": {"label": "x"}}
    assert AgentTarget(**record).token == TokenAccess("x")


async def test_an_atp_agent_gets_delegations_and_no_token(gateway, agent, clock):
    opened = await gateway.construct.open_task(
        agent_target(agent), "q", [Grant(CRM)], deadline=deadline(clock)
    )
    assert opened.access is None and len(opened.delegations) == 1
    assert gateway.construct.task_record(opened.task_id)["token"] is None
    assert "mcp_servers" not in json.loads(opened.body)


# ---------------------------------------------------------------------------
# Calls: checked and recorded as Tasks; the token-access shape (§8.5)
# ---------------------------------------------------------------------------


async def test_token_calls_are_checked_and_recorded_with_r_as_their_invoker(
    lenient_gateway, services, exchange, clock
):
    gateway = lenient_gateway
    opened = await open_bot(gateway, clock)
    assert opened.access is not None
    token = opened.access.token

    status, first = await token_call(gateway, token)
    assert status == 200 and "isError" not in first["result"], first
    u1 = first["result"]["_meta"]["_atp_task_id"]
    assert services.crm_calls[-1].url.params["region"] == "EU"
    status, second = await token_call(gateway, token, "/docs/search", "search", {"q": "tokens"})
    assert status == 200 and "isError" not in second["result"], second
    u2 = second["result"]["_meta"]["_atp_task_id"]

    construct = gateway.construct
    # §8.5, token access: R stands for the agent; each call's Task names R in its
    # context and lists nothing but what it forwarded to (no chain).
    by_r = {"invoked_by": {"system_uri": construct.system_uri, "task_id": opened.task_id}}
    u1_sketch = sketch(exchange, construct.system_id, u1)
    assert dep_ids(u1_sketch) == [] and u1_sketch["atp_metadata"]["context"] == by_r
    u2_sketch = sketch(exchange, construct.system_id, u2)
    assert opened.task_id not in dep_ids(u2_sketch) and u1 not in dep_ids(u2_sketch)
    assert u2_sketch["atp_metadata"]["context"] == by_r
    record = construct.task_record(opened.task_id)
    assert [u["task_id"] for u in record["uses"]] == [u1, u2]
    assert record["uses"][0]["token"] == "Support bot" and "caller_task_id" not in record["uses"][0]

    proof = await construct.proofs.get(u1)
    assert proof is not None
    assert proof.invocation["trigger"] == {"source": "agent", "authenticated": True}
    recorded = proof.invocation["input"]
    assert recorded["label"] == "Support bot"
    assert recorded["permitted"] == [
        {"cmd": CRM, "pol": CRM_POL},
        {"cmd": "/docs/search", "pol": []},
    ]
    assert [p["type"] for p in recorded["parts"]] == ["mcp/tools-call"]  # no signed request
    assert recorded["parts"][0]["data"] == {"name": "read", "arguments": ARGS}
    assert token not in json.dumps(proof.model_dump(mode="json"))

    # A listing with the token: the permitted servers' tools; not a use.
    status, answer = await token_list(gateway, token)
    assert status == 200 and names(answer) == ["read"]
    status, answer = await token_list(gateway, token, "/kb/search")
    assert status == 200 and names(answer) == []
    assert len(construct.task_record(opened.task_id)["uses"]) == 2

    # R lists every Task recorded for the agent's calls, in order, and records the
    # agent's answer as received; its context is empty (§8.5).
    answer_received = {"answer": "Ada, EU"}
    closed = await construct.close_task(opened.task_id, answer_received)
    r_sketch = sketch(exchange, construct.system_id, opened.task_id)
    assert dep_ids(r_sketch) == [u1, u2]
    assert r_sketch["atp_metadata"]["context"] == {}
    assert closed.outcome["result"]["response"] == answer_received
    order = [t for sid, t in exchange.commit_order if sid == construct.system_id]
    assert order.index(u1) < order.index(opened.task_id) and order.index(u2) < order.index(
        opened.task_id
    )
    # A call made with a token passes §9.2 step 13 by R's listing.
    challenger = await Participant("token-auditor", "agent").register()
    _, verified, message = await challenger.client.challenge(
        "https://construct.test/",
        u1,
        target_did=construct.did,
        target_system_id=construct.system_id,
    )
    assert verified, message


async def test_token_listings_evaluate_policies_on_the_name(lenient_gateway, clock):
    opened = await open_bot(
        lenient_gateway,
        clock,
        Grant("/docs/search", [["==", ".name", "other"]]),
        Grant(CRM, [["like", ".name", "re*"], ["==", ".arguments.region", "EU"]]),
    )
    assert opened.access is not None
    status, answer = await token_list(lenient_gateway, opened.access.token, "/docs/search")
    assert status == 200 and names(answer) == []
    status, answer = await token_list(lenient_gateway, opened.access.token)
    assert names(answer) == ["read"]


async def test_token_refusals(lenient_gateway, services, clock):
    gateway = lenient_gateway
    opened = await open_bot(gateway, clock)
    assert opened.access is not None
    token = opened.access.token
    before = len(services.crm_calls)

    # Unknown token: 401, with the bearer challenge.
    response = await gateway.app.handle(
        HttpRequest(
            "POST",
            "/mcp" + CRM,
            bearer("atp_" + "x" * 43),
            mcp_request("tools/call", {"name": "read", "arguments": ARGS}),
        )
    )
    assert response.status == 401
    assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'
    assert json.loads(response.body)["error"]["code"] == -32007
    status, _ = await token_list(gateway, "atp_nope")
    assert status == 401

    # A call outside the permitted cmd/pol: 403.
    for server, name, arguments in (
        ("/kb/search", "search", {"q": "x"}),  # a server not permitted
        (CRM, "read", {"region": "US", "limit": 1}),  # the policy is false
    ):
        status, answer = await token_call(gateway, token, server, name, arguments)
        assert (status, answer["error"]["code"]) == (403, -32007), answer
    # A tool the server does not have: -32602.
    status, answer = await token_call(gateway, token, CRM, "write")
    assert answer["error"]["code"] == -32602
    # Malformed calls.
    for params in ({"arguments": ARGS}, {"name": "read", "arguments": [1]}):
        status, answer = await mcp_post(
            gateway, CRM, mcp_request("tools/call", params), bearer(token)
        )
        assert answer["error"]["code"] == -32602, params
    # Another scheme is not a token: an unsigned call.
    status, answer = await mcp_post(
        gateway,
        CRM,
        mcp_request("tools/call", {"name": "read", "arguments": ARGS}),
        {"Authorization": f"Basic {token}"},
    )
    assert answer["error"]["code"] == -32006
    # Nothing was forwarded or recorded.
    assert len(services.crm_calls) == before
    assert gateway.construct.task_record(opened.task_id)["uses"] == []


async def test_a_token_is_invalid_once_r_closes_and_r_closes_without_an_agent_task(
    lenient_gateway, exchange, clock
):
    gateway = lenient_gateway
    opened = await open_bot(gateway, clock)
    assert opened.access is not None
    token = opened.access.token
    status, answer = await token_call(gateway, token)
    use = answer["result"]["_meta"]["_atp_task_id"]

    answer_received = {"answer": "Ada, EU"}  # a plain answer: no ATP response context
    closed = await gateway.construct.close_task(opened.task_id, answer_received)
    assert closed.agent_task_id is None
    assert dep_ids({"dependencies": [d.model_dump() for d in closed.dependencies]}) == [use]
    assert closed.outcome["status"] == "success"
    assert closed.outcome["result"]["response"] == answer_received
    assert closed.omissions.checked == [] and closed.omissions.omitted == {}
    assert dep_ids(sketch(exchange, gateway.construct.system_id, opened.task_id)) == [use]

    status, answer = await token_call(gateway, token)
    assert status == 401 and "committed" in answer["error"]["message"]
    status, _ = await token_list(gateway, token)
    assert status == 401


async def test_no_commit_remains_pending_after_the_answer(lenient_gateway, exchange, clock):
    """Hold and release (§8.5): a call released with commit_pending is committed once the
    Exchange accepts it, and R, which lists it (token access), is committed after it,
    without being refused for naming an uncommitted Task; nothing stays pending or
    scheduled once the answer is recorded."""
    gateway = lenient_gateway
    opened = await open_bot(gateway, clock)
    exchange.down = True
    status, answer = await token_call(gateway, opened.access.token)
    use = answer["result"]["_meta"]["_atp_task_id"]
    assert (
        status == 200
        and answer["result"]["_meta"]["atp/response"]["atp_metadata"]["commit_pending"]
    )
    assert gateway.construct.commit_state(use)["state"] == "pending"
    exchange.down = False
    closed = await gateway.construct.close_task(opened.task_id, {"answer": "done"})
    assert not closed.commit_pending
    construct = gateway.construct
    assert construct.is_committed(use) and construct.is_committed(opened.task_id)
    order = [t for s, t in exchange.commit_order if s == construct.system_id]
    assert order == [use, opened.task_id]
    assert dep_ids(sketch(exchange, construct.system_id, opened.task_id)) == [use]
    assert not [n for n in gateway.scheduler.pending if n.startswith("commit-")]
    assert "deadline-" + opened.task_id not in gateway.scheduler.pending


async def test_a_token_expires_at_rs_deadline(lenient_gateway, clock):
    opened = await open_bot(lenient_gateway, clock)
    assert opened.access is not None
    clock.advance(601)
    status, _ = await token_call(lenient_gateway, opened.access.token)
    assert status == 401


async def test_a_token_is_bound_to_its_task(lenient_gateway, clock):
    one = await open_bot(lenient_gateway, clock)
    two = await open_bot(lenient_gateway, clock, label="Other bot")
    assert one.access is not None and two.access is not None
    status, answer = await token_call(lenient_gateway, two.access.token)
    assert status == 200
    assert lenient_gateway.construct.task_record(one.task_id)["uses"] == []
    assert len(lenient_gateway.construct.task_record(two.task_id)["uses"]) == 1


async def test_run_task_with_a_token_agent(lenient_gateway, router, exchange, clock):
    """The Construct invokes an agent that is not ATP-compliant; the agent calls back with
    its token and answers plainly; R lists the Task recorded for its call (§8.5)."""
    seen: list[dict[str, Any]] = []

    async def support_bot(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        [crm, _] = body["mcp_servers"]
        call_ = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
        call_["params"] = {"name": "read", "arguments": {"region": "EU", "limit": 3}}
        async with httpx.AsyncClient() as http:
            answer = await http.post(
                crm["url"],
                json=call_,
                headers={"Authorization": f"Bearer {crm['authorization_token']}"},
            )
        text = answer.json()["result"]["content"][0]["text"]
        return httpx.Response(200, json={"answer": json.loads(text)["count"]})

    router.mount("bot.test", support_bot)
    closed = await lenient_gateway.construct.run_task(
        bot(url="https://bot.test/run"),
        {"q": "how many EU contacts?"},
        [Grant(CRM, CRM_POL), Grant("/docs/search")],
        deadline=deadline(clock),
    )
    assert closed.outcome["status"] == "success", closed.outcome
    assert closed.outcome["result"]["response"] == {"answer": 1}
    assert closed.agent_task_id is None
    [use] = lenient_gateway.construct.task_record(closed.task_id)["uses"]
    assert [d.task_id for d in closed.dependencies] == [use["task_id"]]
    assert seen[0]["q"] == "how many EU contacts?"


async def test_open_and_close_events_for_a_token_agent(lenient_gateway, clock):
    construct = lenient_gateway.construct
    opened = await construct.handle_event(
        {
            "atp_construct": "open_task",
            "agent": {"token": {"label": "Chat", "lenient": True}},
            "request": {"q": "hi"},
            "grants": [{"cmd": CRM, "pol": CRM_POL}],
            "deadline_seconds": 120,
        }
    )
    access = opened["access"]
    assert opened["delegations"] == [] and access["label"] == "Chat" and access["lenient"]
    assert access["endpoints"] == {CRM: f"https://{CONSTRUCT_HOST}/mcp{CRM}"}
    assert access["lenient_endpoints"] == {CRM: f"https://{COMPAT}/mcp{CRM}"}
    status, answer = await token_call(lenient_gateway, access["token"], host=COMPAT)
    assert status == 200, answer
    closed = await construct.handle_event(
        {"atp_construct": "close_task", "task_id": opened["task_id"], "response": "done"}
    )
    assert closed["outcome"]["result"]["response"] == "done"
    assert closed["agent_task_id"] is None
    status, _ = await token_call(lenient_gateway, access["token"], host=COMPAT)
    assert status == 401


# ---------------------------------------------------------------------------
# Strict and lenient addresses
# ---------------------------------------------------------------------------


async def test_the_lenient_address_serves_only_lenient_tokens(
    lenient_gateway, agent, services, clock
):
    gateway = lenient_gateway
    strict_only = await open_bot(gateway, clock, label="strict bot")
    lenient = await open_bot(gateway, clock, label="lenient bot", lenient=True)
    signed = await gateway.construct.open_task(
        agent_target(agent), "q", [Grant(CRM, CRM_POL)], deadline=deadline(clock)
    )
    assert strict_only.access is not None and lenient.access is not None

    for host in (COMPAT, "COMPAT.construct.test:443", "compat.construct.test."):
        # A lenient token is served on the lenient address.
        status, answer = await token_call(gateway, lenient.access.token, host=host)
        assert status == 200 and "isError" not in answer["result"], (host, answer)
        status, answer = await token_list(gateway, lenient.access.token, host=host)
        assert status == 200 and names(answer) == ["read"]
        # Any other token is refused there.
        status, answer = await token_call(gateway, strict_only.access.token, host=host)
        assert (status, answer["error"]["code"]) == (403, -32007), answer
        status, answer = await token_list(gateway, strict_only.access.token, host=host)
        assert status == 403
        # So is every signed request, and every call without a token.
        status, answer = await mcp_call(
            gateway, agent, signed.delegations, CRM, "read", ARGS, host=host
        )
        assert (status, answer["error"]["code"]) == (403, -32007), answer
        status, answer = await mcp_post(gateway, CRM, mcp_request("tools/list", {}), host=host)
        assert status == 403
    # The base path refuses everything there: the HTTP binding, Challenges, A2A.
    headers, body = agent.signed_http(
        gateway.construct.did, signed.delegations, CRM, {"region": "EU"}, new_task_id()
    )
    response = await gateway.app.handle(HttpRequest("POST", "/", headers, body, COMPAT))
    assert response.status == 403 and json.loads(response.body)["error"]["code"] == -32007
    challenge = mcp_request("atp.challenge", {"task_id": new_task_id()})
    response = await gateway.app.handle(HttpRequest("POST", "/", {"Host": COMPAT}, challenge))
    assert response.status == 403
    # initialize and ping need no authentication.
    status, answer = await mcp_post(gateway, CRM, mcp_request("initialize", {}), host=COMPAT)
    assert status == 200 and "capabilities" in answer["result"]

    # The strict address serves both kinds of token, and signed requests.
    for token in (strict_only.access.token, lenient.access.token):
        status, answer = await token_call(gateway, token, host=CONSTRUCT_HOST)
        assert status == 200 and "isError" not in answer["result"], answer
    status, answer = await mcp_call(
        gateway, agent, signed.delegations, CRM, "read", {"region": "EU"}, host=CONSTRUCT_HOST
    )
    assert status == 200 and "isError" not in answer["result"], answer
    # The HTTP binding (args: the body) at the base path of the strict address.
    plain = await gateway.construct.open_task(
        agent_target(agent), "q", [Grant(CRM)], deadline=deadline(clock)
    )
    status, body = await call(gateway, agent, plain.delegations, CRM, {"region": "EU"})
    assert status == 200 and body["outcome"]["status"] == "success", body


async def test_the_lenient_host_comes_from_the_host_header(lenient_gateway, router, clock):
    strict_only = await open_bot(lenient_gateway, clock)
    lenient = await open_bot(lenient_gateway, clock, label="lenient", lenient=True)
    assert strict_only.access is not None and lenient.access is not None
    request = mcp_request("tools/call", {"name": "read", "arguments": ARGS})
    response = await lenient_gateway.app.handle(
        HttpRequest(
            "POST", "/mcp" + CRM, {**bearer(strict_only.access.token), "Host": COMPAT}, request
        )
    )
    assert response.status == 403
    # Over ASGI, the Host header as the client sent it.
    router.mount_asgi(COMPAT, asgi(lenient_gateway.app))
    async with httpx.AsyncClient() as http:
        for token, expected in ((strict_only.access.token, 403), (lenient.access.token, 200)):
            answer = await http.post(
                f"https://{COMPAT}/mcp{CRM}", content=request, headers=bearer(token)
            )
            assert answer.status_code == expected, answer.text


def test_lenient_hosts_settings():
    settings = Settings(lenient_hosts=("A.example:8443", " b.example. ", ""))
    assert settings.lenient_hosts == ("a.example", "b.example")
    assert settings.is_lenient("a.example") and settings.is_lenient("B.EXAMPLE:443")
    assert not settings.is_lenient("c.example") and not settings.is_lenient(None)
    assert not Settings().is_lenient("a.example")
    assert Settings(lenient_hosts="a.example,b.example").lenient_hosts == (  # type: ignore[arg-type]
        "a.example",
        "b.example",
    )


async def test_a_token_call_holds_nothing_for_an_omission_check(lenient_gateway, clock):
    """Spec v0.3 §9.5: a call made with a token names no caller Task, so no caller
    window is read and its Task's Proof is kept as §5.1 says, nothing longer."""
    gateway = lenient_gateway
    gateway.construct.client.config.proof_ttl_seconds = 30
    opened = await open_bot(gateway, clock)
    assert opened.access is not None
    status, answer = await token_call(gateway, opened.access.token)
    assert status == 200, answer
    call_task = answer["result"]["_meta"]["_atp_task_id"]
    assert await gateway.construct.proofs.retained_until(call_task) is None
    closed = await gateway.construct.close_task(opened.task_id, None)
    assert closed.omissions.pending == [] and closed.omissions.checked == []
    assert await gateway.construct.proofs.retained_until(call_task) is None
