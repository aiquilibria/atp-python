"""The Construct runtime (spec v0.3 §4.3, §5.6, §7.6, §8.5, §9.5): opening a Task, serving
delegated capabilities, the violations of the §8.5 table, closing, and commit order."""

import asyncio
import json
import threading
from datetime import UTC, datetime

import httpx
import pytest

from atp.construct import (
    AgentTarget,
    ConditionFailedError,
    Construct,
    Grant,
    HttpRequest,
    Settings,
)
from atp.construct.local import SQLiteKeyValueStore
from atp.core.assessment_signature import evidence_hash
from atp.core.challenge import ChallengeHandler
from atp.core.exceptions import ATPProofExpiredError
from atp.core.identity import ExchangeResolver
from atp.core.models import Dependency
from atp.core.parts import delegations_of, invocations_of
from atp.core.proof import new_task_id
from atp.core.signed_requests import RequestVerifier, SignedEnvelopes, delegate, with_meta
from atp.core.ucan import sign_delegation

from ._world import FakeExchange, Participant, parse_proofs_header
from .conftest import CRM_TOKEN, agent_target

CRM = "/crm/contacts/read"
CRM_POLICY = [["==", ".region", "EU"], ["<=", ".limit", 100]]
ARGS = {"region": "EU", "limit": 10}


def deadline(clock, seconds: float = 600) -> datetime:
    return datetime.fromtimestamp(clock() + seconds, tz=UTC)


async def open_crm(gateway, agent, clock, **grant):
    grant.setdefault("pol", CRM_POLICY)
    return await gateway.construct.open_task(
        agent_target(agent),
        {"q": "find EU contacts"},
        [Grant(CRM, **grant)],
        deadline=deadline(clock),
    )


async def call(gateway, holder, chain, cmd=CRM, args=ARGS, caller=None, clock=None, **kw):
    headers, body = holder.signed_http(
        gateway.construct.did,
        chain,
        cmd,
        args,
        caller if caller is not None else new_task_id(),
        now=int(clock()) if clock else None,
        **kw,
    )
    return await gateway.call(headers, body)


def sketch(exchange, system_id, task_id):
    found = exchange.sketch(system_id, task_id)
    assert found is not None, f"{task_id} is not committed"
    return found


def dep_ids(sketch_):
    return [d["task_id"] for d in sketch_["dependencies"]]


# ---------------------------------------------------------------------------
# Open (§8.5 step 1, §7.6, §5.6)
# ---------------------------------------------------------------------------


async def test_open_signs_one_delegation_per_grant_and_records_r(gateway, agent, clock):
    early = int(clock()) + 60
    opened = await gateway.construct.open_task(
        agent_target(agent),
        {"q": "summarize"},
        [Grant(CRM, CRM_POLICY, max_depth=2), Grant("/kb/search", exp=early)],
        deadline=deadline(clock),
    )
    r = opened.task_id
    crm, kb = opened.delegations
    assert crm.iss == crm.sub == gateway.construct.did and crm.aud == agent.did
    assert crm.atp_meta == {"root_task_id": r, "issuer_task_id": r, "max_depth": 2}
    assert crm.pol == CRM_POLICY and crm.exp == int(opened.deadline.timestamp())
    assert kb.exp == early and "max_depth" not in kb.atp_meta

    body = json.loads(opened.body)
    assert body["atp_metadata"]["caller_task_id"] == r
    # The delegations are ucan/delegation parts of the request, and in ATP-Proofs (§7.5).
    assert [p["type"] for p in body["parts"]] == ["ucan/delegation"] * 2
    assert [d.cid for d in delegations_of(body["parts"])] == [d.cid for d in opened.delegations]
    assert body["atp_metadata"]["requester_system_uri"] == gateway.construct.system_uri
    assert parse_proofs_header(opened.headers["ATP-Proofs"]) == [
        d.to_base64url() for d in opened.delegations
    ]

    record = gateway.construct.task_record(r)
    assert record["state"] == "open" and record["uses"] == [] and record["continues"] is None
    assert "head" not in record  # no chain of calls (§8.5)
    invocation = record["invocation"]
    assert invocation["trigger"] == {"source": "construct"}
    parts = invocation["input"]["parts"]
    assert [p["type"] for p in parts] == ["ucan/delegation", "ucan/delegation", "http/request"]
    assert [d.cid for d in delegations_of(parts)] == [d.cid for d in opened.delegations]
    assert "deadline-" + r in gateway.scheduler.pending

    # The agent verifies the delegations on receipt (§9.4).
    verifier = RequestVerifier(ExchangeResolver(agent.client), agent.did)
    chain = await verifier.verify_delegations(parse_proofs_header(opened.headers["ATP-Proofs"])[:1])
    assert chain[0].cid == crm.cid


# ---------------------------------------------------------------------------
# Serve (§8.5 steps 3-4)
# ---------------------------------------------------------------------------


async def test_serve_proxies_with_held_credentials_and_records_each_call_as_a_task(
    gateway, agent, exchange, services, clock
):
    opened = await open_crm(gateway, agent, clock)
    r, chain = opened.task_id, opened.delegations
    a_task = new_task_id()

    status, first = await call(gateway, agent, chain, caller=a_task, clock=clock)
    assert status == 200
    u1 = first["atp_metadata"]["responder_task_id"]
    assert first["atp_metadata"]["responder_system_uri"] == gateway.construct.system_uri
    assert "commit_pending" not in first["atp_metadata"]
    assert first["outcome"]["status"] == "success"
    assert first["outcome"]["result"]["response"]["contacts"][0]["region"] == "EU"
    assert services.crm_calls[-1].headers["authorization"] == f"Bearer {CRM_TOKEN}"

    # Committed before the response was returned; no dependency (a proxied server has
    # no Task), and the context names the caller's Task the signed request names (§5.1).
    construct_id = gateway.construct.system_id
    u1_sketch = sketch(exchange, construct_id, u1)
    assert dep_ids(u1_sketch) == []
    invoked_by = {"system_uri": agent.system_uri, "task_id": a_task}
    assert u1_sketch["atp_metadata"]["context"] == {"invoked_by": invoked_by}

    status, second = await call(gateway, agent, chain, caller=a_task, clock=clock)
    u2 = second["atp_metadata"]["responder_task_id"]
    # No chain: a call's Task lists neither R nor an earlier call (§8.5).
    u2_sketch = sketch(exchange, construct_id, u2)
    assert dep_ids(u2_sketch) == [] and r not in json.dumps(u2_sketch)
    assert u2_sketch["atp_metadata"]["context"] == {"invoked_by": invoked_by}
    record = gateway.construct.task_record(r)
    assert [u["task_id"] for u in record["uses"]] == [u1, u2]
    assert all("prev" not in u for u in record["uses"])
    assert record["uses"][0]["iss"] == agent.did and record["uses"][0]["caller_task_id"] == a_task

    # The use's record: the signed request, its chain, and the request as received (§5.6).
    proof = await gateway.construct.proofs.get(u1)
    assert proof.invocation["trigger"]["source"] == "agent"
    parts = proof.invocation["input"]["parts"]
    assert [p["type"] for p in parts] == ["ucan/invocation", "ucan/delegation", "http/request"]
    assert invocations_of(parts)[0].iss == agent.did
    assert proof.outcome == first["outcome"]
    assert proof.atp_metadata.system_type == "construct"


async def test_onward_delegation_is_served_to_the_subagent(
    gateway, agent, subagent, exchange, clock
):
    opened = await open_crm(gateway, agent, clock, max_depth=2)
    a_task, s_task = new_task_id(), new_task_id()
    onward = delegate(
        agent.key,
        iss=agent.did,
        aud=subagent.did,
        cmd=CRM,
        pol=[["<=", ".limit", 20]],
        exp=opened.delegations[0].exp,
        root_task_id=opened.task_id,
        issuer_task_id=a_task,
        chain=opened.delegations,
    )
    status, body = await call(
        gateway, subagent, [*opened.delegations, onward], caller=s_task, clock=clock
    )
    assert status == 200
    use = gateway.construct.task_record(opened.task_id)["uses"][0]
    assert use["iss"] == subagent.did and use["caller_task_id"] == s_task
    proof = await gateway.construct.proofs.get(body["atp_metadata"]["responder_task_id"])
    assert len(delegations_of(proof.invocation["input"]["parts"])) == 2


async def test_link_forwards_to_an_atp_toolbox_and_lists_its_task(
    gateway, agent, exchange, services, clock
):
    opened = await gateway.construct.open_task(
        agent_target(agent), "search", [Grant("/kb/search")], deadline=deadline(clock)
    )
    status, body = await call(
        gateway, agent, opened.delegations, "/kb/search", {"q": "atp"}, clock=clock
    )
    assert status == 200 and body["outcome"]["status"] == "success"
    call_body = services.toolbox_calls[-1]
    use = body["atp_metadata"]["responder_task_id"]
    assert call_body["q"] == "atp" and call_body["atp_metadata"]["caller_task_id"] == use
    assert services.linked_callers == [gateway.construct.did]  # verified by the Toolbox
    deps = sketch(exchange, gateway.construct.system_id, use)["dependencies"]
    toolbox_task = body["outcome"]["result"]["response"]["atp_metadata"]["responder_task_id"]
    # Only the Task of the linked system it forwarded to (§8.5 step 4).
    assert [d["task_id"] for d in deps] == [toolbox_task]
    assert deps[0]["system_uri"] == services.toolbox.system_uri
    assert deps[0]["evaluations"][0]["evaluation_result"] == "verified"


async def test_mcp_tools_call_binding(gateway, agent, services, exchange, clock):
    opened = await gateway.construct.open_task(
        agent_target(agent), "note", [Grant("/notes/create")], deadline=deadline(clock)
    )
    from atp.core.signed_requests import invoke, mcp_args

    arguments = {"text": "call Ada"}
    # The MCP binding (§7.5): cmd is the endpoint's server, args {name, arguments}.
    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=gateway.construct.did,
        cmd="/notes/create",
        args=mcp_args("create_note", arguments),
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    params = {
        "name": "create_note",
        "arguments": arguments,
        "_meta": with_meta(
            {"progressToken": 1}, SignedEnvelopes.of(invocation, opened.delegations)
        ),
    }
    request = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params}
    response = await gateway.app.handle(
        HttpRequest("POST", "/mcp/notes/create", {}, json.dumps(request).encode())
    )
    result = json.loads(response.body)["result"]
    assert result["content"][0]["text"] == "noted: call Ada"
    use = result["_meta"]["_atp_task_id"]
    assert result["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"] == use
    assert result["_meta"]["atp/response"]["outcome"]["status"] == "success"
    # The caller's progress token goes to the server (§7.8: progress is forwarded only
    # with one); the ATP members do not.
    assert services.mcp_calls[-1]["params"] == {
        "name": "create_note",
        "arguments": arguments,
        "_meta": {"progressToken": 1},
    }
    proof = await gateway.construct.proofs.get(use)
    received = proof.invocation["input"]["parts"][-1]
    assert received["type"] == "mcp/tools-call"
    assert received["data"]["_meta"] == {"progressToken": 1}  # the signed request is recorded once
    assert sketch(exchange, gateway.construct.system_id, use)


async def test_a2a_message_binding(gateway, agent, clock):
    opened = await open_crm(gateway, agent, clock)
    from atp.core.signed_requests import invoke

    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=gateway.construct.did,
        cmd=CRM,
        args=ARGS,
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    message = {
        "kind": "message",
        "role": "user",
        "messageId": "m-1",
        "contextId": "ctx-1",
        "parts": [{"kind": "data", "data": ARGS}],
        "metadata": with_meta({}, SignedEnvelopes.of(invocation, opened.delegations)),
    }
    request = {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": message}}
    response = await gateway.app.handle(HttpRequest("POST", "/", {}, json.dumps(request).encode()))
    reply = json.loads(response.body)["result"]
    assert reply["role"] == "agent" and reply["contextId"] == "ctx-1"
    assert reply["parts"][0]["data"]["count"] == 1
    use = reply["metadata"]["atp/response"]["atp_metadata"]["responder_task_id"]
    proof = await gateway.construct.proofs.get(use)
    assert proof.invocation["input"]["parts"][-1]["type"] == "a2a/message"
    assert "metadata" not in proof.invocation["input"]["parts"][-1]["data"]


# ---------------------------------------------------------------------------
# Violations caught at the call (§8.5 table: prevented)
# ---------------------------------------------------------------------------


INVALID, REFUSED = -32006, -32007


def assert_refused(gateway, services, r, status, body, *, code):
    """§7.5: checks 1-5 fail with -32006 (HTTP 401), refusals with -32007 (HTTP 403)."""
    assert (status, body["error"]["code"]) == ({INVALID: 401, REFUSED: 403}[code], code), body
    assert services.crm_calls == []
    assert gateway.construct.task_record(r)["uses"] == []


async def test_unsigned_use_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    status, body = await gateway.call(
        {"content-type": "application/json"}, json.dumps(ARGS).encode()
    )
    assert_refused(gateway, services, opened.task_id, status, body, code=INVALID)


async def test_use_without_a_chain_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    status, body = await call(gateway, agent, [], clock=clock, root_task_id=opened.task_id)
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)
    assert "chain" in body["error"]["message"]


async def test_use_outside_cmd_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    status, body = await call(
        gateway, agent, opened.delegations, "/crm/contacts/write", clock=clock
    )
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)
    assert "step 4" in body["error"]["message"]


async def test_use_outside_pol_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    status, body = await call(
        gateway, agent, opened.delegations, args={"region": "US", "limit": 10}, clock=clock
    )
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)
    assert "step 6" in body["error"]["message"]


async def test_capability_not_served_is_refused(gateway, agent, services, clock):
    opened = await gateway.construct.open_task(
        agent_target(agent), "x", [Grant("/hr/records/read")], deadline=deadline(clock)
    )
    status, body = await call(gateway, agent, opened.delegations, "/hr/records/read", clock=clock)
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)


async def test_use_after_expiry_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    clock.advance(601)
    status, body = await call(gateway, agent, opened.delegations, clock=clock)
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)


async def test_call_after_r_is_committed_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    await gateway.construct.close_task(opened.task_id, None, error={"code": "x", "message": "y"})
    status, body = await call(gateway, agent, opened.delegations, clock=clock)
    assert (status, body["error"]["code"]) == (403, REFUSED)
    assert "committed" in body["error"]["message"]
    assert services.crm_calls == []


async def test_onward_delegation_beyond_max_depth_is_refused(
    gateway, agent, subagent, services, clock
):
    opened = await open_crm(gateway, agent, clock, max_depth=1)
    a_task = new_task_id()
    with pytest.raises(ValueError, match="max_depth"):  # refused when delegating onward
        delegate(
            agent.key,
            iss=agent.did,
            aud=subagent.did,
            cmd=CRM,
            exp=opened.delegations[0].exp,
            root_task_id=opened.task_id,
            issuer_task_id=a_task,
            chain=opened.delegations,
        )
    onward = sign_delegation(  # signed anyway: the Construct refuses it at the call
        agent.key,
        iss=agent.did,
        aud=subagent.did,
        sub=gateway.construct.did,
        cmd=CRM,
        exp=opened.delegations[0].exp,
        meta={"atp": {"root_task_id": opened.task_id, "issuer_task_id": a_task}},
    )
    status, body = await call(gateway, subagent, [*opened.delegations, onward], clock=clock)
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)
    assert "step 8" in body["error"]["message"]


async def test_chain_rooted_in_another_construct_is_refused(
    gateway, make_gateway, agent, services, clock
):
    opened = await open_crm(gateway, agent, clock)
    other = await make_gateway("other-gateway")
    foreign = await open_crm(other, agent, clock)
    headers, body = agent.signed_http(
        other.construct.did, foreign.delegations, CRM, ARGS, new_task_id(), now=int(clock())
    )
    status, answer = await gateway.call(headers, body)  # addressed to the other Construct
    assert_refused(gateway, services, opened.task_id, status, answer, code=INVALID)


async def test_withdrawn_grant_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    gateway.construct.withdraw_grant(opened.task_id, opened.delegations[0])
    status, body = await call(gateway, agent, opened.delegations, clock=clock)
    assert_refused(gateway, services, opened.task_id, status, body, code=REFUSED)


async def test_replayed_request_is_refused(gateway, agent, services, clock):
    opened = await open_crm(gateway, agent, clock)
    headers, body = agent.signed_http(
        gateway.construct.did, opened.delegations, CRM, ARGS, new_task_id(), now=int(clock())
    )
    assert (await gateway.call(headers, body))[0] == 200
    status, answer = await gateway.call(headers, body)
    assert (status, answer["error"]["code"]) == (401, INVALID)
    assert "nonce" in answer["error"]["message"]
    assert len(gateway.construct.task_record(opened.task_id)["uses"]) == 1


# ---------------------------------------------------------------------------
# Close (§8.5 step 6), omission check (§9.5), challenge (§8.3)
# ---------------------------------------------------------------------------


async def agent_task(agent, gateway, opened, clock, *, uses=1, list_uses=True):
    """The agent's Task A: ``uses`` served calls, committed with or without them."""
    a_task = new_task_id()
    used = []
    for _ in range(uses):
        _, body = await call(gateway, agent, opened.delegations, caller=a_task, clock=clock)
        used.append(body["atp_metadata"]["responder_task_id"])
    deps = (
        [Dependency(system_uri=gateway.construct.system_uri, task_id=u) for u in used]
        if list_uses
        else []
    )
    # The agent's Task names R, the Task its request was made within (§5.1).
    context = {
        "invoked_by": {"system_uri": gateway.construct.system_uri, "task_id": opened.task_id}
    }
    proof = await agent.record(a_task, "find EU contacts", "Ada", deps, context=context)
    response = {
        "atp_metadata": {"responder_system_uri": agent.system_uri, "responder_task_id": a_task},
        "outcome": proof.outcome,
    }
    return a_task, used, response


async def test_close_verifies_the_outcome_and_commits_r_last(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    a_task, used, response = await agent_task(agent, gateway, opened, clock, uses=2)
    closed = await gateway.construct.close_task(opened.task_id, response)

    assert closed.agent_task_id == a_task and not closed.commit_pending
    assert closed.omissions.checked == [a_task] and closed.omissions.omitted == {}
    construct_id = gateway.construct.system_id
    r_sketch = sketch(exchange, construct_id, opened.task_id)
    assert dep_ids(r_sketch) == [a_task]  # [A]: the calls are the agent's to list (§8.5)
    assert r_sketch["atp_metadata"]["context"] == {}
    assert r_sketch["dependencies"][0]["evaluations"][0]["evaluation_result"] == "verified"
    order = [t for s, t in exchange.commit_order if s == construct_id]
    assert order == [*used, opened.task_id]  # every Task before any Task that lists it
    assert gateway.construct.task_record(opened.task_id)["state"] == "closed"
    assert "deadline-" + opened.task_id not in gateway.scheduler.pending
    proof = await gateway.construct.proofs.get(opened.task_id)
    assert proof.outcome["result"]["response"] == response


async def test_omission_is_detected_at_commit(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    a_task, used, response = await agent_task(agent, gateway, opened, clock, list_uses=False)
    closed = await gateway.construct.close_task(opened.task_id, response)

    assert closed.omissions.omitted == {a_task: used}
    [finding] = exchange.assessments
    assert finding["assessed_system_id"] == agent.system_id
    assert finding["assessed_task_id"] == a_task
    assert (finding["dimension"], finding["assessment"]) == ("integrity", "compromised")
    # By the Task recorded for the call, with its Proof (the signed request) as evidence.
    assert finding["assessor_task_id"] == used[0]
    stored = await gateway.construct.proofs.get_record(used[0])
    assert finding["evidence_hash"] == evidence_hash(stored)
    evaluation = closed.dependencies[0].evaluations[0]
    assert evaluation.evaluation_result == "compromised"


async def test_omission_check_waits_for_a_caller_not_yet_committed(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    late_task = new_task_id()
    _, body = await call(gateway, agent, opened.delegations, caller=late_task, clock=clock)
    closed = await gateway.construct.close_task(
        opened.task_id, None, error={"code": "e", "message": "m"}
    )
    assert closed.omissions.pending == [late_task]
    assert "omission-" + opened.task_id in gateway.scheduler.pending

    await agent.record(late_task, "q", "r", [])  # committed later, without the use
    clock.advance(31)
    await gateway.scheduler.run_due()
    assert [a["assessed_task_id"] for a in exchange.assessments] == [late_task]


async def challengeable(router, agent):
    handler = ChallengeHandler(agent.store, agent.client)

    async def endpoint(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=await handler.handle(request.content))

    router.mount("agent.test", endpoint)


async def test_challenge_coin_verifies_the_agents_task(
    make_gateway, router, agent, exchange, clock
):
    gateway = await make_gateway(challenge_probability=1.0)
    await challengeable(router, agent)
    opened = await open_crm(gateway, agent, clock)
    a_task, _, response = await agent_task(agent, gateway, opened, clock)
    closed = await gateway.construct.close_task(opened.task_id, response)
    assert closed.challenged
    assert closed.dependencies[0].evaluations[0].evaluation_result == "verified"


async def test_challenge_detects_a_mismatched_object(make_gateway, router, agent, exchange, clock):
    gateway = await make_gateway(challenge_probability=1.0)
    await challengeable(router, agent)
    opened = await open_crm(gateway, agent, clock)
    a_task, _, response = await agent_task(agent, gateway, opened, clock)
    agent.store.records[a_task]["invocation"]["input"]["query"] = "something else"
    closed = await gateway.construct.close_task(opened.task_id, response)
    assert closed.challenged
    assert closed.dependencies[0].evaluations[0].evaluation_result == "compromised"
    assert any(
        a["assessed_task_id"] == a_task and a["assessment"] == "compromised"
        for a in exchange.assessments
    )


async def flaky_challengeable(router, agent, answers: list[bool]):
    """The agent's challenge endpoint: no answer (a 503 page) while ``answers`` says
    False, then the ChallengeHandler. Returns the count of attempts received."""
    handler = ChallengeHandler(agent.store, agent.client)
    received: list[int] = []

    async def endpoint(request: httpx.Request) -> httpx.Response:
        received.append(1)
        if answers and not answers.pop(0):
            return httpx.Response(503, text="<html>down</html>")
        return httpx.Response(200, json=await handler.handle(request.content))

    router.mount("agent.test", endpoint)
    return received


async def test_a_silent_agent_does_not_hold_the_principals_answer(
    make_gateway, router, agent, exchange, clock
):
    """No answer to the Challenge coin establishes nothing (§12.2): R is committed with
    the agent's entry as its commit's verification left it, and the Challenge goes on
    as scheduled events; silence over the whole period inside the window is then
    reported, once, as Integrity compromised."""
    clock.freeze()
    gateway = await make_gateway(challenge_probability=1.0)
    received = await flaky_challengeable(router, agent, [False] * 10)
    opened = await open_crm(gateway, agent, clock)
    a_task, _, response = await agent_task(agent, gateway, opened, clock)
    closed = await gateway.construct.close_task(opened.task_id, response)
    assert not closed.challenged and not closed.commit_pending
    assert closed.dependencies[0].evaluations[0].evaluation_result == "verified"
    name = f"challenge-{a_task}"
    assert name in gateway.scheduler.pending and len(received) == 1
    compromised = [
        a
        for a in exchange.assessments
        if a["assessed_task_id"] == a_task and a["assessment"] == "compromised"
    ]
    assert compromised == []
    for wait in (50, 100, 150):
        clock.advance(wait)
        assert await gateway.scheduler.run_due() == 1
    assert len(received) == 4 and name not in gateway.scheduler.pending
    compromised = [
        a
        for a in exchange.assessments
        if a["assessed_task_id"] == a_task and a["assessment"] == "compromised"
    ]
    assert len(compromised) == 1
    assert compromised[0]["assessor_task_id"] == opened.task_id
    assert not compromised[0].get("evidence_hash")  # no Proof was produced


async def test_a_blip_then_an_answer_is_not_compromised(
    make_gateway, router, agent, exchange, clock
):
    clock.freeze()
    gateway = await make_gateway(challenge_probability=1.0)
    received = await flaky_challengeable(router, agent, [False])
    opened = await open_crm(gateway, agent, clock)
    a_task, _, response = await agent_task(agent, gateway, opened, clock)
    await gateway.construct.close_task(opened.task_id, response)
    clock.advance(50)
    assert await gateway.scheduler.run_due() == 1
    assert len(received) == 2 and f"challenge-{a_task}" not in gateway.scheduler.pending
    verdicts = [a["assessment"] for a in exchange.assessments if a["assessed_task_id"] == a_task]
    assert verdicts == ["verified"]


async def test_tampered_outcome_in_the_response_is_compromised(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    _, _, response = await agent_task(agent, gateway, opened, clock)
    response["outcome"]["result"]["response"] = "Grace"
    closed = await gateway.construct.close_task(opened.task_id, response)
    assert closed.dependencies[0].evaluations[0].evaluation_result == "compromised"


async def test_deadline_closes_a_task_whose_agent_never_returns(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    _, body = await call(gateway, agent, opened.delegations, clock=clock)
    clock.advance(601)
    assert await gateway.scheduler.run_due() == 1
    record = gateway.construct.task_record(opened.task_id)
    assert record["state"] == "closed"
    r_sketch = sketch(exchange, gateway.construct.system_id, opened.task_id)
    assert dep_ids(r_sketch) == []  # no agent answer; the call is the agent's to list
    proof = await gateway.construct.proofs.get(opened.task_id)
    assert proof.outcome["status"] == "error"
    assert proof.outcome["error"]["code"] == "deadline_exceeded"


# ---------------------------------------------------------------------------
# Concurrent calls (§8.5): each admitted while R is open, each recorded, no chain
# ---------------------------------------------------------------------------


def assert_all_recorded(record, count):
    uses = record["uses"]
    assert len(uses) == count and len({u["task_id"] for u in uses}) == count
    assert all("prev" not in u for u in uses) and "head" not in record


async def test_concurrent_calls_are_each_recorded_without_a_chain(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    results = await asyncio.gather(
        *(call(gateway, agent, opened.delegations, clock=clock) for _ in range(12))
    )
    assert all(status == 200 for status, _ in results)
    record = gateway.construct.task_record(opened.task_id)
    assert_all_recorded(record, 12)
    for use in record["uses"]:
        assert dep_ids(sketch(exchange, gateway.construct.system_id, use["task_id"])) == []


async def test_admissions_race_across_connections(gateway, agent, tmp_path, clock):
    """Instances sharing one database (as processes would) note every call in R's
    record with a conditional write, so that R knows every call it served."""
    opened = await open_crm(gateway, agent, clock)
    path = tmp_path / "kv1.db"  # the gateway's database
    conflicts = []

    class Counting(SQLiteKeyValueStore):
        def put(self, key, value, *, expect, expires_at=None):
            try:
                return super().put(key, value, expect=expect, expires_at=expires_at)
            except ConditionFailedError:
                conflicts.append(key)
                raise

    constructs = [
        Construct(
            client=gateway.construct.client,
            signer=gateway.construct.signer,
            kv=Counting(path, clock=clock),
            objects=gateway.objects,
            settings=Settings(claim_attempts=1000),
            clock=clock,
        )
        for _ in range(8)
    ]
    barrier = threading.Barrier(len(constructs))
    errors: list[BaseException] = []

    def admit(construct: Construct) -> None:
        barrier.wait()
        try:
            for _ in range(10):
                use = {"task_id": new_task_id(), "iss": agent.did, "caller_task_id": None}
                construct._admit(opened.task_id, use, root=opened.delegations[0])
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=admit, args=(c,)) for c in constructs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    record = gateway.construct.task_record(opened.task_id)
    assert_all_recorded(record, 80)
    assert conflicts, "no admission raced; the test did not exercise the conditional write"


# ---------------------------------------------------------------------------
# Hold and release (§8.5)
# ---------------------------------------------------------------------------


async def test_commit_retried_within_the_hold(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    exchange.fail_commits = 1
    status, body = await call(gateway, agent, opened.delegations, clock=clock)
    assert status == 200 and "commit_pending" not in body["atp_metadata"]
    assert sketch(exchange, gateway.construct.system_id, body["atp_metadata"]["responder_task_id"])


async def test_release_with_commit_pending_then_commit_in_background(
    gateway, agent, exchange, clock
):
    opened = await open_crm(gateway, agent, clock)
    exchange.down = True
    status, body = await call(gateway, agent, opened.delegations, clock=clock)
    use = body["atp_metadata"]["responder_task_id"]
    assert status == 200 and body["atp_metadata"]["commit_pending"] is True
    assert exchange.sketch(gateway.construct.system_id, use) is None
    assert gateway.construct.commit_state(use)["state"] == "pending"
    assert "commit-" + use in gateway.scheduler.pending

    clock.advance(1)
    await gateway.scheduler.run_due()  # still down: rescheduled
    assert "commit-" + use in gateway.scheduler.pending

    exchange.down = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert gateway.construct.is_committed(use)
    assert dep_ids(sketch(exchange, gateway.construct.system_id, use)) == []


async def test_background_commit_without_a_scheduler(make_gateway, agent, exchange, clock):
    gateway = await make_gateway("no-scheduler")
    gateway.construct.scheduler = None
    opened = await open_crm(gateway, agent, clock)
    exchange.fail_commits = 100
    _, body = await call(gateway, agent, opened.delegations, clock=clock)
    assert body["atp_metadata"]["commit_pending"] is True
    exchange.fail_commits = 0
    await gateway.construct.drain()
    assert gateway.construct.is_committed(body["atp_metadata"]["responder_task_id"])


async def test_r_waits_for_uses_in_flight_before_committing(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    exchange.down = True
    _, body = await call(gateway, agent, opened.delegations, clock=clock)
    use = body["atp_metadata"]["responder_task_id"]
    exchange.down = False

    async def release_later():
        await asyncio.sleep(0.05)
        await gateway.construct.retry_commit(use)

    closing = asyncio.create_task(
        gateway.construct.close_task(opened.task_id, None, error={"code": "e", "message": "m"})
    )
    await release_later()
    await closing
    order = [t for s, t in exchange.commit_order if s == gateway.construct.system_id]
    assert order == [use, opened.task_id]


async def test_a_request_that_continues_an_earlier_one_lists_it(gateway, agent, exchange, clock):
    """§8.5: the Task of a request that continues an earlier one relies on it and lists
    it first; the earlier Task must be one this Construct closed."""
    first = await open_crm(gateway, agent, clock)
    with pytest.raises(ValueError, match="not a closed Task"):
        await gateway.construct.open_task(
            agent_target(agent),
            "q",
            [Grant(CRM)],
            deadline=deadline(clock),
            continues=first.task_id,
        )
    a_task, _, response = await agent_task(agent, gateway, first, clock)
    await gateway.construct.close_task(first.task_id, response)
    second = await gateway.construct.open_task(
        agent_target(agent),
        "again",
        [Grant(CRM)],
        deadline=deadline(clock),
        continues=first.task_id,
    )
    b_task, _, response = await agent_task(agent, gateway, second, clock)
    closed = await gateway.construct.close_task(second.task_id, response)
    assert closed.continues == first.task_id
    r2 = sketch(exchange, gateway.construct.system_id, second.task_id)
    assert dep_ids(r2) == [first.task_id, b_task]
    assert r2["dependencies"][0]["system_uri"] == gateway.construct.system_uri
    assert "evaluations" not in r2["dependencies"][0]


async def test_an_answer_whose_commitment_names_another_invoker_is_compromised(
    gateway, agent, exchange, clock
):
    """§8.2 step 4: the agent's commitment must name R, the Task the request was made
    within; one that names another Task does not pass the Construct's check."""
    opened = await open_crm(gateway, agent, clock)
    a_task = new_task_id()
    wrong = {"invoked_by": {"system_uri": gateway.construct.system_uri, "task_id": new_task_id()}}
    proof = await agent.record(a_task, "q", "Ada", [], context=wrong)
    response = {
        "atp_metadata": {"responder_system_uri": agent.system_uri, "responder_task_id": a_task},
        "outcome": proof.outcome,
    }
    closed = await gateway.construct.close_task(opened.task_id, response)
    assert closed.dependencies[0].evaluations[0].evaluation_result == "compromised"
    assert closed.integrity == "compromised"


# ---------------------------------------------------------------------------
# The Construct answers Challenges for the Proofs it generates (§12.2)
# ---------------------------------------------------------------------------


async def test_construct_answers_challenges(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    _, body = await call(gateway, agent, opened.delegations, clock=clock)
    use = body["atp_metadata"]["responder_task_id"]
    challenger = await Participant("auditor", "agent").register()
    proof, verified, message = await challenger.client.challenge(
        "https://construct.test/",
        use,
        target_did=gateway.construct.did,
        target_system_id=gateway.construct.system_id,
    )
    assert verified, message
    assert proof.task_id == use


async def test_run_task_closes_with_agent_unavailable(gateway, agent, router, exchange, clock):
    async def down(request):
        return httpx.Response(503)

    router.mount("agent.test", down)
    closed = await gateway.construct.run_task(
        agent_target(agent), "q", [Grant(CRM)], deadline=deadline(clock, 30)
    )
    assert closed.outcome["status"] == "error"
    assert closed.outcome["error"]["code"] == "agent_unavailable"
    assert sketch(exchange, gateway.construct.system_id, closed.task_id)


async def test_open_over_a2a_carries_delegations_as_parts(gateway, agent, clock):
    from atp.construct import AgentTarget

    target = AgentTarget(did=agent.did, url="https://agent.test/a2a", transport="a2a")
    opened = await gateway.construct.open_task(
        target, "summarize", [Grant(CRM, CRM_POLICY)], deadline=deadline(clock)
    )
    message = json.loads(opened.body)["params"]["message"]
    assert message["parts"][0] == {"kind": "text", "text": "summarize"}
    granted = [p["data"] for p in message["parts"][1:]]
    assert [d.cid for d in delegations_of(granted)] == [opened.delegations[0].cid]
    assert message["metadata"]["atp_metadata"]["caller_task_id"] == opened.task_id
    assert message["metadata"]["atp/proofs"] == [opened.delegations[0].to_base64url()]


async def test_args_bind_a_large_http_body_by_digest(gateway, agent, services, clock):
    """§7.5 args: the HTTP body, or {"digest": …} binding a body too large to repeat."""
    from atp.core.signed_requests import body_digest, http_headers, invoke

    opened = await gateway.construct.open_task(
        agent_target(agent), "note", [Grant("/notes/create")], deadline=deadline(clock)
    )
    body = json.dumps({"text": "x" * 10_000}).encode()
    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=gateway.construct.did,
        cmd="/notes/create",
        args=body_digest(body),
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    headers = {**http_headers(SignedEnvelopes.of(invocation, opened.delegations))}
    headers["content-type"] = "application/json"
    status, answer = await gateway.call(headers, body)
    assert status == 200, answer
    assert services.mcp_calls[-1]["params"]["arguments"] == {"text": "x" * 10_000}
    status, answer = await gateway.call(
        {**http_headers(SignedEnvelopes.of(invocation, opened.delegations))}, body + b" "
    )
    assert (status, answer["error"]["code"]) == (401, INVALID)  # check 5


async def test_mcp_and_a2a_refusals_use_the_json_rpc_codes(gateway, agent, clock):
    from atp.core.signed_requests import invoke, mcp_args

    # Over MCP the policy constrains the binding's args: .name and .arguments.
    opened = await open_crm(gateway, agent, clock, pol=[["==", ".arguments.region", "EU"]])
    us = {"region": "US", "limit": 1}

    def signed(name, arguments, cmd=CRM):
        invocation = invoke(
            agent.key,
            iss=agent.did,
            aud=gateway.construct.did,
            cmd=cmd,
            args=mcp_args(name, arguments),
            chain=opened.delegations,
            caller_task_id=new_task_id(),
        )
        meta = with_meta({}, SignedEnvelopes.of(invocation, opened.delegations))
        return {"name": name, "arguments": arguments, "_meta": meta}

    cases = [
        (signed("read", us), REFUSED),  # the policy on .arguments.region does not hold
        ({"name": "read", "arguments": us}, INVALID),  # unsigned
        (signed("read", ARGS, cmd="/"), INVALID),  # cmd is not the endpoint's server
        ({**signed("read", ARGS), "name": "other"}, INVALID),  # the name is under the signature
        (signed("other", ARGS), -32602),  # the server has no such tool
    ]
    for params, code in cases:
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        response = await gateway.app.handle(
            HttpRequest("POST", "/mcp" + CRM, {}, json.dumps(request).encode())
        )
        assert response.status == 200
        assert json.loads(response.body)["error"]["code"] == code, params
    message = {"role": "user", "messageId": "m", "parts": [{"kind": "data", "data": ARGS}]}
    request = {"jsonrpc": "2.0", "id": 2, "method": "message/send", "params": {"message": message}}
    response = await gateway.app.handle(HttpRequest("POST", "/", {}, json.dumps(request).encode()))
    assert json.loads(response.body)["error"]["code"] == INVALID
    # No refused call was recorded.
    assert gateway.construct.task_record(opened.task_id)["uses"] == []


# ---------------------------------------------------------------------------
# Omission check: uncommitted callers and other Exchanges (§9.5)
# ---------------------------------------------------------------------------


async def test_caller_uncommitted_by_the_end_of_retention_counts_as_missing(
    gateway, agent, exchange, clock
):
    opened = await open_crm(gateway, agent, clock)
    never = new_task_id()
    _, body = await call(gateway, agent, opened.delegations, caller=never, clock=clock)
    use = body["atp_metadata"]["responder_task_id"]
    closed = await gateway.construct.close_task(
        opened.task_id, None, error={"code": "e", "message": "m"}
    )
    assert closed.omissions.pending == [never] and exchange.assessments == []
    used_at = gateway.construct.task_record(opened.task_id)["uses"][0]["used_at"]
    name = "omission-" + opened.task_id
    at, event = gateway.scheduler.pending[name]
    assert at == pytest.approx(clock() + 30, abs=5) and event["pending"] == [never]

    clock.advance(31)
    await gateway.scheduler.run_due()  # still within the window: checked again later
    at, event = gateway.scheduler.pending[name]
    assert at == pytest.approx(clock() + 60, abs=5) and event["attempt"] == 2
    assert exchange.assessments == []

    # The agent's registered proof_ttl_seconds, which is also the Construct's: the call's
    # Proof, the finding's evidence, expires just after the window ends (it was stored
    # after used_at). The clock stops there, so that the time the check takes does not
    # carry it past that expiry.
    clock.freeze()
    clock.advance(used_at + 3600 - clock())
    await gateway.scheduler.run_due()
    [finding] = exchange.assessments
    assert (finding["assessed_task_id"], finding["assessment"]) == (never, "compromised")
    assert name not in gateway.scheduler.pending
    assert [u["task_id"] for u in gateway.construct.task_record(opened.task_id)["uses"]] == [use]


async def test_recheck_is_capped_at_the_end_of_retention(gateway, agent, exchange, clock):
    opened = await open_crm(gateway, agent, clock)
    caller = new_task_id()
    await call(gateway, agent, opened.delegations, caller=caller, clock=clock)
    used_at = gateway.construct.task_record(opened.task_id)["uses"][0]["used_at"]
    report = await gateway.construct.check_omissions(
        opened.task_id, gateway.construct.task_record(opened.task_id)["uses"], attempt=12
    )
    assert report.pending == [caller]
    at, _ = gateway.scheduler.pending["omission-" + opened.task_id]
    assert at == pytest.approx(used_at + 3600)


async def test_a_caller_of_another_exchange_cannot_be_verified(
    gateway, router, agent, exchange, clock
):
    """Spec v0.3 §4.6, §16: the Construct holds no credential for another Exchange,
    even a recognized one, so it cannot read a caller's keys there: the delegated call
    is refused as unverifiable (-32004), never served unverified, and nothing is read
    there. Its omission check, too, is not possible (logged), without a request."""
    other = FakeExchange("https://other.test")
    router.mount("other.test", other)
    foreigner = Participant("foreign-agent", "agent", base="https://other.test")
    await foreigner.register()
    gateway.construct.resolver.recognized_exchanges.append("https://other.test")
    opened = await gateway.construct.open_task(
        AgentTarget(did=foreigner.did, url="https://agent.test/"),
        "q",
        [Grant(CRM, CRM_POLICY)],
        deadline=deadline(clock),
    )
    before = len(router.requests)
    caller = new_task_id()
    status, body = await call(gateway, foreigner, opened.delegations, caller=caller, clock=clock)
    assert status == 403 and body["error"]["code"] == -32004
    assert "credential" in body["error"]["message"]
    assert not [r for r in router.requests[before:] if r.url.host == "other.test"]
    assert gateway.construct.task_record(opened.task_id)["uses"] == []

    use = {"iss": foreigner.did, "caller_task_id": caller, "task_id": new_task_id()}
    report = await gateway.construct.check_omissions(opened.task_id, [use])
    assert report.checked == [] and report.pending == [] and report.omitted == {}
    assert not [r for r in router.requests[before:] if r.url.host == "other.test"]


# ---------------------------------------------------------------------------
# Evidence restarts retention (spec v0.3 §5.1)
# ---------------------------------------------------------------------------


class FlakyReplica:
    """A replica that keeps Proofs and their later ends; ``down`` refuses retains."""

    def __init__(self) -> None:
        self.proofs: dict[str, bytes] = {}
        self.retained: dict[str, datetime] = {}
        self.down = 0

    async def put(self, task_id: str, proof: bytes) -> None:
        self.proofs[task_id] = proof

    async def retain(self, task_id: str, until: datetime) -> None:
        from atp.construct.ports import ReplicaError

        if self.down:
            self.down -= 1
            raise ReplicaError("the replica answered 503")
        if task_id not in self.proofs:
            raise ReplicaError(f"no Proof of {task_id}", retryable=False)
        self.retained[task_id] = until


async def test_a_finding_due_at_the_end_of_the_window_is_filed_after_its_evidence_expired(
    gateway, agent, exchange, clock
):
    """The finding becomes due when the caller's window ends, the moment its evidence
    expires; the check runs a little later (a scheduler's latency). The Proof's bytes are
    still stored (the store's lifecycle removes them later), so the finding is filed
    with them as evidence, and restarts their retention: the Proof is kept, unchanged,
    proof_ttl_seconds from the finding's recorded_at, in the store and the replica. A
    replica that cannot be reached is asked again."""
    exchange.clock = clock
    replica = FlakyReplica()
    replica.down = 1
    gateway.construct.replica = replica
    opened = await open_crm(gateway, agent, clock)
    never = new_task_id()
    _, body = await call(gateway, agent, opened.delegations, caller=never, clock=clock)
    use = body["atp_metadata"]["responder_task_id"]
    await gateway.construct.close_task(opened.task_id, None, error={"code": "e", "message": "m"})
    stored = gateway.construct.proofs.stored_bytes(use)
    assert replica.proofs[use] == stored
    expires_at = datetime.fromisoformat(json.loads(stored)["storage"]["expires_at"]).timestamp()

    clock.advance(expires_at + 5 - clock())  # past the evidence's own expiry
    while not exchange.assessments:
        assert await gateway.scheduler.run_due() >= 1
    [finding] = exchange.assessments
    assert (finding["assessed_task_id"], finding["assessor_task_id"]) == (never, use)
    assert finding["evidence_hash"] == evidence_hash(json.loads(stored))
    recorded = datetime.fromisoformat(finding["recorded_at"].replace("Z", "+00:00")).timestamp()
    ttl = gateway.construct.client.config.proof_ttl_seconds

    assert gateway.construct.proofs.stored_bytes(use) == stored  # not rewritten
    assert (await gateway.construct.proofs.get_record(use)) == json.loads(stored)
    later = await gateway.construct.proofs.retained_until(use)
    assert later is not None and later.timestamp() == pytest.approx(recorded + ttl, abs=1)
    lock = gateway.objects.retain_until(gateway.construct.proofs.key(use))
    assert lock is not None and lock.timestamp() == pytest.approx(recorded + ttl, abs=1)

    # The replica was down: asked again by the scheduler.
    assert use not in replica.retained and f"retain-{use}" in gateway.scheduler.pending
    clock.advance(1)
    await gateway.scheduler.run_due()
    assert replica.retained[use].timestamp() == pytest.approx(recorded + ttl, abs=1)

    clock.advance(recorded + ttl - 1 - clock())
    assert (await gateway.construct.proofs.get_record(use)) == json.loads(stored)
    clock.advance(2)
    with pytest.raises(ATPProofExpiredError):
        await gateway.construct.proofs.get_record(use)
    assert (await gateway.construct.proofs.expired_at(use)).timestamp() == pytest.approx(
        recorded + ttl, abs=1
    )


async def test_a_later_end_recorded_before_a_proof_is_stored_applies_when_it_is(gateway, clock):
    """A finding filed by a Task before it commits (§8.2) restarts the retention of a
    Proof not yet stored: the store applies the later end when the Proof is saved."""
    from atp.core.proof import build_invocation, build_outcome, build_proof

    store = gateway.construct.proofs
    task_id = new_task_id()
    until = datetime.fromtimestamp(clock() + 7200, tz=UTC)
    await store.retain(task_id, until)
    proof = build_proof(
        system_uri=gateway.construct.system_uri,
        task_id=task_id,
        invocation=build_invocation("q"),
        outcome=build_outcome("r"),
        ttl_seconds=60,
        timestamp=datetime.fromtimestamp(clock(), tz=UTC),
    )
    await store.save(proof)
    assert store.stored_bytes(task_id) == proof.model_dump_json().encode()
    assert (await store.retained_until(task_id)) == until
    lock = gateway.objects.retain_until(store.key(task_id))
    assert lock is not None and lock.timestamp() == pytest.approx(until.timestamp())
    clock.advance(3600)
    assert (await store.get_record(task_id))["atp_metadata"]["task_id"] == task_id


# ---------------------------------------------------------------------------
# The evidence is kept until the omission check is settled (spec v0.3 §9.5)
# ---------------------------------------------------------------------------


async def held_gateway(make_gateway, router, own_ttl: int):
    from atp.construct import asgi

    from .conftest import CONSTRUCT_HOST

    gateway = await make_gateway(omission_recheck_seconds=15, omission_hold_margin_seconds=2)
    gateway.construct.client.config.proof_ttl_seconds = own_ttl
    router.mount_asgi(CONSTRUCT_HOST, asgi(gateway.app))
    return gateway


async def test_the_evidence_is_held_in_the_store_until_the_callers_window_ends(
    make_gateway, router, agent, exchange, clock
):
    """The Construct keeps Proofs 30 s, the caller 90 s and never commits: the call's
    Proof is held in the Construct's own store past its own expiry, in steps up to each
    next run of the check; the finding is filed at 90 with it as evidence, and it is
    served until one Construct window after the finding's recorded_at."""
    exchange.clock = clock
    exchange.systems[agent.system_id]["proof_ttl_seconds"] = 90
    gateway = await held_gateway(make_gateway, router, 30)
    construct = gateway.construct
    opened = await open_crm(gateway, agent, clock)
    never = new_task_id()
    _, body = await call(gateway, agent, opened.delegations, caller=never, clock=clock)
    call_task = body["atp_metadata"]["responder_task_id"]
    stored = construct.proofs.stored_bytes(call_task)
    used_at = construct.task_record(opened.task_id)["uses"][0]["used_at"]
    # Held until R's deadline (600 s away), its close, capped at the caller's window.
    held = await construct.proofs.retained_until(call_task)
    assert held is not None and held.timestamp() == pytest.approx(used_at + 92, abs=1)
    await construct.close_task(opened.task_id, None, error={"code": "e", "message": "m"})
    clock.freeze()

    clock.advance(used_at + 60 - clock())  # past its own expiry, the check pending
    assert (await construct.proofs.get_record(call_task)) == json.loads(stored)
    clock.advance(used_at + 90 - clock())
    while not exchange.assessments:
        assert await gateway.scheduler.run_due() >= 1
    [finding] = exchange.assessments
    assert (finding["assessed_task_id"], finding["assessor_task_id"]) == (never, call_task)
    assert finding["evidence_hash"] == evidence_hash(json.loads(stored))
    recorded = datetime.fromisoformat(finding["recorded_at"].replace("Z", "+00:00")).timestamp()
    clock.advance(recorded + 29 - clock())
    assert (await construct.proofs.get_record(call_task)) == json.loads(stored)
    clock.advance(2)
    with pytest.raises(ATPProofExpiredError):
        await construct.proofs.get_record(call_task)
    assert construct.proofs.stored_bytes(call_task) == stored  # never rewritten


async def test_an_unreadable_caller_window_holds_nothing(
    make_gateway, router, agent, exchange, clock
):
    """§9.5: a caller whose proof_ttl_seconds cannot be read: its window is never
    counted and nothing is held; the record is read again at each check, and the check
    ends without a finding once the Proof's own window is about to end."""
    exchange.clock = clock
    exchange.systems[agent.system_id]["proof_ttl_seconds"] = None
    gateway = await held_gateway(make_gateway, router, 30)
    construct = gateway.construct
    opened = await open_crm(gateway, agent, clock)
    never = new_task_id()
    _, body = await call(gateway, agent, opened.delegations, caller=never, clock=clock)
    call_task = body["atp_metadata"]["responder_task_id"]
    used_at = construct.task_record(opened.task_id)["uses"][0]["used_at"]
    closed = await construct.close_task(opened.task_id, None, error={"code": "e", "message": "m"})
    assert closed.omissions.pending == [never]
    name = "omission-" + opened.task_id
    clock.freeze()
    clock.advance(used_at + 16 - clock())
    assert await gateway.scheduler.run_due() == 1
    at, _ = gateway.scheduler.pending[name]
    assert at == pytest.approx(used_at + 28, abs=0.5)  # the last read, before its own end
    clock.advance(at - clock() + 0.01)
    assert await gateway.scheduler.run_due() == 1
    assert name not in gateway.scheduler.pending
    assert exchange.assessments == []
    assert await construct.proofs.retained_until(call_task) is None
    report = await construct.check_omissions(
        opened.task_id, construct.task_record(opened.task_id)["uses"]
    )
    assert report.unreadable == [never] and report.pending == [] and report.omitted == {}


async def test_the_clock_and_retention_the_construct_computes_with(gateway, clock):
    clock.frozen = 1_800_000_000.0
    assert gateway.construct.clock() == clock() == 1_800_000_000.0
    clock.advance(5)
    assert gateway.construct.clock() == 1_800_000_005.0
    assert gateway.construct.proof_ttl_seconds == 3600  # as registered (the fixture's)
