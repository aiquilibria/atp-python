"""Streaming to the caller (spec v0.3 §7.8): record before forward, the running hash in
``atp/stream``, commit before the final message, broken streams committed (the server
breaks off, the caller disconnects, the Construct stops), the agent's answer streamed to
the principal and checked against the agent's record, and the synchronous fallback."""

import asyncio
import json
from typing import Any

import httpx
import pytest

from atp.construct import AgentTarget, Grant, HttpProxy, HttpRequest, McpProxy, Route, asgi
from atp.core.hashing import hash_with_prefix
from atp.core.models import Proof
from atp.core.proof import build_outcome, build_proof, new_task_id, record_request
from atp.core.ucan import decode_invocation
from atp.core.streams import chain_next, chain_start, stamp, verify_stream, with_container

from ._streaming import SSE, StreamingHttp, StreamingMcp, log, progress, sampling
from .test_runtime import deadline, sketch
from .test_tokens import bot

SH = "/sh"
EVENTS = "/events"
STREAM_ACCEPT = {"accept": "application/json, text/event-stream"}


@pytest.fixture
async def world(make_gateway, router):
    upstream = StreamingMcp([])
    http = StreamingHttp([])
    router.mount("sh.test", upstream)
    router.mount("events.test", http)
    gateway = await make_gateway(
        routes=[
            Route(SH, McpProxy("https://sh.test/mcp")),
            Route(EVENTS, HttpProxy("https://events.test/", name="tail")),
        ]
    )
    return gateway, upstream, http


async def open_token(gateway, clock, *cmds: str) -> str:
    opened = await gateway.construct.open_task(
        bot(), {"q": "work"}, [Grant(c) for c in cmds or (SH,)], deadline=deadline(clock)
    )
    assert opened.access is not None
    return opened.access.token


def parse(chunk: bytes) -> tuple[str | None, Any]:
    event, data = None, []
    for line in chunk.decode().split("\n"):
        if line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data.append(line[5:].strip())
    return event, json.loads("\n".join(data))


async def start_call(gateway, token: str, *, progress_token: Any = None, accept=STREAM_ACCEPT):
    params: dict[str, Any] = {"name": "run", "arguments": {"command": "ls"}}
    if progress_token is not None:
        params["_meta"] = {"progressToken": progress_token}
    body = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params})
    headers = {"Authorization": f"Bearer {token}", **accept}
    return await gateway.app.handle(HttpRequest("POST", "/mcp" + SH, headers, body.encode()))


async def read_all(response) -> list[tuple[str | None, Any]]:
    assert response.stream is not None
    return [parse(chunk) async for chunk in response.stream]


def final_context(final: dict[str, Any]) -> dict[str, Any]:
    return final["result"]["_meta"]["atp/response"]


async def test_mcp_stream_carries_the_running_hash_and_verifies(world, clock, exchange):
    gateway, upstream, _ = world
    upstream.script = [log("one"), progress(3, 0.5), sampling(), log("two"), "result"]
    token = await open_token(gateway, clock)

    response = await start_call(gateway, token, progress_token=3)
    assert response.status == 200
    assert response.headers["content-type"] == "text/event-stream"
    events = await read_all(response)

    *intermediate, (_, final) = events
    received = [data for _, data in intermediate]
    # The request from the server is not forwarded; the rest are, numbered from 1.
    assert [m["method"] for m in received] == [
        "notifications/message",
        "notifications/progress",
        "notifications/message",
    ]
    assert [m["params"]["_meta"]["atp/stream"]["seq"] for m in received] == [1, 2, 3]
    context = final_context(final)
    use_id = context["atp_metadata"]["responder_task_id"]
    assert final["id"] == 5 and final["result"]["content"] == upstream.result["content"]
    assert context["atp_metadata"]["stream"]["count"] == 3
    # The chain over the forwarded messages without atp/stream; T is the use.
    h = chain_start(use_id)
    for message in received:
        clean = json.loads(json.dumps(message))
        member = clean["params"]["_meta"].pop("atp/stream")
        h = chain_next(h, clean)
        assert member["chain"] == h.hex()
    assert context["atp_metadata"]["stream"]["chain"] == h.hex()
    assert verify_stream(received, context, "mcp").verified
    # The receiver's checks, with the commit (§8.2).
    verified, message, dependency = await gateway.construct.client.verify_stream(
        received, final["result"], "mcp"
    )
    assert verified, message
    # The record: every message, the forwarded ones with seq, the request with its reply.
    stream = context["outcome"]["stream"]
    assert [("seq" in e, "reply" in e) for e in stream] == [
        (True, False),
        (True, False),
        (False, True),
        (True, False),
    ]
    committed = sketch(exchange, gateway.construct.system_id, use_id)
    assert committed["cryptography"]["outcome_hash"] == hash_with_prefix(context["outcome"])
    assert gateway.construct.streams.open() == {}


async def test_progress_is_forwarded_only_with_a_progress_token(world, clock):
    gateway, upstream, _ = world
    upstream.script = [progress("p", 0.1), log("x"), "result"]
    token = await open_token(gateway, clock)
    events = await read_all(await start_call(gateway, token))
    *intermediate, (_, final) = events
    assert [m["method"] for _, m in intermediate] == ["notifications/message"]
    stream = final_context(final)["outcome"]["stream"]
    assert stream[0] == {"message": progress("p", 0.1)}  # recorded, not forwarded
    assert stream[1]["seq"] == 1


async def test_record_before_forward_and_commit_before_final(world, clock, exchange):
    gateway, upstream, _ = world
    gate = asyncio.Event()
    upstream.script = [log("one"), gate, "result"]
    token = await open_token(gateway, clock)
    response = await start_call(gateway, token)
    assert response.stream is not None

    first = await response.stream.__anext__()
    (use_id,) = gateway.construct.streams.open()
    # The message was stored before it was forwarded; the use is not committed yet.
    stored = gateway.construct.streams.entries(use_id)
    assert stored == [{"message": with_container(log("one"), "mcp"), "seq": 1}]
    assert parse(first)[1]["params"]["_meta"]["atp/stream"]["seq"] == 1
    assert exchange.sketch(gateway.construct.system_id, use_id) is None

    gate.set()
    last = await response.stream.__anext__()
    # The final message comes only after the commit.
    assert exchange.sketch(gateway.construct.system_id, use_id) is not None
    assert final_context(parse(last)[1])["atp_metadata"]["responder_task_id"] == use_id
    with pytest.raises(StopAsyncIteration):
        await response.stream.__anext__()


async def test_a_caller_that_disconnects_gets_an_interrupted_use(world, clock, exchange):
    gateway, upstream, _ = world
    upstream.script = [log("one"), log("two"), "hang"]
    token = await open_token(gateway, clock)
    response = await start_call(gateway, token)
    assert response.stream is not None
    await response.stream.__anext__()
    await response.stream.__anext__()
    (use_id,) = gateway.construct.streams.open()

    await response.stream.aclose()  # the caller went away

    proof = await gateway.construct.proofs.get(use_id)
    assert proof is not None
    assert proof.outcome["status"] == "error"
    assert proof.outcome["error"] == {
        "code": "stream_interrupted",
        "message": "the caller disconnected",
    }
    assert [e["seq"] for e in proof.outcome["stream"]] == [1, 2]
    assert exchange.sketch(gateway.construct.system_id, use_id) is not None
    assert gateway.construct.streams.open() == {}


async def test_asgi_disconnect_interrupts_and_commits(world, clock, exchange):
    gateway, upstream, _ = world
    upstream.script = [log("one"), "hang"]
    token = await open_token(gateway, clock)
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run"}}
    ).encode()
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp" + SH,
        "headers": [
            (b"authorization", f"Bearer {token}".encode()),
            (b"accept", b"text/event-stream"),
        ],
    }
    sent: list[dict[str, Any]] = []
    first_chunk = asyncio.Event()
    requests = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        if requests:
            return requests.pop()
        await first_chunk.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message.get("more_body"):
            first_chunk.set()

    await asyncio.wait_for(asgi(gateway.app)(scope, receive, send), 5)
    assert sent[0]["status"] == 200
    assert b"notifications/message" in sent[1]["body"]
    use_ids = [k for _, k in exchange.commit_order if k != gateway.construct.system_id]
    proof = await gateway.construct.proofs.get(use_ids[-1])
    assert proof is not None and proof.outcome["error"]["code"] == "stream_interrupted"


async def test_a_server_that_breaks_off_ends_the_stream_with_the_error(world, clock):
    gateway, upstream, _ = world
    upstream.script = [log("one"), "break"]
    token = await open_token(gateway, clock)
    events = await read_all(await start_call(gateway, token))
    (_, first), (_, final) = events
    context = final_context(final)
    assert final["result"]["isError"] is True
    assert context["outcome"]["error"]["code"] == "stream_interrupted"
    assert verify_stream([first], context, "mcp").verified


async def test_a_construct_that_stops_is_recovered_from_the_store(world, clock, exchange):
    gateway, upstream, _ = world
    construct = gateway.construct
    upstream.script = [log("one"), log("two"), "break"]
    token = await open_token(gateway, clock)
    # The Construct "stops" after forwarding, before it records the use.
    original = construct._build
    crashed = False

    def crash(task_id, *args, **kwargs):
        nonlocal crashed
        if task_id in construct.streams.open() and not crashed:
            crashed = True
            raise RuntimeError("the Construct stopped")
        return original(task_id, *args, **kwargs)

    construct._build = crash  # type: ignore[method-assign]
    events = await read_all(await start_call(gateway, token))
    assert [e for e, _ in events][-1] == "message"  # an error event, not a result
    (use_id,) = construct.streams.open()
    assert exchange.sketch(construct.system_id, use_id) is None
    construct._build = original  # type: ignore[method-assign]

    # Before its lease ends the stream may still be running: nothing is committed.
    assert await construct.recover_streams() == []
    # The scheduled recovery, once the lease has ended.
    assert f"stream-{use_id}" in gateway.scheduler.pending
    clock.advance(construct.settings.stream_lease_seconds + 5)
    await gateway.scheduler.run_due()

    proof = await construct.proofs.get(use_id)
    assert proof is not None
    assert proof.outcome["error"]["code"] == "stream_interrupted"
    assert [e["message"]["params"]["data"] for e in proof.outcome["stream"]] == ["one", "two"]
    assert [e["seq"] for e in proof.outcome["stream"]] == [1, 2]
    committed = sketch(exchange, construct.system_id, use_id)
    assert committed["cryptography"]["outcome_hash"] == hash_with_prefix(proof.outcome)
    # The recovered use is classified as a use is: tool-use, ontology v0.3.0 (spec §6.2).
    ontology = committed["atp_metadata"]["classification"]["ontology"]
    assert ontology["capabilities"] == ["tool-use"]
    assert ontology["ontology_uri"] == "https://agenttrustprotocol.org/ontology/v0.3.0"
    assert construct.streams.open() == {}


async def test_a_lease_that_ends_interrupts_the_stream(make_gateway, router, clock):
    upstream = StreamingMcp([log("one"), "hang"])
    router.mount("sh.test", upstream)
    gateway = await make_gateway(
        routes=[Route(SH, McpProxy("https://sh.test/mcp"))], stream_lease_seconds=0.3
    )
    token = await open_token(gateway, clock)
    events = await read_all(await start_call(gateway, token))
    context = final_context(events[-1][1])
    assert context["outcome"]["error"] == {
        "code": "stream_interrupted",
        "message": "the stream reached the Construct's time limit",
    }


async def test_clients_that_do_not_accept_streams_get_one_response(world, clock):
    gateway, upstream, _ = world
    upstream.script = [log("one"), "result"]
    token = await open_token(gateway, clock)
    response = await start_call(gateway, token, accept={"accept": "application/json"})
    assert response.stream is None
    answer = json.loads(response.body)
    context = answer["result"]["_meta"]["atp/response"]
    assert "stream" not in context["atp_metadata"]
    assert context["outcome"]["stream"] == [{"message": log("one")}]


async def test_a_refusal_is_answered_whole(world, clock):
    gateway, _, _ = world
    response = await start_call(gateway, "atp_unknown")
    assert response.stream is None and response.status == 401


async def test_http_callers_get_server_sent_events(world, agent, clock, exchange):
    gateway, _, http = world
    http.items = [{"line": 1}, "text", {"line": 3}]
    opened = await gateway.construct.open_task(
        AgentTarget(did=agent.did, url="https://agent.test/"),
        "tail",
        [Grant(EVENTS)],
        deadline=deadline(clock),
    )
    headers, body = agent.signed_http(
        gateway.construct.did, opened.delegations, EVENTS, {}, new_task_id()
    )
    response = await gateway.app.handle(
        HttpRequest("POST", "/", {**headers, "accept": "text/event-stream"}, body)
    )
    events = await read_all(response)
    assert [e for e, _ in events] == ["message", "message", "result"]
    received = [d for _, d in events[:-1]]
    assert received[1] == {"data": "text", "atp/stream": received[1]["atp/stream"]}
    context = events[-1][1]
    assert context["outcome"]["result"]["response"] == {"line": 3}
    assert verify_stream(received, context, "http").verified


# ---------------------------------------------------------------------------
# The agent's answer, streamed to the principal
# ---------------------------------------------------------------------------


class StreamingAgent:
    """An ATP agent answering ``message/stream`` with events, its Task recorded per §7.8."""

    def __init__(self, participant, *, tamper: bool = False):
        self.participant = participant
        self.tamper = tamper
        self.methods: list[str] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        self.methods.append(message["method"])
        agent = self.participant
        task_id = new_task_id()
        events = [
            {
                "kind": "status-update",
                "taskId": "t",
                "contextId": "c",
                "status": {"state": "working"},
                "final": False,
            },
            {
                "kind": "artifact-update",
                "taskId": "t",
                "contextId": "c",
                "artifact": {"artifactId": "a", "parts": [{"kind": "text", "text": "draft"}]},
            },
        ]
        h = chain_start(task_id)
        sent, entries = [], []
        for seq, event in enumerate(events, start=1):
            m = with_container(event, "a2a")
            h = chain_next(h, m)
            entries.append({"message": m, "seq": seq})
            sent.append(stamp(m, "a2a", seq, h.hex()))
        if self.tamper:
            sent[1]["artifact"]["parts"][0]["text"] = "something else"
        reply = {
            "kind": "message",
            "role": "agent",
            "messageId": "m",
            "parts": [{"kind": "text", "text": "done"}],
        }
        outcome = {**build_outcome(reply), "stream": entries}
        # §5.1: the Task names R, as the request's context identifies it.
        invocation, context = record_request({}, request=message["params"]["message"])
        proof: Proof = build_proof(
            system_uri=agent.system_uri,
            task_id=task_id,
            invocation=invocation,
            outcome=outcome,
            ttl_seconds=3600,
            dependencies=[],
            context=context,
        )
        await agent.client.create_commit(agent.system_id, task_id, proof.to_sketch())
        context = {
            "atp_metadata": {
                "responder_system_uri": agent.system_uri,
                "responder_task_id": task_id,
                "stream": {"count": len(sent), "chain": h.hex()},
            },
            "outcome": outcome,
        }
        final = {**reply, "metadata": {"atp/response": context}}

        async def body():
            for event in [*sent, final]:
                data = {"jsonrpc": "2.0", "id": message["id"], "result": event}
                yield f"data: {json.dumps(data)}\n\n".encode()

        return httpx.Response(200, headers=SSE, content=body())


async def run_streamed(gateway, agent, clock) -> list[dict[str, Any]]:
    target = AgentTarget(did=agent.did, url="https://agent.test/a2a", transport="a2a")
    lines = gateway.construct.run_task_stream(
        target, "write", [Grant(SH)], deadline=deadline(clock)
    )
    return [line async for line in lines]


async def test_the_agents_answer_is_streamed_to_the_principal(
    world, agent, router, clock, exchange
):
    gateway, _, _ = world
    endpoint = StreamingAgent(agent)
    router.mount("agent.test", endpoint)

    lines = await run_streamed(gateway, agent, clock)

    assert endpoint.methods == ["message/stream"]
    opened, *messages, final = lines
    task_id = opened["opened"]["task_id"]
    received = [line["message"] for line in messages]
    assert [m["metadata"]["atp/stream"]["seq"] for m in received] == [1, 2]
    assert final["atp_metadata"]["responder_task_id"] == task_id
    assert final["stream_mismatch"] is None
    assert final["outcome"]["status"] == "success"
    # The principal's checks: T is R.
    verified, message, _ = await gateway.construct.client.verify_stream(received, final, "a2a")
    assert verified, message
    committed = sketch(exchange, gateway.construct.system_id, task_id)
    assert committed["dependencies"][0]["evaluations"][0]["evaluation_result"] == "verified"
    assert exchange.assessments == []


async def test_an_agent_stream_that_does_not_match_its_record_is_reported(
    world, agent, router, clock, exchange
):
    gateway, _, _ = world
    router.mount("agent.test", StreamingAgent(agent, tamper=True))

    lines = await run_streamed(gateway, agent, clock)

    final = lines[-1]
    # The message that was altered breaks the running hash of the agent's Task.
    assert "running hash differs at message 2" in final["stream_mismatch"]
    task_id = final["task_id"]
    agent_task = final["agent_task_id"]
    committed = sketch(exchange, gateway.construct.system_id, task_id)
    evaluation = committed["dependencies"][0]["evaluations"][0]
    assert committed["dependencies"][0]["task_id"] == agent_task
    assert evaluation["evaluation_result"] == "compromised"
    # A signed assessment, Integrity compromised, of the agent's Task (§9.3).
    (assessment,) = exchange.assessments
    assert assessment["assessed_task_id"] == agent_task
    assert assessment["dimension"] == "integrity"
    assert assessment["assessment"] == "compromised"
    # R still records and forwards what the agent sent; the principal can check it.
    received = [line["message"] for line in lines[1:-1]]
    assert verify_stream(received, final, "a2a").verified


async def test_a_principal_that_disconnects_interrupts_the_answer(
    world, agent, router, clock, exchange
):
    gateway, _, _ = world
    gate = asyncio.Event()

    async def slow(request: httpx.Request) -> httpx.Response:
        async def body():
            event = {
                "kind": "status-update",
                "taskId": "t",
                "contextId": "c",
                "status": {"state": "working"},
                "final": False,
            }
            yield f"data: {json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': event})}\n\n".encode()
            await gate.wait()

        return httpx.Response(200, headers=SSE, content=body())

    router.mount("agent.test", slow)
    target = AgentTarget(did=agent.did, url="https://agent.test/a2a", transport="a2a")
    lines = gateway.construct.run_task_stream(target, "w", [Grant(SH)], deadline=deadline(clock))
    opened = await lines.__anext__()
    await lines.__anext__()  # the first message
    await lines.aclose()

    task_id = opened["opened"]["task_id"]
    proof = await gateway.construct.proofs.get(task_id)
    assert proof is not None
    assert proof.outcome["error"] == {
        "code": "stream_interrupted",
        "message": "the principal disconnected",
    }
    assert [e["seq"] for e in proof.outcome["stream"]] == [1]
    assert gateway.construct.task_record(task_id)["state"] == "closed"


async def test_stream_event_answers_run_task_with_stream_true(world, agent, router, clock):
    gateway, _, _ = world
    router.mount("agent.test", StreamingAgent(agent))
    event = {
        "atp_construct": "run_task",
        "stream": True,
        "agent": {"did": agent.did, "url": "https://agent.test/a2a", "transport": "a2a"},
        "request": "write",
        "grants": [{"cmd": SH}],
    }
    lines = gateway.construct.stream_event(event)
    assert lines is not None
    found = [line async for line in lines]
    assert "opened" in found[0] and found[-1]["stream_mismatch"] is None
    assert gateway.construct.stream_event({**event, "stream": False}) is None


async def test_a2a_callers_get_message_stream(world, agent, clock):
    from atp.core.signed_requests import SignedEnvelopes, invoke, with_meta

    gateway, upstream, _ = world
    upstream.script = [log("one"), "result"]
    opened = await gateway.construct.open_task(
        AgentTarget(did=agent.did, url="https://agent.test/"),
        "work",
        [Grant(SH)],
        deadline=deadline(clock),
    )
    args = {"name": "run", "arguments": {}}
    invocation = invoke(
        agent.key,
        iss=agent.did,
        aud=gateway.construct.did,
        cmd=SH,
        args=args,
        chain=opened.delegations,
        caller_task_id=new_task_id(),
    )
    message = {
        "kind": "message",
        "role": "user",
        "messageId": "m-1",
        "parts": [{"kind": "data", "data": args}],
        "metadata": with_meta({}, SignedEnvelopes.of(invocation, opened.delegations)),
    }
    request = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "message/stream",
        "params": {"message": message},
    }
    response = await gateway.app.handle(HttpRequest("POST", "/", {}, json.dumps(request).encode()))
    events = [data for _, data in await read_all(response)]
    assert all(e["id"] == 4 for e in events)
    (update,) = [e["result"] for e in events[:-1]]
    # The MCP notification is carried as data in an A2A status-update; the member in
    # the event's metadata.
    assert update["kind"] == "status-update"
    assert update["status"]["message"]["parts"][0]["data"] == log("one")
    assert update["metadata"]["atp/stream"]["seq"] == 1
    reply = events[-1]["result"]
    assert reply["kind"] == "message"
    verified, why, _ = await gateway.construct.client.verify_stream([update], reply, "a2a")
    assert verified, why


class StreamingToolbox:
    """An ATP Toolbox over MCP whose tools/call streams notifications, recorded per §7.8."""

    def __init__(self, participant, *, tamper: bool = False):
        self.participant = participant
        self.tamper = tamper

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        toolbox = self.participant
        task_id = new_task_id()
        h = chain_start(task_id)
        sent, entries = [], []
        for seq, text in enumerate(["step 1", "step 2"], start=1):
            m = with_container(log(text), "mcp")
            h = chain_next(h, m)
            entries.append({"message": m, "seq": seq})
            sent.append(stamp(m, "mcp", seq, h.hex()))
        if self.tamper:
            del sent[0]  # an omitted message
        result = {"content": [{"type": "text", "text": "ok"}]}
        outcome = {**build_outcome(result), "stream": entries}
        signed = decode_invocation(message["params"]["_meta"]["atp/invocation"])
        invocation, context = record_request({}, signed=signed)
        proof = build_proof(
            system_uri=toolbox.system_uri,
            task_id=task_id,
            invocation=invocation,
            outcome=outcome,
            ttl_seconds=3600,
            system_type="toolbox",
            context=context,
        )
        await toolbox.client.create_commit(toolbox.system_id, task_id, proof.to_sketch())
        context = {
            "atp_metadata": {
                "responder_system_uri": toolbox.system_uri,
                "responder_task_id": task_id,
                "stream": {"count": 2, "chain": h.hex()},
            },
            "outcome": outcome,
        }
        final = {
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": {**result, "_meta": {"_atp_task_id": task_id, "atp/response": context}},
        }

        async def body():
            for item in [*sent, final]:
                yield f"event: message\ndata: {json.dumps(item)}\n\n".encode()

        return httpx.Response(200, headers=SSE, content=body())


@pytest.mark.parametrize("tamper", [False, True])
async def test_a_linked_toolboxs_stream_is_checked_against_its_record(
    make_gateway, router, services, clock, exchange, tamper
):
    from atp.construct import Link

    toolbox = services.toolbox
    router.mount("tb.test", StreamingToolbox(toolbox, tamper=tamper))
    gateway = await make_gateway(
        routes=[Route("/tb", Link("https://tb.test/mcp", did=toolbox.did, transport="mcp"))]
    )
    token = await open_token(gateway, clock, "/tb")
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search"}}
    ).encode()
    response = await gateway.app.handle(
        HttpRequest("POST", "/mcp/tb", {"Authorization": f"Bearer {token}", **STREAM_ACCEPT}, body)
    )
    events = [data for _, data in await read_all(response)]
    context = final_context(events[-1])
    use = sketch(
        exchange, gateway.construct.system_id, context["atp_metadata"]["responder_task_id"]
    )
    (linked,) = [d for d in use["dependencies"] if d["system_uri"] == toolbox.system_uri]
    verdict = linked["evaluations"][0]["evaluation_result"]
    if not tamper:
        assert context["outcome"]["status"] == "success" and verdict == "verified"
        assert exchange.assessments == []
        assert len(events) == 3  # both messages forwarded, then the final one
    else:
        assert context["outcome"]["error"]["code"] == "dependency_unverified"
        assert "stream" in context["outcome"]["error"]["message"]
        assert verdict == "compromised"
        (assessment,) = exchange.assessments
        assert assessment["assessed_task_id"] == linked["task_id"]
        assert assessment["assessment"] == "compromised"


async def test_a_silent_stream_sends_keep_alive_comments(make_gateway, router, clock):
    gate = asyncio.Event()
    upstream = StreamingMcp([gate, log("late"), "result"])
    router.mount("sh.test", upstream)
    gateway = await make_gateway(
        routes=[Route(SH, McpProxy("https://sh.test/mcp"))], stream_heartbeat_seconds=0.05
    )
    token = await open_token(gateway, clock)
    response = await start_call(gateway, token)
    assert response.stream is not None
    assert await response.stream.__anext__() == b": keep-alive\n\n"  # not a message
    gate.set()
    chunks = [c async for c in response.stream if not c.startswith(b":")]
    events = [parse(c) for c in chunks]
    received = [d for _, d in events[:-1]]
    assert len(received) == 1
    assert verify_stream(received, final_context(events[-1][1]), "mcp").verified
