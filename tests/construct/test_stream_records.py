"""Complete stream records (spec v0.3 §7.8): every message a server streams is recorded in
the use's ``outcome.stream``, in order, whether or not the caller accepts a stream;
requests from the server are refused with -32601 and recorded with the reply; a stream
that breaks off is committed as ``stream_interrupted`` with what was received."""

from typing import Any

import pytest

from atp.construct import Grant, HttpProxy, McpProxy, Route
from atp.core.hashing import hash_with_prefix

from ._streaming import StreamingHttp, StreamingMcp, log, progress, sampling
from .test_runtime import deadline, sketch
from .test_tokens import bot, token_call

SH = "/sh"
EVENTS = "/events"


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


def recorded(answer: dict[str, Any]) -> dict[str, Any]:
    context = answer["result"]["_meta"]["atp/response"]
    return context


async def test_every_streamed_message_is_recorded_in_order(world, clock, exchange):
    gateway, upstream, _ = world
    upstream.script = [log("one"), progress("p", 0.5), log("two"), "result"]
    token = await open_token(gateway, clock)

    status, answer = await token_call(gateway, token, SH, "run", {"command": "ls"})

    assert status == 200
    context = recorded(answer)
    outcome = context["outcome"]
    assert outcome["status"] == "success"
    assert outcome["result"]["response"] == upstream.result
    # The caller did not accept a stream: nothing was forwarded, so no entry has seq.
    assert outcome["stream"] == [
        {"message": log("one")},
        {"message": progress("p", 0.5)},
        {"message": log("two")},
    ]
    # outcome_hash covers the stream.
    use_id = context["atp_metadata"]["responder_task_id"]
    committed = sketch(exchange, gateway.construct.system_id, use_id)
    assert committed["cryptography"]["outcome_hash"] == hash_with_prefix(outcome)
    assert answer["result"]["content"] == upstream.result["content"]


async def test_a_single_response_has_no_stream_member(world, clock):
    gateway, upstream, _ = world
    upstream.script = ["result"]
    token = await open_token(gateway, clock)
    _, answer = await token_call(gateway, token, SH, "run", {})
    assert "stream" not in recorded(answer)["outcome"]


async def test_requests_from_the_server_are_refused_and_recorded(world, clock):
    gateway, upstream, _ = world
    upstream.script = [log("asking"), sampling("s-7"), log("went on"), "result"]
    token = await open_token(gateway, clock)

    _, answer = await token_call(gateway, token, SH, "run", {})

    reply = {
        "jsonrpc": "2.0",
        "id": "s-7",
        "error": {"code": -32601, "message": "method not supported"},
    }
    # The refusal was sent to the server, as a client's response is (a POST).
    assert upstream.replies == [reply]
    outcome = recorded(answer)["outcome"]
    assert outcome["status"] == "success"
    assert outcome["stream"] == [
        {"message": log("asking")},
        {"message": sampling("s-7"), "reply": reply},
        {"message": log("went on")},
    ]


async def test_a_refusal_the_server_does_not_accept_ends_the_call(world, clock, exchange):
    gateway, upstream, _ = world
    upstream.script = [sampling(), "hang"]
    upstream.reply_status = 400
    token = await open_token(gateway, clock)

    _, answer = await token_call(gateway, token, SH, "run", {})

    outcome = recorded(answer)["outcome"]
    assert outcome["status"] == "error"
    assert outcome["error"]["code"] == "stream_interrupted"
    assert "sampling/createMessage" in outcome["error"]["message"]
    assert outcome["stream"][0]["message"] == sampling()
    assert outcome["stream"][0]["reply"]["error"]["code"] == -32601
    # The call returned although the server would have waited for an answer: nothing hangs.
    use_id = recorded(answer)["atp_metadata"]["responder_task_id"]
    sketch(exchange, gateway.construct.system_id, use_id)  # committed


async def test_a_broken_stream_is_committed_with_what_was_received(world, clock, exchange):
    gateway, upstream, _ = world
    upstream.script = [log("one"), log("two"), "break"]
    token = await open_token(gateway, clock)

    _, answer = await token_call(gateway, token, SH, "run", {})

    context = recorded(answer)
    outcome = context["outcome"]
    assert outcome["status"] == "error"
    assert outcome["error"]["code"] == "stream_interrupted"
    assert outcome["stream"] == [{"message": log("one")}, {"message": log("two")}]
    committed = sketch(
        exchange, gateway.construct.system_id, context["atp_metadata"]["responder_task_id"]
    )
    assert committed["cryptography"]["outcome_hash"] == hash_with_prefix(outcome)


async def test_a_stream_that_ends_without_the_result_is_interrupted(world, clock):
    gateway, upstream, _ = world
    upstream.script = [log("only")]
    token = await open_token(gateway, clock)
    _, answer = await token_call(gateway, token, SH, "run", {})
    outcome = recorded(answer)["outcome"]
    assert outcome["error"]["code"] == "stream_interrupted"
    assert outcome["stream"] == [{"message": log("only")}]


async def test_http_server_sent_events_are_recorded(world, clock):
    gateway, _, http = world
    http.items = [{"line": 1}, "plain text", {"line": 3, "done": True}]
    token = await open_token(gateway, clock, EVENTS)

    _, answer = await token_call(gateway, token, EVENTS, "tail", {})

    outcome = recorded(answer)["outcome"]
    assert outcome["status"] == "success"
    # Each event's data (a JSON object, else {"data": text}); the last is the response.
    assert outcome["stream"] == [{"message": {"line": 1}}, {"message": {"data": "plain text"}}]
    assert outcome["result"]["response"] == {"line": 3, "done": True}
