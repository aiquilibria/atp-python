"""The Lambda custom runtime (atp.construct.lambda_runtime): HTTP calls answered in the
streamed HTTP integration format (prelude, eight null bytes, body), ``run_task`` with
``"stream": true`` as NDJSON, other events whole, and the Runtime API's requests."""

import base64
import json
from typing import Any

import httpx
import pytest

from atp.construct import lambda_runtime
from atp.construct.lambda_runtime import (
    HTTP_INTEGRATION,
    NDJSON,
    PRELUDE_DELIMITER,
    Invocation,
    RuntimeApi,
)

from ._streaming import log
from .test_streaming import SH, StreamingAgent, open_token, world  # noqa: F401


class FakeApi:
    def __init__(self) -> None:
        self.streams: list[tuple[str, str, list[bytes]]] = []
        self.responses: list[tuple[str, Any]] = []

    async def stream(self, request_id, chunks, content_type) -> None:
        self.streams.append((request_id, content_type, [c async for c in chunks]))

    async def respond(self, request_id, body) -> None:
        self.responses.append((request_id, json.loads(body)))


def rest_event(path: str, headers: dict[str, str], body: bytes) -> dict[str, Any]:
    return {
        "path": path,
        "httpMethod": "POST",
        "headers": headers,
        "requestContext": {"httpMethod": "POST", "path": path, "domainName": "acme.test"},
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


@pytest.fixture(autouse=True)
def no_prefix(monkeypatch):
    monkeypatch.setenv("ATP_PATH_PREFIX", "")


async def test_an_http_call_is_streamed_with_the_integration_prelude(world, clock):  # noqa: F811
    gateway, upstream, _ = world
    upstream.script = [log("one"), "result"]
    token = await open_token(gateway, clock)
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run"}}
    ).encode()
    headers = {"authorization": f"Bearer {token}", "accept": "text/event-stream"}
    api = FakeApi()

    await lambda_runtime.answer(
        api, Invocation("r1", rest_event("/mcp" + SH, headers, body), None), gateway.app
    )  # type: ignore[arg-type]

    ((request_id, content_type, chunks),) = api.streams
    assert (request_id, content_type) == ("r1", HTTP_INTEGRATION)
    prelude, rest = chunks[0].split(PRELUDE_DELIMITER)
    assert rest == b""
    meta = json.loads(prelude)
    assert meta["statusCode"] == 200
    assert meta["headers"]["content-type"] == "text/event-stream"
    data = b"".join(chunks[1:]).decode()
    assert data.count("event: message") == 2  # the notification, then the result
    assert '"atp/stream"' in data and '"responder_task_id"' in data


async def test_a_json_answer_is_one_chunk_after_the_prelude(world, clock):  # noqa: F811
    gateway, upstream, _ = world
    upstream.script = ["result"]
    token = await open_token(gateway, clock)
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run"}}
    ).encode()
    api = FakeApi()
    event = rest_event("/mcp" + SH, {"authorization": f"Bearer {token}"}, body)
    await lambda_runtime.answer(api, Invocation("r2", event, None), gateway.app)  # type: ignore[arg-type]
    (_, _, chunks) = api.streams[0]
    assert len(chunks) == 2
    assert json.loads(chunks[1])["result"]["content"][0]["text"] == "done"


async def test_run_task_with_stream_is_ndjson(world, agent, router, clock):  # noqa: F811
    gateway, _, _ = world
    router.mount("agent.test", StreamingAgent(agent))
    event = {
        "atp_construct": "run_task",
        "stream": True,
        "agent": {"did": agent.did, "url": "https://agent.test/a2a", "transport": "a2a"},
        "request": "write",
        "grants": [{"cmd": SH}],
    }
    api = FakeApi()
    await lambda_runtime.answer(api, Invocation("r3", event, None), gateway.app)  # type: ignore[arg-type]
    ((_, content_type, chunks),) = api.streams
    assert content_type == NDJSON
    lines = [json.loads(line) for line in b"".join(chunks).splitlines()]
    assert "opened" in lines[0]
    assert [list(line) for line in lines[1:-1]] == [["message"], ["message"]]
    assert lines[-1]["atp_metadata"]["stream"]["count"] == 2
    assert lines[-1]["stream_mismatch"] is None


async def test_other_events_are_answered_whole(world):  # noqa: F811
    gateway, _, _ = world
    api = FakeApi()
    event = {"atp_construct": "recover_streams"}
    await lambda_runtime.answer(api, Invocation("r4", event, None), gateway.app)  # type: ignore[arg-type]
    assert api.responses == [("r4", {"recovered": []})] and api.streams == []


async def test_the_runtime_api_requests(router, monkeypatch, world):  # noqa: F811
    gateway, _, _ = world
    seen: list[httpx.Request] = []
    bodies: list[bytes] = []

    async def runtime_api(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        bodies.append(await request.aread())
        if request.url.path.endswith("/invocation/next"):
            return httpx.Response(
                200,
                json={"atp_construct": "recover_streams"},
                headers={
                    "lambda-runtime-aws-request-id": "req-1",
                    "lambda-runtime-invoked-function-arn": "arn:aws:lambda:x:1:function:f",
                },
            )
        return httpx.Response(202)

    router.mount("127.0.0.1:9001", runtime_api)
    arns: list[str | None] = []

    async def fake_app(*, function_arn=None):
        arns.append(function_arn)
        return gateway.app

    monkeypatch.setattr(lambda_runtime, "app_from_env", fake_app)
    api = RuntimeApi("127.0.0.1:9001")
    await lambda_runtime.run(api, invocations=1)
    assert [r.url.path for r in seen] == [
        "/2018-06-01/runtime/invocation/next",
        "/2018-06-01/runtime/invocation/req-1/response",
    ]
    assert json.loads(bodies[1]) == {"recovered": []}
    assert arns == ["arn:aws:lambda:x:1:function:f"]

    async def chunks():
        yield b"a"
        yield b"b"

    await api.stream("req-2", chunks(), NDJSON)
    assert seen[-1].headers["lambda-runtime-function-response-mode"] == "streaming"
    assert seen[-1].headers["content-type"] == NDJSON
    assert seen[-1].headers.get("transfer-encoding") == "chunked"
    assert bodies[-1] == b"ab"

    await api.error("req-3", ValueError("bad event"))
    assert seen[-1].url.path == "/2018-06-01/runtime/invocation/req-3/error"
    assert seen[-1].headers["lambda-runtime-function-error-type"] == "Runtime.ValueError"
    assert json.loads(bodies[-1])["errorMessage"] == "bad event"


async def test_a_failed_invocation_is_reported(router, monkeypatch):
    requests: list[str] = []

    async def runtime_api(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        if request.url.path.endswith("/next"):
            return httpx.Response(
                200, json={"x": 1}, headers={"lambda-runtime-aws-request-id": "req-9"}
            )
        return httpx.Response(202)

    router.mount("127.0.0.1:9001", runtime_api)

    async def broken(**_):
        raise RuntimeError("no configuration")

    monkeypatch.setattr(lambda_runtime, "app_from_env", broken)
    await lambda_runtime.run(RuntimeApi("127.0.0.1:9001"), invocations=1)
    assert requests[-1] == "/2018-06-01/runtime/invocation/req-9/error"
