"""examples/shell_mcp_server.py, served by uvicorn and attached to a Construct as a whole
MCP server with its bearer secret: listings, a streamed ``run`` whose output arrives as
log and progress messages, background jobs, and the secret check."""

import asyncio
import importlib.util
import json
import socket
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("mcp")
uvicorn = pytest.importorskip("uvicorn")

from atp.construct import Grant, HttpRequest, McpProxy, Route  # noqa: E402
from atp.construct.local import StaticSecrets  # noqa: E402
from atp.core.streams import verify_stream  # noqa: E402

from .test_runtime import deadline  # noqa: E402
from .test_tokens import bot  # noqa: E402

EXAMPLE = Path(__file__).parents[2] / "examples" / "shell_mcp_server.py"
SECRET = "secret-for-tests"


def load_example() -> Any:
    spec = importlib.util.spec_from_file_location("shell_mcp_server", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["shell_mcp_server"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
async def shell_server(tmp_path, router):
    example = load_example()
    folder = tmp_path / "work"
    folder.mkdir()
    app = example.build(example.Shell(folder), SECRET)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="on"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        await asyncio.sleep(0.01)
    # The test router sends 127.0.0.1:<port> to the real server.
    real = httpx.AsyncHTTPTransport()

    async def forward(request: httpx.Request) -> httpx.Response:
        return await real.handle_async_request(request)

    router.mount(f"127.0.0.1:{port}", forward)
    yield f"http://127.0.0.1:{port}/mcp", folder
    server.should_exit = True
    await task


@pytest.fixture
async def shell_gateway(make_gateway, shell_server, clock):
    url, folder = shell_server
    gateway = await make_gateway(routes=[Route("/sh", McpProxy(url, secret="shell"))])
    gateway.construct.secrets = StaticSecrets({"shell": SECRET})
    opened = await gateway.construct.open_task(
        bot(), {"q": "build"}, [Grant("/sh")], deadline=deadline(clock)
    )
    assert opened.access is not None
    return gateway, opened.access.token, folder


async def mcp(gateway, token, method, params, *, stream=False, request_id=1):
    headers = {"Authorization": f"Bearer {token}"}
    if stream:
        headers["accept"] = "application/json, text/event-stream"
    body = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
    return await gateway.app.handle(HttpRequest("POST", "/mcp/sh", headers, body.encode()))


def events(chunks: list[bytes]) -> list[Any]:
    found = []
    for chunk in chunks:
        if chunk.startswith(b":"):
            continue
        data = [ln[5:].strip() for ln in chunk.decode().split("\n") if ln.startswith("data:")]
        found.append(json.loads("\n".join(data)))
    return found


def structured(result: dict[str, Any]) -> Any:
    if "structuredContent" in result:
        return result["structuredContent"]
    return json.loads(result["content"][0]["text"])


async def test_the_secret_is_required(shell_server):
    url, _ = shell_server
    async with httpx.AsyncClient() as client:
        response = await client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert response.status_code == 401
        response = await client.post(
            url,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers={
                "Authorization": "Bearer wrong",
                "accept": "application/json, text/event-stream",
            },
        )
        assert response.status_code == 401


async def test_the_tools_are_listed_under_their_names(shell_gateway):
    gateway, token, _ = shell_gateway
    response = await mcp(gateway, token, "tools/list", {})
    names = [t["name"] for t in json.loads(response.body)["result"]["tools"]]
    assert sorted(names) == ["read_output", "run", "start", "stop"]


async def test_run_streams_its_output_through_the_construct(shell_gateway):
    gateway, token, folder = shell_gateway
    params = {
        "name": "run",
        "arguments": {"command": "echo one; echo two; pwd; echo $HOME; echo ${SECRET_X:-unset}"},
        "_meta": {"progressToken": "p1"},
    }
    response = await mcp(gateway, token, "tools/call", params, stream=True)
    assert response.stream is not None
    found = events([chunk async for chunk in response.stream])
    *messages, final = found
    methods = [m["method"] for m in messages]
    assert "notifications/progress" in methods
    lines = [m["params"]["message"] for m in messages if m["method"] == "notifications/progress"]
    assert lines[:2] == ["one", "two"]
    result = final["result"]
    output = structured(result)
    assert output["exit_code"] == 0 and output["timed_out"] is False
    assert output["output"].split("\n") == ["one", "two", str(folder), str(folder), "unset"]
    context = result["_meta"]["atp/response"]
    assert verify_stream(messages, context, "mcp").verified
    verified, why, _ = await gateway.construct.client.verify_stream(messages, result, "mcp")
    assert verified, why


async def test_a_call_without_a_stream_records_the_output(shell_gateway):
    gateway, token, _ = shell_gateway
    params = {"name": "run", "arguments": {"command": "echo hi"}}
    response = await mcp(gateway, token, "tools/call", params)
    result = json.loads(response.body)["result"]
    assert structured(result)["output"] == "hi"
    stream = result["_meta"]["atp/response"]["outcome"].get("stream", [])
    assert all("seq" not in e for e in stream)  # recorded, not forwarded


async def test_run_times_out(shell_gateway):
    gateway, token, _ = shell_gateway
    params = {"name": "run", "arguments": {"command": "sleep 5", "timeout": 0.2}}
    result = json.loads((await mcp(gateway, token, "tools/call", params)).body)["result"]
    assert structured(result)["timed_out"] is True


async def test_jobs_start_read_and_stop(shell_gateway):
    gateway, token, _ = shell_gateway

    async def call(name: str, **arguments: Any) -> Any:
        response = await mcp(gateway, token, "tools/call", {"name": name, "arguments": arguments})
        return structured(json.loads(response.body)["result"])

    job = (await call("start", command="echo first; sleep 0.2; echo second"))["job"]
    for _ in range(100):
        state = await call("read_output", job=job)
        if not state["running"]:
            break
        await asyncio.sleep(0.05)
    assert state["output"] == ["first", "second"] and state["exit_code"] == 0
    assert (await call("read_output", job=job, since=1))["output"] == ["second"]
    long = (await call("start", command="sleep 30"))["job"]
    stopped = await call("stop", job=long)
    assert stopped["stopped"] is True and stopped["exit_code"] != 0
