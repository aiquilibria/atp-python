"""The built-in local servers (``atp.construct.servers``) served by a Construct through
the ``local`` shorthand: listing, calls, streamed output, confinement, and the end of the
shell's jobs and background processes when the Task closes."""

import json

import pytest

from atp.construct import Grant, routes_from_config
from atp.construct.servers import shell as shell_server

from .test_local_servers import alive, gone, stream_call
from .test_runtime import deadline
from .test_stream_records import recorded
from .test_streaming import final_context, read_all
from .test_tokens import bot, token_call, token_list


@pytest.fixture
async def gateway(make_gateway, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    routes = routes_from_config(
        [
            {"cmd": "/shell", "local": "shell", "cwd": str(work), "env": {"PATH": "/usr/bin:/bin"}},
            {"cmd": "/files", "local": "files", "cwd": str(work)},
        ]
    )
    gateway = await make_gateway(routes=routes, local_server_grace_seconds=2.0)
    yield gateway
    await gateway.construct.close()


async def open_token(gateway, clock) -> tuple[str, str]:
    opened = await gateway.construct.open_task(
        bot(), {"q": "work"}, [Grant("/shell"), Grant("/files")], deadline=deadline(clock)
    )
    return opened.task_id, opened.access.token


async def test_a_construct_serves_the_built_in_servers(gateway, clock, tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_API_KEY", "construct-only-secret-value")
    _, token = await open_token(gateway, clock)

    _, listed = await token_list(gateway, token, "/shell")
    assert [t["name"] for t in listed["result"]["tools"]] == ["run", "start", "read_output", "stop"]
    assert listed["result"]["tools"][0]["inputSchema"] == shell_server.RUN_INPUT
    _, listed = await token_list(gateway, token, "/files")
    assert [t["name"] for t in listed["result"]["tools"]] == ["read", "write", "list", "stat"]

    arguments = {"path": "out.txt", "content": "made by the agent"}
    status, answer = await token_call(gateway, token, "/files", "write", arguments)
    assert status == 200 and recorded(answer)["outcome"]["status"] == "success", answer
    assert (tmp_path / "work" / "out.txt").read_text() == "made by the agent"

    _, answer = await token_call(gateway, token, "/shell", "run", {"command": "cat out.txt; env"})
    result = answer["result"]["structuredContent"]
    assert result["stdout"].startswith("made by the agent")
    assert "construct-only-secret-value" not in json.dumps(answer)
    assert recorded(answer)["outcome"]["result"]["response"]["structuredContent"] == result

    _, answer = await token_call(gateway, token, "/files", "read", {"path": "../../etc/passwd"})
    outcome = recorded(answer)["outcome"]
    assert outcome["status"] == "error" and outcome["error"]["code"] == "tool_error"
    assert answer["result"]["isError"] is True


async def test_run_streams_its_output_through_the_construct(gateway, clock):
    _, token = await open_token(gateway, clock)

    response = await stream_call(
        gateway, token, "run", {"command": "echo one; echo two"}, progress_token="p", cmd="/shell"
    )
    events = await read_all(response)

    *intermediate, (_, final) = events
    assert [m["params"]["message"] for _, m in intermediate] == ["one", "two"]
    assert [m["params"]["_meta"]["atp/stream"]["seq"] for _, m in intermediate] == [1, 2]
    context = final_context(final)
    assert context["atp_metadata"]["stream"]["count"] == 2
    assert final["result"]["structuredContent"]["stdout"] == "one\ntwo\n"
    assert [e["seq"] for e in context["outcome"]["stream"]] == [1, 2]


async def test_closing_the_task_ends_the_shells_jobs_and_background_processes(gateway, clock):
    task_id, token = await open_token(gateway, clock)
    _, answer = await token_call(
        gateway, token, "/shell", "run", {"command": "sleep 300 & echo $!"}
    )
    background = int(answer["result"]["structuredContent"]["stdout"])
    await token_call(gateway, token, "/shell", "start", {"command": "echo $$; exec sleep 301"})
    _, answer = await token_call(
        gateway, token, "/shell", "read_output", {"job_id": "job-1", "wait": 5}
    )
    job = int(answer["result"]["structuredContent"]["output"])
    assert alive(background) and alive(job)

    await gateway.construct.close_task(task_id, {"answer": "done"})

    assert await gone(background, 2.0) and await gone(job, 2.0)
    assert gateway.construct.local_servers.live == 0
