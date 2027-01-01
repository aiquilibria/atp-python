"""Local servers over stdio, one process per Task (desktop design §3; spec v0.3 §4.3,
§7.8): the process's folder, environment, and process group; listing and calls over the
MCP stdio transport; streamed messages and server requests recorded as for a streamed
upstream; the end of the process group when the Task closes; restarts; the limit on live
processes; and the refusal of a Construct that starts no local servers. Every server here is a real subprocess."""

import asyncio
import json
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from atp.construct import (
    Grant,
    HttpRequest,
    LocalServerLimitError,
    Route,
    StdioServer,
    routes_from_config,
)
from atp.construct.stdio import LocalServers, end_group
from atp.core.hashing import hash_with_prefix

from .conftest import agent_target
from .test_link_and_listing import mcp_call, names
from .test_runtime import deadline, sketch
from .test_stream_records import recorded
from .test_streaming import STREAM_ACCEPT, final_context, read_all
from .test_tokens import bot, token_call, token_list

SCRIPT = str(Path(__file__).with_name("_stdio_server.py"))
TOOL = "/tool"
SECRET = "construct-only-secret-value"


def server(tmp_path, *flags: str, timeout: float = 10.0, **env: str) -> StdioServer:
    log = str(tmp_path / "server.log")
    return StdioServer(sys.executable, str(tmp_path), (SCRIPT, "--log", log, *flags), env, timeout)


def starts(tmp_path) -> list[int]:
    log = tmp_path / "server.log"
    if not log.exists():
        return []
    return [int(line.split()[1]) for line in log.read_text().splitlines() if "start" in line]


@pytest.fixture
async def gateway(make_gateway, tmp_path):
    gateway = await make_gateway(
        routes=[Route(TOOL, server(tmp_path, GREETING="hello"))],
        local_server_grace_seconds=2.0,
    )
    yield gateway
    await gateway.construct.close()


async def open_token(gateway, clock, *cmds: str, seconds: float = 600) -> tuple[str, str]:
    opened = await gateway.construct.open_task(
        bot(),
        {"q": "work"},
        [Grant(c) for c in cmds or (TOOL,)],
        deadline=deadline(clock, seconds),
    )
    assert opened.access is not None
    return opened.task_id, opened.access.token


async def tool(gateway, token: str, name: str, arguments: dict[str, Any] | None = None, cmd=TOOL):
    status, answer = await token_call(gateway, token, cmd, name, arguments or {})
    assert status == 200, answer
    return answer


def value(answer: dict[str, Any]) -> dict[str, Any]:
    return answer["result"]["structuredContent"]


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def gone(pid: int, within: float = 5.0) -> bool:
    until = time.monotonic() + within
    while alive(pid):
        if time.monotonic() > until:
            return False
        await asyncio.sleep(0.02)
    return True


# ---------------------------------------------------------------------------
# The process: folder, environment, process group
# ---------------------------------------------------------------------------


async def test_the_child_sees_only_the_configured_environment(gateway, clock, monkeypatch):
    # The Construct's environment holds its API key, key settings, and credentials.
    monkeypatch.setenv("ATP_API_KEY", SECRET)
    monkeypatch.setenv("ATP_SECRET_CRM", SECRET)
    monkeypatch.setenv("SOME_PARENT_VARIABLE", SECRET)
    _, token = await open_token(gateway, clock)

    answer = await tool(gateway, token, "env")

    env = value(answer)
    assert env["GREETING"] == "hello"
    assert SECRET not in json.dumps(answer)
    for name in ("ATP_API_KEY", "ATP_SECRET_CRM", "SOME_PARENT_VARIABLE", "HOME", "PATH", "USER"):
        assert name not in env, name
    # Nothing but what was configured (and what the OS itself sets in every process).
    assert set(env) - {"__CF_USER_TEXT_ENCODING", "LC_CTYPE"} == {"GREETING"}


async def test_the_child_runs_in_the_configured_folder_and_its_own_group(gateway, clock, tmp_path):
    _, token = await open_token(gateway, clock)

    where = value(await tool(gateway, token, "where"))

    assert os.path.realpath(where["cwd"]) == os.path.realpath(tmp_path)
    assert where["ppid"] == os.getpid()
    # Its own session and process group, not the Construct's.
    assert where["pgid"] == where["pid"] == where["sid"]
    assert where["pgid"] != os.getpgid(0)


async def test_a_folder_that_does_not_exist_is_an_error_use(make_gateway, clock, tmp_path):
    missing = StdioServer(sys.executable, str(tmp_path / "nowhere"), (SCRIPT,))
    gateway = await make_gateway(routes=[Route(TOOL, missing)])
    _, token = await open_token(gateway, clock)

    outcome = recorded(await tool(gateway, token, "echo"))["outcome"]

    assert outcome["status"] == "error"
    assert outcome["error"]["code"] == "server_unavailable"
    assert "does not exist" in outcome["error"]["message"]


def test_the_folder_expands_the_home_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "work").mkdir()
    assert StdioServer("x", "~/work").folder() == tmp_path / "work"


def test_a_command_name_is_looked_up_on_the_configured_path_only(monkeypatch, tmp_path):
    program = tmp_path / "bin" / "my-server"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))  # the Construct's PATH: not used
    from atp.construct.stdio import LocalServerUnavailableError

    with pytest.raises(LocalServerUnavailableError, match="PATH"):
        StdioServer("my-server", str(tmp_path)).executable()
    configured = StdioServer("my-server", str(tmp_path), env={"PATH": str(program.parent)})
    assert configured.executable() == str(program)


# ---------------------------------------------------------------------------
# One process per Task; listing; calls
# ---------------------------------------------------------------------------


async def test_one_process_per_task_and_calls_reuse_it(gateway, clock, tmp_path):
    _, first = await open_token(gateway, clock)
    _, second = await open_token(gateway, clock)

    a1 = value(await tool(gateway, first, "where"))["pid"]
    a2 = value(await tool(gateway, first, "where"))["pid"]
    b1 = value(await tool(gateway, second, "where"))["pid"]

    assert a1 == a2 != b1
    assert sorted(starts(tmp_path)) == sorted([a1, b1])
    assert gateway.construct.local_servers.live == 2


async def test_listing_starts_the_process_and_follows_every_page(gateway, clock, tmp_path):
    _, token = await open_token(gateway, clock)

    status, answer = await token_list(gateway, token, TOOL)

    assert status == 200
    listed = names(answer)
    assert listed == ["env", "where", "echo", "talk", "crash", "hang", "spawn", "noise", "chatter"]
    assert answer["result"]["tools"][0]["description"] == "the env tool"
    [pid] = starts(tmp_path)
    # The call that follows uses the process the listing started.
    assert value(await tool(gateway, token, "where"))["pid"] == pid


async def test_a_signed_call_and_listing_use_the_process_of_their_task(
    gateway, agent, clock, tmp_path
):
    opened = await gateway.construct.open_task(
        agent_target(agent),
        "work",
        [Grant(TOOL)],
        deadline=deadline(clock),
    )
    status, answer = await mcp_call(gateway, agent, opened.delegations, TOOL, "where", {})
    assert status == 200, answer
    pid = value(answer)["pid"]
    assert starts(tmp_path) == [pid]
    session = gateway.construct.local_servers.get(opened.task_id, TOOL)
    assert session is not None and session.process is not None and session.process.pid == pid


async def test_an_unknown_tool_is_the_servers_json_rpc_error(gateway, clock):
    _, token = await open_token(gateway, clock)
    outcome = recorded(await tool(gateway, token, "nope"))["outcome"]
    assert outcome["status"] == "error" and outcome["error"]["code"] == "mcp_-32602"


async def test_calls_to_one_process_are_serialized(gateway, clock, tmp_path):
    _, token = await open_token(gateway, clock)

    answers = await asyncio.gather(
        tool(gateway, token, "chatter", {"n": 3, "pause": 0.05}),
        tool(gateway, token, "chatter", {"n": 3, "pause": 0.05}),
        tool(gateway, token, "echo", {"text": "x"}),
    )

    # Each use records its own messages, whole and in order: none interleaved.
    for answer in answers[:2]:
        stream = recorded(answer)["outcome"]["stream"]
        assert [e["message"]["params"]["data"] for e in stream] == ["line 0", "line 1", "line 2"]
    assert "stream" not in recorded(answers[2])["outcome"]
    assert len(starts(tmp_path)) == 1


# ---------------------------------------------------------------------------
# Messages during a call (§7.8), and stderr
# ---------------------------------------------------------------------------


async def test_messages_and_server_requests_are_recorded(gateway, clock, exchange):
    _, token = await open_token(gateway, clock)

    answer = await tool(gateway, token, "talk")

    context = recorded(answer)
    outcome = context["outcome"]
    assert outcome["status"] == "success"
    stream = outcome["stream"]
    assert [e["message"].get("method") for e in stream] == [
        "notifications/message",
        "notifications/progress",
        "sampling/createMessage",
        "notifications/message",
    ]
    # The request from the server was refused with -32601, and the refusal reached it.
    assert stream[2]["reply"]["error"]["code"] == -32601
    assert value(answer)["reply"] == stream[2]["reply"]
    assert all("seq" not in e for e in stream)  # no caller accepted a stream
    use_id = context["atp_metadata"]["responder_task_id"]
    committed = sketch(exchange, gateway.construct.system_id, use_id)
    assert committed["cryptography"]["outcome_hash"] == hash_with_prefix(outcome)


async def stream_call(
    gateway, token: str, name: str, arguments=None, progress_token=None, cmd: str = TOOL
):
    params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
    if progress_token is not None:
        params["_meta"] = {"progressToken": progress_token}
    body = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params})
    headers = {"Authorization": f"Bearer {token}", **STREAM_ACCEPT}
    return await gateway.app.handle(HttpRequest("POST", "/mcp" + cmd, headers, body.encode()))


async def test_messages_are_forwarded_to_a_caller_that_accepts_a_stream(gateway, clock, exchange):
    _, token = await open_token(gateway, clock)

    events = await read_all(await stream_call(gateway, token, "talk", progress_token=7))

    *intermediate, (_, final) = events
    received = [m for _, m in intermediate]
    # Notifications are forwarded, each stamped; the server's request is not.
    assert [m["method"] for m in received] == [
        "notifications/message",
        "notifications/progress",
        "notifications/message",
    ]
    assert [m["params"]["_meta"]["atp/stream"]["seq"] for m in received] == [1, 2, 3]
    context = final_context(final)
    assert context["atp_metadata"]["stream"]["count"] == 3
    stream = context["outcome"]["stream"]
    assert [("seq" in e, "reply" in e) for e in stream] == [
        (True, False),
        (True, False),
        (False, True),
        (True, False),
    ]
    verified, message, _ = await gateway.construct.client.verify_stream(
        received, final["result"], "mcp"
    )
    assert verified, message
    assert gateway.construct.streams.open() == {}


async def test_progress_is_forwarded_only_with_a_progress_token(gateway, clock):
    _, token = await open_token(gateway, clock)
    events = await read_all(await stream_call(gateway, token, "talk"))
    assert [m["method"] for _, m in events[:-1]] == ["notifications/message"] * 2


async def test_stderr_goes_to_the_log_and_never_to_the_record(gateway, clock, caplog):
    _, token = await open_token(gateway, clock)
    with caplog.at_level(logging.INFO, logger="atp.construct.stdio"):
        answer = await tool(gateway, token, "noise")
        for _ in range(100):
            if "a secret on stderr" in caplog.text:
                break
            await asyncio.sleep(0.01)
    assert "a secret on stderr" in caplog.text
    assert "stderr" not in json.dumps(answer)
    use_id = recorded(answer)["atp_metadata"]["responder_task_id"]
    stored = gateway.construct.proofs.stored_bytes(use_id)
    assert stored is not None and b"a secret on stderr" not in stored


# ---------------------------------------------------------------------------
# The end: close, deadline, shutdown
# ---------------------------------------------------------------------------


async def test_closing_the_task_ends_the_process_and_what_it_started(gateway, clock):
    task_id, token = await open_token(gateway, clock)
    pid = value(await tool(gateway, token, "where"))["pid"]
    sleeper = value(await tool(gateway, token, "spawn"))
    assert sleeper["pgid"] == pid and alive(sleeper["pid"])

    closed = await gateway.construct.close_task(task_id, {"answer": "done"})

    # Gone by the time R is committed: the server and the background process it started.
    assert not closed.commit_pending
    assert not alive(pid)
    assert await gone(sleeper["pid"], 1.0)
    assert gateway.construct.local_servers.live == 0
    # No use is served afterward, and no process is started for it.
    status, _ = await token_call(gateway, token, TOOL, "where", {})
    assert status == 401
    assert gateway.construct.local_servers.live == 0


async def test_a_process_that_ignores_sigterm_is_killed_after_the_grace(
    make_gateway, clock, tmp_path
):
    gateway = await make_gateway(
        routes=[Route(TOOL, server(tmp_path, "--ignore-term"))], local_server_grace_seconds=0.3
    )
    task_id, token = await open_token(gateway, clock)
    pid = value(await tool(gateway, token, "where"))["pid"]

    started = time.monotonic()
    await gateway.construct.close_task(task_id, {"answer": "done"})

    assert 0.25 <= time.monotonic() - started < 3.0
    assert not alive(pid)


async def test_the_scheduled_deadline_ends_the_process(gateway, clock):
    task_id, token = await open_token(gateway, clock, seconds=30)
    pid = value(await tool(gateway, token, "where"))["pid"]

    clock.advance(31)
    assert await gateway.scheduler.run_due() >= 1

    assert gateway.construct.task_record(task_id)["state"] == "closed"
    assert not alive(pid)


async def test_the_deadline_ends_the_process_without_a_scheduler(gateway, clock):
    # The pool's own timer: a Task past its deadline keeps no process, closed or not.
    task_id, token = await open_token(gateway, clock, seconds=2)
    pid = value(await tool(gateway, token, "where"))["pid"]

    assert await gone(pid, 6.0)
    assert gateway.construct.local_servers.live == 0
    assert gateway.construct.task_record(task_id)["state"] == "open"  # closed by the scheduler


async def test_shutdown_ends_every_process(gateway, clock):
    _, first = await open_token(gateway, clock)
    _, second = await open_token(gateway, clock)
    pids = [value(await tool(gateway, t, "where"))["pid"] for t in (first, second)]
    sleeper = value(await tool(gateway, first, "spawn"))["pid"]

    await gateway.construct.close()

    assert not any(alive(p) for p in pids)
    assert await gone(sleeper, 1.0)
    assert gateway.construct.local_servers.live == 0


async def test_interpreter_exit_kills_what_is_left(tmp_path):
    pool = LocalServers(limit=2, grace=1.0)
    session = pool.reserve("task", TOOL, server(tmp_path), 60)
    await session.list_tools()
    assert session.process is not None
    pid = session.process.pid
    process = session.process

    pool.kill_all()  # what the atexit hook does

    await process.wait()
    assert process.returncode == -signal.SIGKILL
    assert not alive(pid)
    await pool.close()


async def test_end_group_of_a_group_already_gone_returns(tmp_path):
    process = await asyncio.create_subprocess_exec(
        "/bin/sh", "-c", "exit 0", start_new_session=True
    )
    await process.wait()
    await asyncio.wait_for(end_group(process, 1.0), 3.0)


# ---------------------------------------------------------------------------
# Unexpected exits and restarts
# ---------------------------------------------------------------------------


async def test_a_crash_is_an_error_use_and_the_next_call_notes_the_restart(
    gateway, clock, exchange, tmp_path
):
    _, token = await open_token(gateway, clock)
    first = value(await tool(gateway, token, "where"))["pid"]

    crashed = recorded(await tool(gateway, token, "crash", {"code": 7}))

    outcome = crashed["outcome"]
    assert outcome["status"] == "error"
    assert outcome["error"]["code"] == "server_exited"
    assert "status 7" in outcome["error"]["message"]
    assert "process" not in outcome
    crashed_use = crashed["atp_metadata"]["responder_task_id"]
    sketch(exchange, gateway.construct.system_id, crashed_use)  # committed

    answer = await tool(gateway, token, "where")

    context = recorded(answer)
    assert value(answer)["pid"] != first
    assert context["outcome"]["status"] == "success"
    assert context["outcome"]["process"] == {
        "restarted": True,
        "start": 2,
        "previous": {"reason": "exited", "exit_code": 7, "signal": None, "during": crashed_use},
    }
    use_id = context["atp_metadata"]["responder_task_id"]
    committed = sketch(exchange, gateway.construct.system_id, use_id)
    assert committed["cryptography"]["outcome_hash"] == hash_with_prefix(context["outcome"])
    # Only the first call after the restart carries the note.
    assert "process" not in recorded(await tool(gateway, token, "where"))["outcome"]
    assert len(starts(tmp_path)) == 2


async def test_a_crash_after_messages_is_a_broken_stream(gateway, clock):
    _, token = await open_token(gateway, clock)
    outcome = recorded(await tool(gateway, token, "crash", {"after_message": True}))["outcome"]
    assert outcome["error"]["code"] == "stream_interrupted"
    assert [e["message"]["params"]["data"] for e in outcome["stream"]] == ["going"]


async def test_a_process_killed_between_calls_is_restarted_with_its_signal(gateway, clock):
    _, token = await open_token(gateway, clock)
    pid = value(await tool(gateway, token, "where"))["pid"]
    os.kill(pid, signal.SIGKILL)
    assert await gone(pid)
    session = next(iter(gateway.construct.local_servers.sessions.values()))
    assert session.process is not None
    await session.process.wait()

    context = recorded(await tool(gateway, token, "where"))

    assert context["outcome"]["status"] == "success"
    assert context["outcome"]["process"]["previous"] == {
        "reason": "exited",
        "exit_code": None,
        "signal": signal.SIGKILL,
        "during": None,
    }


async def test_a_silent_server_times_out_and_is_restarted(make_gateway, clock, tmp_path):
    gateway = await make_gateway(
        routes=[Route(TOOL, server(tmp_path, timeout=0.4))], local_server_grace_seconds=1.0
    )
    _, token = await open_token(gateway, clock)
    pid = value(await tool(gateway, token, "where"))["pid"]

    hung = recorded(await tool(gateway, token, "hang"))

    assert hung["outcome"]["error"]["code"] == "server_timeout"
    assert await gone(pid)
    after = recorded(await tool(gateway, token, "where"))["outcome"]
    assert after["process"]["previous"]["reason"] == "timed_out"
    assert after["process"]["previous"]["during"] == hung["atp_metadata"]["responder_task_id"]
    await gateway.construct.close()


async def test_a_caller_that_goes_away_ends_the_process(gateway, clock, exchange):
    task_id, token = await open_token(gateway, clock)
    pid = value(await tool(gateway, token, "where"))["pid"]

    response = await stream_call(gateway, token, "hang", {"after_message": True})
    assert response.stream is not None
    await response.stream.__anext__()
    await response.stream.aclose()  # the caller went away

    assert await gone(pid)
    interrupted = gateway.construct.task_record(task_id)["uses"][-1]["task_id"]
    proof = await gateway.construct.proofs.get(interrupted)
    assert proof is not None and proof.outcome["error"]["code"] == "stream_interrupted"
    sketch(exchange, gateway.construct.system_id, interrupted)  # committed
    after = recorded(await tool(gateway, token, "where"))["outcome"]
    assert after["process"]["previous"] == {
        "reason": "interrupted",
        "exit_code": None,
        "signal": None,
        "during": interrupted,
    }


# ---------------------------------------------------------------------------
# The limit on live processes
# ---------------------------------------------------------------------------


async def test_beyond_the_limit_a_new_tasks_first_call_is_refused(
    make_gateway, clock, tmp_path, exchange
):
    gateway = await make_gateway(routes=[Route(TOOL, server(tmp_path))], max_local_servers=2)
    tokens = [await open_token(gateway, clock) for _ in range(3)]
    for _, token in tokens[:2]:
        await tool(gateway, token, "where")
    third_task, third = tokens[2]
    commits = len(exchange.commit_order)

    status, answer = await token_call(gateway, third, TOOL, "where", {})

    assert status == 200
    assert answer["error"]["code"] == -32603
    assert "2 local servers" in answer["error"]["message"]
    # Refused before the use was claimed: nothing recorded, nothing started.
    assert gateway.construct.task_record(third_task)["uses"] == []
    assert len(exchange.commit_order) == commits
    assert len(starts(tmp_path)) == 2
    with pytest.raises(LocalServerLimitError):
        gateway.construct.local_session(third_task, TOOL)
    # A listing beyond the limit lists nothing.
    assert names((await token_list(gateway, third, TOOL))[1]) == []
    # The Tasks that hold a process go on; once one closes, the third is served.
    await tool(gateway, tokens[0][1], "where")
    await gateway.construct.close_task(tokens[0][0], {"answer": "done"})
    assert value(await tool(gateway, third, "where"))["pid"] in starts(tmp_path)
    await gateway.construct.close()


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_routes_from_config_builds_stdio_and_built_in_servers(tmp_path):
    [custom, shell, files] = routes_from_config(
        [
            {
                "cmd": "/git",
                "description": "git",
                "stdio": {
                    "command": "/usr/bin/git-mcp",
                    "args": ["--stdio"],
                    "cwd": str(tmp_path),
                    "env": {"A": "b"},
                    "timeout": 12,
                },
            },
            {"cmd": "/shell", "local": "shell", "cwd": str(tmp_path), "env": {"PATH": "/bin"}},
            {"cmd": "/files", "local": "files", "cwd": str(tmp_path), "timeout": 5},
        ]
    )
    assert custom.forward == StdioServer(
        "/usr/bin/git-mcp", str(tmp_path), ("--stdio",), {"A": "b"}, 12
    )
    assert custom.single_tool is None  # the whole server
    assert shell.forward == StdioServer(
        sys.executable, str(tmp_path), ("-I", "-m", "atp.construct.servers.shell"), {"PATH": "/bin"}
    )
    assert files.forward.args == ("-I", "-m", "atp.construct.servers.files")
    assert files.forward.timeout == 5 and files.forward.env == {}


@pytest.mark.parametrize(
    "entry, message",
    [
        ({"cmd": "/x", "local": "python", "cwd": "/tmp"}, "one of shell, files"),
        ({"cmd": "/x", "local": "shell"}, "cwd"),
        ({"cmd": "/x", "stdio": {"command": "", "cwd": "/tmp"}}, "command"),
        ({"cmd": "/x", "stdio": {"command": "a", "cwd": "/tmp", "args": "b"}}, "args"),
        ({"cmd": "/x", "stdio": {"command": "a", "cwd": "/tmp", "env": {"A": 1}}}, "env"),
        ({"cmd": "/x", "stdio": {"command": "a", "cwd": "/tmp", "timeout": 0}}, "timeout"),
        ({"cmd": "/x", "stdio": {"command": "a", "cwd": "/tmp"}, "mcp": {"url": "x"}}, "one of"),
    ],
)
def test_invalid_local_server_routes(entry, message):
    with pytest.raises((ValueError, TypeError), match=message):
        routes_from_config([entry])


def test_a_construct_without_local_servers_refuses_them(tmp_path):
    for entry in (
        {"cmd": "/shell", "local": "shell", "cwd": str(tmp_path)},
        {"cmd": "/git", "stdio": {"command": "git-mcp", "cwd": str(tmp_path)}},
    ):
        with pytest.raises(ValueError, match="does not start local servers"):
            routes_from_config([entry], local_servers=False)
    # Other routes are unaffected.
    assert (
        len(
            routes_from_config(
                [{"cmd": "/m", "mcp": {"url": "https://m.test/"}}], local_servers=False
            )
        )
        == 1
    )
