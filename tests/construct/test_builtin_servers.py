"""The built-in local servers (``atp.construct.servers``), each run as a real process:
the MCP stdio protocol they implement, the shell's ``run``/``start``/``read_output``/
``stop``, and the files server's ``read``/``write``/``list``/``stat`` with its confinement
to the working folder."""

import base64
import json
import os
import subprocess
import sys
import time
from typing import Any

import pytest

from atp.construct.servers import files as files_server
from atp.construct.servers import shell as shell_server
from atp.construct.servers.base import InvalidArgumentsError, validate


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class Client:
    """An MCP client over the stdio of a built-in server started in ``cwd``."""

    def __init__(self, name: str, cwd, env: dict[str, str] | None = None):
        self.process = subprocess.Popen(
            [sys.executable, "-I", "-m", f"atp.construct.servers.{name}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=cwd,
            env=env or {},
        )
        self.count = 0
        self.initialized = self.request(
            "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}
        )[1]["result"]
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def request(self, method: str, params: dict[str, Any]) -> tuple[list[dict], dict[str, Any]]:
        """The notifications sent before the response, and the response."""
        self.count += 1
        self.send({"jsonrpc": "2.0", "id": self.count, "method": method, "params": params})
        notifications = []
        assert self.process.stdout is not None
        while True:
            line = self.process.stdout.readline()
            assert line, "the server ended"
            message = json.loads(line)
            if message.get("id") == self.count:
                return notifications, message
            notifications.append(message)

    def call(self, name: str, arguments: dict[str, Any] | None = None, token: Any = None):
        params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
        if token is not None:
            params["_meta"] = {"progressToken": token}
        notifications, response = self.request("tools/call", params)
        return notifications, response

    def value(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        _, response = self.call(name, arguments)
        result = response["result"]
        assert not result.get("isError"), result
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
        return result["structuredContent"]

    def error(self, name: str, arguments: dict[str, Any] | None = None) -> str:
        """The message of a tool error (``isError``)."""
        _, response = self.call(name, arguments)
        assert response["result"]["isError"] is True, response
        return response["result"]["content"][0]["text"]

    def close(self) -> int:
        assert self.process.stdin is not None
        self.process.stdin.close()
        return self.process.wait(10)


@pytest.fixture
def shell(tmp_path):
    client = Client("shell", tmp_path, {"PATH": "/usr/bin:/bin", "GREETING": "hello"})
    yield client
    client.close()


@pytest.fixture
def files(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("outside")
    client = Client("files", root)
    yield client
    client.close()


# ---------------------------------------------------------------------------
# The protocol
# ---------------------------------------------------------------------------


def test_initialize_ping_and_unknown_methods(shell):
    assert shell.initialized["protocolVersion"] == "2025-06-18"
    assert shell.initialized["serverInfo"]["name"] == "atp-shell"
    assert "tools" in shell.initialized["capabilities"]
    assert shell.request("ping", {})[1]["result"] == {}
    assert shell.request("resources/list", {})[1]["error"]["code"] == -32601
    # Lines that are not JSON-RPC are answered, not fatal.
    assert shell.process.stdin is not None
    shell.process.stdin.write(b"not json\n")
    shell.process.stdin.flush()
    assert json.loads(shell.process.stdout.readline())["error"]["code"] == -32700
    assert shell.request("ping", {})[1]["result"] == {}


def test_an_older_protocol_version_is_accepted_and_an_unknown_one_answered_with_ours(tmp_path):
    client = Client("files", tmp_path)
    assert (
        client.request("initialize", {"protocolVersion": "2024-11-05"})[1]["result"][
            "protocolVersion"
        ]
        == "2024-11-05"
    )
    assert (
        client.request("initialize", {"protocolVersion": "1999-01-01"})[1]["result"][
            "protocolVersion"
        ]
        == "2025-06-18"
    )
    assert client.close() == 0  # it ends when its input ends


def test_the_shell_lists_its_tools_with_exact_schemas(shell):
    tools = shell.request("tools/list", {})[1]["result"]["tools"]
    assert [t["name"] for t in tools] == ["run", "start", "read_output", "stop"]
    by_name = {t["name"]: t for t in tools}
    assert by_name["run"]["inputSchema"] == shell_server.RUN_INPUT
    assert by_name["run"]["inputSchema"]["required"] == ["command"]
    assert set(by_name["run"]["inputSchema"]["properties"]) == {"command", "timeout"}
    assert by_name["run"]["outputSchema"] == shell_server.RUN_OUTPUT
    assert by_name["read_output"]["inputSchema"]["required"] == ["job_id"]
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools)
    assert all(t["description"] for t in tools)


def test_the_files_server_lists_its_tools_with_exact_schemas(files):
    tools = files.request("tools/list", {})[1]["result"]["tools"]
    assert [t["name"] for t in tools] == ["read", "write", "list", "stat"]
    by_name = {t["name"]: t for t in tools}
    assert by_name["read"]["inputSchema"] == files_server.READ_INPUT
    assert by_name["write"]["inputSchema"]["required"] == ["path", "content"]
    assert by_name["list"]["inputSchema"].get("required") is None
    assert by_name["stat"]["outputSchema"] == files_server.STAT_OUTPUT


@pytest.mark.parametrize(
    "arguments, message",
    [
        ({}, "missing argument 'command'"),
        ({"command": 3}, "must be string"),
        ({"command": "ls", "cwd": "/"}, "unknown argument 'cwd'"),
        ({"command": "ls", "timeout": "1"}, "must be number"),
        ({"command": "ls", "timeout": True}, "must be number"),
        ({"command": "ls", "timeout": -1}, "at least 0"),
    ],
)
def test_arguments_that_do_not_conform_are_invalid_params(shell, arguments, message):
    _, response = shell.call("run", arguments)
    assert response["error"]["code"] == -32602
    assert message in response["error"]["message"]


def test_an_unknown_tool_is_invalid_params(shell):
    assert shell.call("nope")[1]["error"]["code"] == -32602


def test_validate_checks_enums_and_non_objects():
    with pytest.raises(InvalidArgumentsError, match="one of"):
        validate(files_server.READ_INPUT, {"path": "a", "encoding": "latin-1"})
    with pytest.raises(InvalidArgumentsError, match="object"):
        validate(files_server.READ_INPUT, ["a"])
    validate(files_server.READ_INPUT, {"path": "a", "encoding": "base64", "max_bytes": 3})


# ---------------------------------------------------------------------------
# Shell
# ---------------------------------------------------------------------------


def test_run_returns_output_and_exit_code(shell, tmp_path):
    (tmp_path / "here.txt").write_text("x")
    result = shell.value("run", {"command": "ls; echo oops >&2; exit 3"})
    assert result == {
        "stdout": "here.txt\n",
        "stderr": "oops\n",
        "exit_code": 3,
        "timed_out": False,
        "truncated": False,
    }


def test_run_has_only_the_servers_environment(shell):
    result = shell.value("run", {"command": "echo $GREETING; env"})
    lines = result["stdout"].splitlines()
    assert lines[0] == "hello"
    names = {line.split("=", 1)[0] for line in lines[1:]}
    assert {"GREETING", "PATH"} <= names
    assert "HOME" not in names and "ATP_API_KEY" not in names


def test_run_streams_lines_as_progress_with_a_token(shell):
    command = "echo one; echo two >&2; sleep 0.2; echo three"
    notifications, response = shell.call("run", {"command": command}, token="tok")
    assert [n["method"] for n in notifications] == ["notifications/progress"] * 3
    assert all(n["params"]["progressToken"] == "tok" for n in notifications)
    assert [n["params"]["progress"] for n in notifications] == [1, 2, 3]
    messages = [n["params"]["message"] for n in notifications]
    assert sorted(messages[:2]) == ["[stderr] two", "one"] and messages[2] == "three"
    assert response["result"]["structuredContent"]["stdout"] == "one\nthree\n"
    # Without a token nothing is sent before the result.
    assert shell.call("run", {"command": command})[0] == []


def test_run_ends_a_command_at_its_timeout_with_what_it_wrote(shell):
    started = time.monotonic()
    _, response = shell.call(
        "run", {"command": "echo before; sleep 30 & echo $!; wait", "timeout": 0.5}
    )
    assert time.monotonic() - started < 5
    result = response["result"]
    assert result["isError"] is True
    value = result["structuredContent"]
    assert value["timed_out"] is True and value["exit_code"] is None
    before, child = value["stdout"].split()
    assert before == "before"
    # The command's own child is ended with it.
    until = time.monotonic() + 3
    while alive(int(child)) and time.monotonic() < until:
        time.sleep(0.02)
    assert not alive(int(child))


def test_run_does_not_wait_for_a_background_process(shell):
    started = time.monotonic()
    result = shell.value("run", {"command": "sleep 30 & echo $!"})
    assert time.monotonic() - started < 3
    assert result["exit_code"] == 0
    pid = int(result["stdout"])
    assert alive(pid)
    # It lives in the server's process group, which the Construct ends with the Task.
    assert os.getpgid(pid) == os.getpgid(shell.process.pid)
    os.kill(pid, 9)


def test_run_reports_a_truncated_output(shell):
    command = "i=0; while [ $i -lt 1200 ]; do printf '%01000d\\n' 0; i=$((i+1)); done"
    result = shell.value("run", {"command": command})
    assert result["truncated"] is True
    assert len(result["stdout"]) == 1024 * 1024


def test_a_job_is_started_read_and_stopped(shell):
    job = shell.value("start", {"command": "echo first; sleep 0.3; echo second; sleep 30"})
    assert job == {"job_id": "job-1"}
    read = shell.value("read_output", {"job_id": "job-1", "wait": 5})
    assert read["output"].startswith("first\n") and read["running"] is True
    assert read["exit_code"] is None
    output = read["output"]
    until = time.monotonic() + 5
    while "second" not in output and time.monotonic() < until:
        output += shell.value("read_output", {"job_id": "job-1", "wait": 1})["output"]
    assert output == "first\nsecond\n"
    assert shell.value("read_output", {"job_id": "job-1"})["output"] == ""  # read once
    stopped = shell.value("stop", {"job_id": "job-1"})
    assert stopped == {"job_id": "job-1", "output": "", "exit_code": -15}
    assert "no job 'job-1'" in shell.error("read_output", {"job_id": "job-1"})


def test_a_job_that_finished_reports_its_exit_code(shell):
    shell.value("start", {"command": "echo done; exit 4"})
    read = shell.value("read_output", {"job_id": "job-1", "wait": 5})
    until = time.monotonic() + 5
    while read["running"] and time.monotonic() < until:
        more = shell.value("read_output", {"job_id": "job-1", "wait": 0.1})
        read = {**more, "output": read["output"] + more["output"]}
    assert read["output"] == "done\n" and read["exit_code"] == 4 and read["running"] is False
    assert shell.value("stop", {"job_id": "job-1"})["exit_code"] == 4


def test_jobs_die_with_the_server(tmp_path):
    client = Client("shell", tmp_path, {"PATH": "/usr/bin:/bin"})
    client.value("start", {"command": "echo $$; exec sleep 300"})
    pid = int(client.value("read_output", {"job_id": "job-1", "wait": 5})["output"])
    assert alive(pid)

    assert client.close() == 0  # its input ended: it stops its jobs and exits

    until = time.monotonic() + 5
    while alive(pid) and time.monotonic() < until:
        time.sleep(0.02)
    assert not alive(pid)


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def test_write_read_list_and_stat(files, tmp_path):
    root = tmp_path / "root"
    written = files.value("write", {"path": "notes/a.txt", "content": "héllo", "create_dirs": True})
    assert written == {"path": "notes/a.txt", "bytes_written": 6}
    assert (root / "notes" / "a.txt").read_text() == "héllo"
    files.value("write", {"path": "notes/a.txt", "content": " there", "append": True})

    read = files.value("read", {"path": "notes/a.txt"})
    assert read == {
        "path": "notes/a.txt",
        "content": "héllo there",
        "encoding": "utf-8",
        "size": 12,
        "truncated": False,
    }
    listed = files.value("list", {})
    assert listed == {
        "path": ".",
        "entries": [{"name": "notes", "type": "directory", "size": listed["entries"][0]["size"]}],
    }
    assert files.value("list", {"path": "notes"})["entries"] == [
        {"name": "a.txt", "type": "file", "size": 12}
    ]
    stat = files.value("stat", {"path": "notes/a.txt"})
    assert stat["type"] == "file" and stat["size"] == 12 and stat["path"] == "notes/a.txt"
    assert stat["mode"].startswith("0o") and abs(stat["modified"] - time.time()) < 60
    assert files.value("stat", {"path": "."})["type"] == "directory"


def test_binary_content_and_truncation(files, tmp_path):
    data = bytes(range(256))
    files.value(
        "write", {"path": "b.bin", "content": base64.b64encode(data).decode(), "encoding": "base64"}
    )
    assert (tmp_path / "root" / "b.bin").read_bytes() == data
    read = files.value("read", {"path": "b.bin", "encoding": "base64"})
    assert base64.b64decode(read["content"]) == data
    assert "not UTF-8" in files.error("read", {"path": "b.bin"})
    assert "not base64" in files.error(
        "write", {"path": "c", "content": "!!", "encoding": "base64"}
    )
    part = files.value("read", {"path": "b.bin", "encoding": "base64", "max_bytes": 10})
    assert base64.b64decode(part["content"]) == data[:10]
    assert part["truncated"] is True and part["size"] == 256


def test_errors_are_tool_errors(files):
    assert "No such file" in files.error("read", {"path": "missing.txt"})
    assert "No such file" in files.error("stat", {"path": "missing.txt"})
    assert "no such folder" in files.error("write", {"path": "a/b/c.txt", "content": "x"})
    assert "not a file" in files.error("read", {"path": "."})
    assert "not a file" in files.error("write", {"path": ".", "content": "x"})


@pytest.mark.parametrize(
    "path",
    ["../outside.txt", "a/../../outside.txt", "link-to-file", "link-to-dir/outside.txt", "ABS"],
)
def test_paths_that_escape_the_working_folder_are_refused(files, tmp_path, path):
    root = tmp_path / "root"
    (root / "a").mkdir()
    os.symlink(tmp_path / "outside.txt", root / "link-to-file")
    os.symlink(tmp_path, root / "link-to-dir")
    if path == "ABS":
        path = str(tmp_path / "outside.txt")

    for name, arguments in (
        ("read", {"path": path}),
        ("stat", {"path": path}),
        ("write", {"path": path, "content": "changed"}),
        ("write", {"path": path, "content": "changed", "append": True}),
    ):
        assert "outside the working folder" in files.error(name, arguments), (name, path)
    assert (tmp_path / "outside.txt").read_text() == "outside"


def test_listing_and_creating_outside_are_refused(files, tmp_path):
    root = tmp_path / "root"
    os.symlink(tmp_path, root / "up")
    for path in ("..", "/", "up", str(tmp_path)):
        assert "outside the working folder" in files.error("list", {"path": path})
    refused = files.error("write", {"path": "up/new/x.txt", "content": "x", "create_dirs": True})
    assert "outside the working folder" in refused
    assert not (tmp_path / "new").exists()
    assert "outside" in files.error("write", {"path": "../new.txt", "content": "x"})
    assert not (tmp_path / "new.txt").exists()


def test_links_that_stay_inside_work_and_are_listed_as_links(files, tmp_path):
    root = tmp_path / "root"
    (root / "real.txt").write_text("inside")
    os.symlink(root / "real.txt", root / "alias")
    os.symlink(tmp_path / "outside.txt", root / "escape")
    assert files.value("read", {"path": "alias"})["content"] == "inside"
    assert files.value("read", {"path": "alias"})["path"] == "real.txt"
    types = {e["name"]: e["type"] for e in files.value("list", {})["entries"]}
    assert types == {"alias": "symlink", "escape": "symlink", "real.txt": "file"}
    # An absolute path inside the working folder is accepted.
    assert files.value("read", {"path": str(root / "real.txt")})["content"] == "inside"


def test_the_last_part_is_opened_without_following_a_link(tmp_path):
    # The check resolved the path; a link put there afterward is not followed.
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("outside")
    served = files_server.Files(str(root))
    os.symlink(tmp_path / "outside.txt", root / "swapped")
    with pytest.raises(files_server.ToolError):
        served._open(str(root / "swapped"), os.O_RDONLY)
