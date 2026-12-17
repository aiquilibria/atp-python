"""
The shell: a local MCP server that runs commands in its working folder.

Run as ``python -m atp.construct.servers.shell`` in the folder commands should run
in; a Construct starts it as a local server (``atp.construct.stdio``), one process
per Task, with only the environment variables its principal listed. Commands run
with ``/bin/sh -c``, with the server's environment and no standard input. Tools:

===============  ==============================================================
``run``          ``{command, timeout?}``: run ``command`` and wait for it, at
                 most ``timeout`` seconds (default 60). Each line of output is
                 sent as it is written, in a ``notifications/progress`` whose
                 ``message`` is the line (``[stderr] `` before a line of standard
                 error), when the caller gave a progress token. Result:
                 ``{stdout, stderr, exit_code, timed_out, truncated}``. A command
                 that exits with a status other than 0 is a result, not an error;
                 one that is ended at its timeout is an error (``isError``) and
                 carries what it wrote.
``start``        ``{command}``: start a long job and return at once:
                 ``{job_id}``.
``read_output``  ``{job_id, wait?}``: what the job wrote since the last read
                 (standard output and error together), waiting up to ``wait``
                 seconds (default 0) for more: ``{job_id, output, running,
                 exit_code, truncated}``.
``stop``         ``{job_id}``: end the job (if it still runs) and forget it:
                 ``{job_id, output, exit_code}``.
===============  ==============================================================

``stdout``, ``stderr``, and a job's unread ``output`` are each kept up to 1 MiB;
beyond that the oldest is dropped and ``truncated`` is true. Jobs live in this
process: they end when it ends, which is when the Construct's Task closes, and they
are gone after a restart (the Construct's record of the next call says so).

Every command stays in the server's process group, which the Construct ends as a
whole when the Task closes. Ending one command (a timeout, ``stop``) ends it and the
processes it started, as far as ``ps`` shows them.
"""

import contextlib
import os
import queue
import signal
import subprocess
import threading
import time
from typing import Any

from atp.construct.servers.base import Call, Server, Tool, ToolError, structured

SHELL = "/bin/sh"
DEFAULT_TIMEOUT = 60.0
MAX_OUTPUT = 1024 * 1024
MAX_JOBS = 32
DRAIN_SECONDS = 0.2  # how long output is read after a command exits

RUN_INPUT = {
    "type": "object",
    "properties": {
        "command": {"type": "string", "description": "The command line, run with /bin/sh -c"},
        "timeout": {
            "type": "number",
            "minimum": 0,
            "description": "Seconds to wait before the command is ended (default 60)",
        },
    },
    "required": ["command"],
    "additionalProperties": False,
}
RUN_OUTPUT = {
    "type": "object",
    "properties": {
        "stdout": {"type": "string"},
        "stderr": {"type": "string"},
        "exit_code": {"type": ["integer", "null"]},
        "timed_out": {"type": "boolean"},
        "truncated": {"type": "boolean"},
    },
    "required": ["stdout", "stderr", "exit_code", "timed_out", "truncated"],
}
START_INPUT = {
    "type": "object",
    "properties": {
        "command": {"type": "string", "description": "The command line, run with /bin/sh -c"}
    },
    "required": ["command"],
    "additionalProperties": False,
}
START_OUTPUT = {
    "type": "object",
    "properties": {"job_id": {"type": "string"}},
    "required": ["job_id"],
}
READ_INPUT = {
    "type": "object",
    "properties": {
        "job_id": {"type": "string"},
        "wait": {
            "type": "number",
            "minimum": 0,
            "description": "Seconds to wait for new output (default 0)",
        },
    },
    "required": ["job_id"],
    "additionalProperties": False,
}
READ_OUTPUT = {
    "type": "object",
    "properties": {
        "job_id": {"type": "string"},
        "output": {"type": "string"},
        "running": {"type": "boolean"},
        "exit_code": {"type": ["integer", "null"]},
        "truncated": {"type": "boolean"},
    },
    "required": ["job_id", "output", "running", "exit_code", "truncated"],
}
STOP_INPUT = {
    "type": "object",
    "properties": {"job_id": {"type": "string"}},
    "required": ["job_id"],
    "additionalProperties": False,
}
STOP_OUTPUT = {
    "type": "object",
    "properties": {
        "job_id": {"type": "string"},
        "output": {"type": "string"},
        "exit_code": {"type": ["integer", "null"]},
    },
    "required": ["job_id", "output", "exit_code"],
}


def _descendants(pid: int) -> list[int]:
    """The processes ``pid`` started, and theirs, as ``ps`` shows them (none without it)."""
    ps = next((p for p in ("/bin/ps", "/usr/bin/ps") if os.path.exists(p)), None)
    if ps is None:
        return []
    try:
        listing = subprocess.run(
            [ps, "-A", "-o", "pid=,ppid="], capture_output=True, text=True, timeout=5
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    children: dict[int, list[int]] = {}
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].isdigit() and fields[1].isdigit():
            children.setdefault(int(fields[1]), []).append(int(fields[0]))
    found: list[int] = []
    pending = [pid]
    while pending:
        for child in children.get(pending.pop(), []):
            if child not in found:
                found.append(child)
                pending.append(child)
    return found


def end_tree(process: "subprocess.Popen[bytes]", grace: float = 1.0) -> None:
    """End ``process`` and its descendants: ``SIGTERM``, then ``SIGKILL`` after ``grace``."""
    pids = [process.pid, *_descendants(process.pid)]
    for pid in pids:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGTERM)
    try:
        process.wait(grace)
    except subprocess.TimeoutExpired:
        pass
    for pid in pids:
        if pid == process.pid and process.poll() is not None:
            continue  # reaped: its pid may be another process's by now
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(5)


def _spawn(command: str, *, merge: bool) -> "subprocess.Popen[bytes]":
    try:
        return subprocess.Popen(
            [SHELL, "-c", command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge else subprocess.PIPE,
        )
    except OSError as e:
        raise ToolError(f"the command could not be started: {e}") from e


class Buffer:
    """Text kept up to ``MAX_OUTPUT`` bytes: beyond it the oldest is dropped."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def add(self, chunk: bytes) -> None:
        self.data += chunk
        if len(self.data) > MAX_OUTPUT:
            del self.data[: len(self.data) - MAX_OUTPUT]
            self.truncated = True

    def take(self) -> str:
        text = self.data.decode("utf-8", "replace")
        self.data = bytearray()
        return text


def _text(line: bytes) -> str:
    return line.decode("utf-8", "replace").rstrip("\r\n")


def run(call: Call) -> dict[str, Any]:
    timeout = float(call.arguments.get("timeout", DEFAULT_TIMEOUT))
    process = _spawn(call.arguments["command"], merge=False)
    lines: queue.Queue[tuple[str, bytes | None]] = queue.Queue()

    def read(name: str, pipe: Any) -> None:
        with contextlib.suppress(OSError, ValueError):
            for line in pipe:
                lines.put((name, line))
        lines.put((name, None))

    for name, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
        threading.Thread(target=read, args=(name, pipe), daemon=True).start()
    buffers = {"stdout": Buffer(), "stderr": Buffer()}
    open_pipes = 2
    until = time.monotonic() + timeout
    exited_at: float | None = None
    timed_out = False
    while open_pipes:
        now = time.monotonic()
        if exited_at is None and process.poll() is not None:
            exited_at = now
        if exited_at is not None:
            # A background process may hold the output open: stop reading soon after.
            limit = exited_at + DRAIN_SECONDS
        else:
            limit = min(until, now + 0.05)
        if exited_at is None and now >= until:
            timed_out = True
            end_tree(process)
            exited_at = time.monotonic()
            continue
        if exited_at is not None and now >= limit:
            break
        try:
            name, line = lines.get(timeout=max(0.0, limit - now))
        except queue.Empty:
            continue
        if line is None:
            open_pipes -= 1
            continue
        buffers[name].add(line)
        call.progress(_text(line) if name == "stdout" else "[stderr] " + _text(line))
    if process.poll() is None and not timed_out:
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(max(0.0, until - time.monotonic()))
        if process.poll() is None:
            timed_out = True
            end_tree(process)
    truncated = buffers["stdout"].truncated or buffers["stderr"].truncated
    result = {
        "stdout": buffers["stdout"].take(),
        "stderr": buffers["stderr"].take(),
        "exit_code": None if timed_out else process.returncode,
        "timed_out": timed_out,
        "truncated": truncated,
    }
    return structured(result, is_error=timed_out)


class Job:
    """A command started with ``start``: its process and the output not yet read."""

    def __init__(self, job_id: str, command: str):
        self.job_id = job_id
        self.process = _spawn(command, merge=True)
        self.buffer = Buffer()
        self.changed = threading.Condition()
        self.reading = True
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        pipe = self.process.stdout
        assert pipe is not None
        with contextlib.suppress(OSError, ValueError):
            while chunk := pipe.read1(65536):  # type: ignore[attr-defined]
                with self.changed:
                    self.buffer.add(chunk)
                    self.changed.notify_all()
        with self.changed:
            self.reading = False
            self.changed.notify_all()

    def read(self, wait: float = 0.0) -> dict[str, Any]:
        with self.changed:
            if wait > 0 and not self.buffer.data and self.process.poll() is None:
                self.changed.wait_for(
                    lambda: bool(self.buffer.data) or self.process.poll() is not None, wait
                )
            if self.process.poll() is not None and self.reading:
                self.changed.wait_for(lambda: not self.reading, DRAIN_SECONDS)
            truncated, self.buffer.truncated = self.buffer.truncated, False
            code = self.process.poll()
            return {
                "job_id": self.job_id,
                "output": self.buffer.take(),
                "running": code is None,
                "exit_code": code,
                "truncated": truncated,
            }


class Shell:
    """The jobs of one shell server."""

    def __init__(self) -> None:
        self.jobs: dict[str, Job] = {}
        self.count = 0

    def _job(self, call: Call) -> Job:
        job = self.jobs.get(call.arguments["job_id"])
        if job is None:
            raise ToolError(f"no job {call.arguments['job_id']!r} (jobs end with the session)")
        return job

    def start(self, call: Call) -> dict[str, Any]:
        if len(self.jobs) >= MAX_JOBS:
            raise ToolError(f"{MAX_JOBS} jobs are held: stop one first")
        self.count += 1
        job_id = f"job-{self.count}"
        self.jobs[job_id] = Job(job_id, call.arguments["command"])
        return structured({"job_id": job_id})

    def read_output(self, call: Call) -> dict[str, Any]:
        return structured(self._job(call).read(float(call.arguments.get("wait", 0))))

    def stop(self, call: Call) -> dict[str, Any]:
        job = self._job(call)
        if job.process.poll() is None:
            end_tree(job.process)
        read = job.read()
        del self.jobs[job.job_id]
        return structured(
            {"job_id": job.job_id, "output": read["output"], "exit_code": job.process.poll()}
        )

    def stop_all(self) -> None:
        jobs, self.jobs = list(self.jobs.values()), {}
        for job in jobs:
            if job.process.poll() is None:
                end_tree(job.process, grace=0.2)


def server() -> Server:
    shell = Shell()
    return Server(
        "atp-shell",
        "0.3",
        [
            Tool(
                "run",
                "Run a command in the working folder and wait for it. Returns its standard "
                "output, standard error, and exit code.",
                RUN_INPUT,
                run,
                RUN_OUTPUT,
            ),
            Tool(
                "start",
                "Start a long-running command in the working folder and return at once with "
                "a job id; read what it writes with read_output and end it with stop.",
                START_INPUT,
                shell.start,
                START_OUTPUT,
            ),
            Tool(
                "read_output",
                "Read what a started job has written since the last read, and whether it "
                "still runs.",
                READ_INPUT,
                shell.read_output,
                READ_OUTPUT,
            ),
            Tool(
                "stop",
                "End a started job and return the rest of its output and its exit code.",
                STOP_INPUT,
                shell.stop,
                STOP_OUTPUT,
            ),
        ],
        on_exit=shell.stop_all,
    )


if __name__ == "__main__":
    server().run()
