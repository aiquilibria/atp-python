"""
A small shell MCP server to attach to a Construct (the "shell recipe", README).

It runs commands in one fixed working folder, with a minimal environment, for callers
that present a bearer secret, over MCP Streamable HTTP in stateless mode (the official
MCP Python SDK, ``mcp`` 2.x, where ``FastMCP`` is named ``MCPServer``;
``streamable_http_app(stateless_http=True)``). A Construct attaches it as a whole
server (an ``mcp`` route with the secret), records every call as a use, and streams
the output to callers that accept a stream.

Tools:

=================  ==================================================================
``run``            run a short command and wait for it (``timeout`` seconds, at most
                   ``SHELL_MCP_MAX_TIMEOUT``); each output line is sent as it comes, as
                   a log message and a progress notification (forwarded with a
                   progress token), and returned with the exit code
``start``          start a longer command in the background; returns its ``job``
``read_output``    a job's output from line ``since``, whether it is still running, and
                   its exit code
``stop``           stop a job
=================  ==================================================================

``start``/``read_output``/``stop`` are for jobs longer than a stream may last (a
hosted Construct interrupts a stream after 870 seconds). Jobs live in this process:
they are shared by every caller and are not cleaned up when a Task closes.

Environment:

==========================  ==========================================================
``SHELL_MCP_SECRET``        required: callers send ``Authorization: Bearer <secret>``
``SHELL_MCP_DIR``           required: the working folder (created if absent); also
                            ``HOME`` for the commands
``SHELL_MCP_PORT``          port on 127.0.0.1 (default 8765)
``SHELL_MCP_ALLOWED_HOSTS`` extra ``Host`` values accepted (comma-separated), for
                            example the tunnel's hostname ``shell.example.com``
``SHELL_MCP_MAX_TIMEOUT``   the longest ``run`` (default 300 seconds)
``SHELL_MCP_PATH``          ``PATH`` for the commands (default ``/usr/bin:/bin``)
==========================  ==========================================================

Run it as a dedicated, unprivileged user (see the README for the whole recipe and its
caveats)::

    pip install 'atp-python[examples]' uvicorn
    SHELL_MCP_SECRET=… SHELL_MCP_DIR=/srv/shell-work python examples/shell_mcp_server.py
"""

import asyncio
import hmac
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings

MAX_OUTPUT_LINES = 10_000
LOCAL_HOSTS = ["127.0.0.1:*", "localhost:*", "[::1]:*"]


@dataclass
class Job:
    process: asyncio.subprocess.Process
    lines: list[str] = field(default_factory=list)
    reader: "asyncio.Task[None] | None" = None


@dataclass
class Shell:
    """Commands in one working folder, with a minimal environment."""

    folder: Path
    path: str = "/usr/bin:/bin"
    max_timeout: float = 300.0
    jobs: dict[str, Job] = field(default_factory=dict)

    def environment(self) -> dict[str, str]:
        return {"PATH": self.path, "HOME": str(self.folder), "LANG": "C.UTF-8"}

    async def spawn(self, command: str) -> asyncio.subprocess.Process:
        return await asyncio.create_subprocess_shell(
            command,
            cwd=self.folder,
            env=self.environment(),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )


def build(shell: Shell, secret: str, allowed_hosts: list[str] | None = None) -> Any:
    """The ASGI application: the MCP server behind the bearer-secret check."""
    if not secret:
        raise ValueError("a bearer secret is required")
    server = MCPServer("shell")

    @server.tool()
    async def run(command: str, ctx: Context, timeout: float = 30.0) -> dict[str, Any]:
        """Run a short shell command in the working folder; output lines stream as they come."""
        limit = max(0.1, min(float(timeout), shell.max_timeout))
        process = await shell.spawn(command)
        assert process.stdout is not None
        lines: list[str] = []

        async def read() -> None:
            assert process.stdout is not None
            async for raw in process.stdout:
                line = raw.decode("utf-8", "replace").rstrip("\n")
                if len(lines) < MAX_OUTPUT_LINES:
                    lines.append(line)
                await ctx.log("info", line, logger_name="shell")
                await ctx.report_progress(len(lines), message=line)
            await process.wait()

        timed_out = False
        try:
            await asyncio.wait_for(read(), limit)
        except TimeoutError:
            timed_out = True
            process.kill()
            await process.wait()
        return {"exit_code": process.returncode, "output": "\n".join(lines), "timed_out": timed_out}

    @server.tool()
    async def start(command: str) -> dict[str, Any]:
        """Start a longer command in the background; read it with read_output."""
        process = await shell.spawn(command)
        job = Job(process)

        async def read() -> None:
            assert process.stdout is not None
            async for raw in process.stdout:
                if len(job.lines) < MAX_OUTPUT_LINES:
                    job.lines.append(raw.decode("utf-8", "replace").rstrip("\n"))
            await process.wait()

        job.reader = asyncio.get_running_loop().create_task(read())
        job_id = uuid.uuid4().hex[:12]
        shell.jobs[job_id] = job
        return {"job": job_id}

    @server.tool()
    async def read_output(job: str, since: int = 0) -> dict[str, Any]:
        """A job's output from line `since`, whether it is running, and its exit code."""
        found = shell.jobs.get(job)
        if found is None:
            raise ValueError(f"no job {job!r}")
        running = found.reader is not None and not found.reader.done()
        start_at = max(0, int(since))
        return {
            "output": found.lines[start_at:],
            "next": len(found.lines),
            "running": running,
            "exit_code": None if running else found.process.returncode,
        }

    @server.tool()
    async def stop(job: str) -> dict[str, Any]:
        """Stop a job."""
        found = shell.jobs.get(job)
        if found is None:
            raise ValueError(f"no job {job!r}")
        if found.process.returncode is None:
            found.process.kill()
            await found.process.wait()
        return {"stopped": True, "exit_code": found.process.returncode}

    app = server.streamable_http_app(
        stateless_http=True,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[*LOCAL_HOSTS, *(allowed_hosts or [])],
            allowed_origins=[],
        ),
    )
    expected = f"Bearer {secret}".encode()

    async def guarded(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b""})
                return
        await app(scope, receive, send)

    return guarded


def from_env() -> Any:
    folder = Path(os.environ["SHELL_MCP_DIR"]).expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)
    shell = Shell(
        folder,
        path=os.environ.get("SHELL_MCP_PATH", "/usr/bin:/bin"),
        max_timeout=float(os.environ.get("SHELL_MCP_MAX_TIMEOUT", "300")),
    )
    hosts = [h.strip() for h in os.environ.get("SHELL_MCP_ALLOWED_HOSTS", "").split(",")]
    return build(shell, os.environ["SHELL_MCP_SECRET"], [h for h in hosts if h])


def main() -> None:
    import uvicorn

    port = int(os.environ.get("SHELL_MCP_PORT", "8765"))
    uvicorn.run(from_env(), host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
