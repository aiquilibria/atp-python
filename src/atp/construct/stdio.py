"""
Local servers over stdio, one process per Task — spec v0.3 §4.3, §7.8

A local server is an MCP server the Construct starts as a child process and speaks to
over the child's standard input and output (MCP stdio transport: one JSON-RPC message
per line). It has no network port: the Construct is its only client. ``StdioServer``
is the forwarder of such a route (``routes_from_config``, kind ``stdio``); it serves
the whole server, as ``McpProxy`` without ``tool`` does: the tools the process lists,
under their exact names.

**One process per Task.** The first call or listing of the route within a Task ``R``
starts one process for ``(R, route)``:

- in its own session and process group (``setsid``), so that it and everything it
  started can be ended together;
- in the configured folder ``cwd`` (``~`` expanded; it must exist);
- with **only** the configured environment variables. Nothing is inherited from the
  Construct's environment, which holds its signing-key settings, the Exchange API
  key, and the credentials of proxied services (``ATP_SECRET_*``). Not even ``PATH``
  is passed on: list it in ``env`` if the server needs one. ``command`` is an
  absolute path, or a name looked up on the configured ``PATH`` (else the system
  default, ``os.defpath``).

The Construct sends ``initialize`` and ``notifications/initialized``, lists tools with
``tools/list`` (every page), and forwards calls as ``tools/call``. Calls to one process
are serialized. While a call is in flight, every message the process sends is handled
as a streamed upstream response is (§7.8, ``atp.construct.forward.mcp_received``):
recorded in the call Task's ``outcome.stream``; a notification forwarded to a caller that
accepts a stream, stored first (progress only with the caller's progress token); a
request from the server refused with JSON-RPC ``-32601`` and recorded with the
refusal. What the process writes to its standard error goes to the Construct's log
(logger ``atp.construct.stdio``), never to a record or a caller.

**End.** When ``R`` closes (``close_task``, its deadline, or the Construct's shutdown)
the process group is sent ``SIGTERM`` and, if any of it is still running after
``Settings.local_server_grace_seconds`` (default 5), ``SIGKILL``. Background processes
a tool started die with it, unless they left the process group themselves (a process
that calls ``setsid`` is out of the Construct's reach: run a local server only with
tools you would run yourself). When the interpreter exits without a shutdown, every
group still held is sent ``SIGKILL`` (``atexit``). A Construct that is itself killed
outright cannot end its servers: one then ends when it notices its input has closed.

**Restarts.** A process that exits during a call, stays silent longer than ``timeout``
seconds, or whose call is interrupted (the caller went away, §7.8) is ended as above,
and the Task recorded for the call in flight has an error outcome (``outcome.error.code``
``"server_exited"`` or ``"server_timeout"``; ``"stream_interrupted"`` when messages of
its stream had been received). The next call within the Task starts a fresh process,
and the outcome of the Task recorded for it carries the member ``session``::

    "session": {
      "restarted": true,
      "start": 2,                       # this is the 2nd process of (R, route)
      "previous": {
        "reason": "exited",             # exited | timed_out | interrupted |
                                        # protocol_error | failed_to_start
        "exit_code": 1,                 # null when ended by a signal or not known
        "signal": null,                 # the signal number that ended it, else null
        "during": "<task_id>"           # the call's Task in flight when it ended, else null
      }
    }

``outcome.session`` is present only on the Task of that first call after a restart (§5.1 lets a
system add members to ``outcome``); state a server kept in memory (the shell's jobs)
is gone, which is why the record says so.

**Limit.** At most ``Settings.max_local_servers`` (default 8) processes are held at
once, over all open Tasks; a call or listing that would need one more is refused
(``LocalServerLimitError``, JSON-RPC ``-32603``, HTTP 503) and no Task is recorded for
it.

Local servers need a process on the principal's computer: the hosted runtime
(``atp.construct.aws``) refuses ``stdio`` routes.
"""

import asyncio
import atexit
import contextlib
import json
import logging
import os
import shutil
import signal
import sys
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from atp.construct.forward import (
    MAX_LIST_PAGES,
    ForwardContext,
    Forwarded,
    mcp_call_request,
    mcp_forwarded,
    mcp_received,
)
from atp.construct.streams import STREAM_INTERRUPTED, refusal
from atp.core.exceptions import ATPError

if TYPE_CHECKING:
    from atp.construct.runtime import Construct

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-06-18"
LINE_LIMIT = 32 * 1024 * 1024  # the longest message (one line) read from a server
LOCAL_SERVERS = {
    "shell": "atp.construct.servers.shell",
    "files": "atp.construct.servers.files",
}

EXITED = "exited"
TIMED_OUT = "timed_out"
INTERRUPTED = "interrupted"
PROTOCOL_ERROR = "protocol_error"
FAILED_TO_START = "failed_to_start"


class LocalServerError(ATPError):
    """A local server failed a request; ``code`` is the call Task's ``outcome.error.code``."""

    code = "server_exited"


class LocalServerTimeoutError(LocalServerError):
    """The server stayed silent longer than the route's ``timeout``."""

    code = "server_timeout"


class LocalServerUnavailableError(LocalServerError):
    """The server could not be started, or the Task has closed."""

    code = "server_unavailable"


class LocalServerLimit(ATPError):  # noqa: N818 - the runtime raises it as a ServeError
    """Starting another local server would exceed ``Settings.max_local_servers``."""


@dataclass(frozen=True)
class StdioServer:
    """
    A local MCP server over stdio (see the module docstring): the program
    ``command`` with ``args``, started in ``cwd`` with exactly the environment
    ``env``; ``timeout`` is the longest it may stay silent while a request
    (``initialize``, a listing, a call) is in flight.
    """

    command: str
    cwd: str
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    timeout: float = 30.0

    per_task = True  # its tools are listed from the process of the caller's Task

    def __post_init__(self) -> None:
        if not isinstance(self.command, str) or not self.command:
            raise ValueError("a stdio server names its command")
        if not isinstance(self.cwd, str) or not self.cwd:
            raise ValueError("a stdio server names the folder it starts in (cwd)")
        args = self.args
        if isinstance(args, str) or not all(isinstance(a, str) for a in args):
            raise ValueError("a stdio server's args are a list of strings")
        object.__setattr__(self, "args", tuple(args))
        env = self.env
        if not isinstance(env, dict) or not all(
            isinstance(k, str) and k and "=" not in k and isinstance(v, str) for k, v in env.items()
        ):
            raise ValueError("a stdio server's env maps variable names to string values")
        object.__setattr__(self, "env", dict(env))
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, int | float):
            raise ValueError("a stdio server's timeout is a number of seconds")
        if self.timeout <= 0:
            raise ValueError("a stdio server's timeout is a positive number of seconds")

    @classmethod
    def local(
        cls, name: str, *, cwd: str, env: dict[str, str] | None = None, timeout: float = 30.0
    ) -> StdioServer:
        """
        A built-in local server (``shell`` or ``files``), run with the Python
        interpreter that runs the Construct, in isolated mode (``-I``: the working
        folder and ``PYTHON*`` variables cannot change what it imports).
        """
        if name not in LOCAL_SERVERS:
            raise ValueError(f"a built-in local server is one of {', '.join(LOCAL_SERVERS)}")
        return cls(sys.executable, cwd, ("-I", "-m", LOCAL_SERVERS[name]), env or {}, timeout)

    def single_tool(self, cmd: str) -> str | None:
        return None

    def folder(self) -> Path:
        """The folder the process starts in; it must exist."""
        path = Path(self.cwd).expanduser()
        if not path.is_dir():
            raise LocalServerUnavailableError(f"the folder {str(path)!r} does not exist")
        return path

    def executable(self) -> str:
        """The program to run: a path, or a name found on the configured ``PATH``."""
        command = os.path.expanduser(self.command)
        if os.sep in command:
            return command
        found = shutil.which(command, path=self.env.get("PATH", os.defpath))
        if found is None:
            raise LocalServerUnavailableError(
                f"{self.command!r} is not on the server's PATH (the Construct's is not passed on)"
            )
        return found

    async def list_tools_in(
        self, construct: Construct, task_id: str, cmd: str
    ) -> list[dict[str, Any]]:
        """The tools the process of ``(task_id, cmd)`` lists (started if need be)."""
        session = construct.local_session(task_id, cmd)
        if session is None:
            return []
        return await session.list_tools()

    async def forward(self, ctx: ForwardContext) -> Forwarded:
        session = ctx.construct.local_servers.get(ctx.root_task_id or "", ctx.cmd)
        if session is None:
            error = {"code": LocalServerUnavailableError.code, "message": "the Task has closed"}
            return Forwarded(None, "error", error)
        try:
            body = await session.call(ctx)
        except LocalServerError as e:
            logger.warning(f"Local server {ctx.cmd} of Task {ctx.root_task_id}: {e}")
            # A stream that broke off is recorded with every message received (§7.8).
            code = STREAM_INTERRUPTED if ctx.recorder.received_any else e.code
            failed = Forwarded(None, "error", {"code": code, "message": str(e)})
            failed.session = session.take_note()
            return failed
        forwarded = mcp_forwarded(body)
        forwarded.session = session.take_note()
        return forwarded


def _alive(pgid: int) -> bool:
    """Whether any process of the group ``pgid`` is left."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # macOS: only processes that have exited are left
        return False
    return True


def _signal_group(pgid: int, signum: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signum)


async def end_group(process: asyncio.subprocess.Process, grace: float) -> None:
    """
    End the process group of ``process`` (its leader): ``SIGTERM``, then ``SIGKILL``
    if any of it is left after ``grace`` seconds.
    """
    pgid = process.pid
    if process.returncode is not None and not _alive(pgid):
        return  # nothing is left (and its id may be another group's by now)
    _signal_group(pgid, signal.SIGTERM)
    loop = asyncio.get_running_loop()
    until = loop.time() + grace
    pause = 0.01
    while process.returncode is None or _alive(pgid):
        if loop.time() >= until:
            _signal_group(pgid, signal.SIGKILL)
            break
        await asyncio.sleep(pause)
        pause = min(pause * 2, 0.1)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(process.wait(), 5.0)
    if process.stdin is not None:
        process.stdin.close()


class StdioSession:
    """The process of one ``(Task, route)`` and the MCP session with it."""

    def __init__(self, pool: LocalServers, task_id: str, cmd: str, server: StdioServer):
        self.pool = pool
        self.task_id = task_id
        self.cmd = cmd
        self.server = server
        self.process: asyncio.subprocess.Process | None = None
        self.starts = 0
        self.closed = False
        self._lock = asyncio.Lock()
        self._previous: dict[str, Any] | None = None
        self._note: dict[str, Any] | None = None
        self._requests = 0

    # -- the process -----------------------------------------------------

    def take_note(self) -> dict[str, Any] | None:
        """The ``outcome.session`` of the call just made, if its process is a restart."""
        note, self._note = self._note, None
        return note

    def _ended(self, reason: str, during: str | None = None) -> None:
        """Note how the process ended, and end what is left of its group."""
        process, self.process = self.process, None
        if process is None:
            return
        code = process.returncode
        self._previous = {
            "reason": reason,
            "exit_code": code if code is not None and code >= 0 else None,
            "signal": -code if code is not None and code < 0 else None,
            "during": during,
        }
        self.pool.end(process)

    async def _start(self) -> None:
        if self.closed:
            raise LocalServerUnavailableError("the Task has closed")
        server = self.server
        try:
            process = await asyncio.create_subprocess_exec(
                server.executable(),
                *server.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=server.folder(),
                env=dict(server.env),  # exactly these: nothing of the Construct's
                start_new_session=True,
                limit=LINE_LIMIT,
            )
        except OSError as e:
            self.starts += 1
            self._previous = {
                "reason": FAILED_TO_START,
                "exit_code": None,
                "signal": None,
                "during": None,
            }
            raise LocalServerUnavailableError(f"the server could not be started: {e}") from e
        self.process = process
        self.starts += 1
        self.pool.watch(self._log_stderr(process))
        if self.starts > 1:
            self._note = {"restarted": True, "start": self.starts, "previous": self._previous}
        logger.info(
            f"Local server {self.cmd} of Task {self.task_id}: started (pid {process.pid}, "
            f"start {self.starts})"
        )
        try:
            result = await self._request(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "atp-construct", "version": "0.3"},
                },
            )
            if not isinstance(result, dict):
                raise LocalServerUnavailableError("the server did not answer initialize")
            await self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except LocalServerError as e:
            self._ended(FAILED_TO_START)
            raise LocalServerUnavailableError(f"the server did not start: {e}") from e
        except asyncio.CancelledError:
            self._ended(INTERRUPTED)
            raise

    async def _ensure(self) -> None:
        """A running, initialized process (a fresh one if the last one ended)."""
        if self.closed:
            raise LocalServerUnavailableError("the Task has closed")
        if self.process is not None and self.process.returncode is not None:
            self._ended(EXITED)
        if self.process is None:
            await self._start()

    async def _log_stderr(self, process: asyncio.subprocess.Process) -> None:
        """The server's standard error, to the Construct's log and nowhere else."""
        assert process.stderr is not None
        while True:
            try:
                line = await process.stderr.readline()
            except ValueError:  # a line over the limit: its rest follows
                continue
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip()
            logger.info(f"[{self.cmd} {self.task_id} pid {process.pid}] {text}")

    # -- messages --------------------------------------------------------

    async def _write(self, message: dict[str, Any]) -> None:
        process = self.process
        if process is None or process.stdin is None:
            raise LocalServerError("the server is not running")
        try:
            process.stdin.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError, RuntimeError) as e:
            raise LocalServerError(await self._exit_message()) from e

    async def _read(self) -> str:
        """The next message (line) of the server, within ``timeout`` seconds."""
        process = self.process
        if process is None or process.stdout is None:
            raise LocalServerError("the server is not running")
        while True:
            try:
                line = await asyncio.wait_for(process.stdout.readline(), self.server.timeout)
            except TimeoutError:
                raise LocalServerTimeoutError(
                    f"the server sent nothing for {self.server.timeout:g} seconds"
                ) from None
            except ValueError as e:
                raise _ProtocolError(f"a message over {LINE_LIMIT} bytes") from e
            if not line:
                raise LocalServerError(await self._exit_message())
            text = line.decode("utf-8", "replace").strip()
            if text:
                return text

    async def _exit_message(self) -> str:
        process = self.process
        if self.closed:
            return "the Task closed during the call"
        if process is None:
            return "the server is not running"
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(process.wait(), 1.0)
        code = process.returncode
        if code is None:
            return "the server closed its output"
        if code < 0:
            return f"the server was ended by signal {-code}"
        return f"the server exited with status {code}"

    async def _request(self, method: str, params: dict[str, Any]) -> Any:
        """
        A request outside any use (``initialize``, ``tools/list``): its result.
        Messages the server sends meanwhile belong to no use and are not recorded;
        a request from the server is refused (-32601).
        """
        self._requests += 1
        request_id = f"atp-{self._requests}"
        await self._write({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        while True:
            text = await self._read()
            try:
                message = json.loads(text)
            except ValueError:
                continue
            if not isinstance(message, dict):
                continue
            if message.get("id") == request_id and ("result" in message or "error" in message):
                if "error" in message:
                    raise LocalServerError(f"{method}: {message['error']}")
                return message["result"]
            if isinstance(message.get("method"), str) and "id" in message:
                await self._write(refusal(message))

    async def list_tools(self) -> list[dict[str, Any]]:
        """The server's tools: every page of ``tools/list``."""
        async with self._lock:
            try:
                await self._ensure()
                tools: list[dict[str, Any]] = []
                cursor: str | None = None
                seen: set[str] = set()
                for _ in range(MAX_LIST_PAGES):
                    params = {"cursor": cursor} if cursor is not None else {}
                    result = await self._request("tools/list", params)
                    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                        raise ValueError(f"tools/list of {self.cmd}: not a tool listing")
                    tools.extend(t for t in result["tools"] if isinstance(t, dict))
                    cursor = result.get("nextCursor")
                    if not cursor:
                        return tools
                    if not isinstance(cursor, str) or cursor in seen:
                        raise ValueError(f"tools/list of {self.cmd}: a repeated cursor")
                    seen.add(cursor)
                raise ValueError(f"tools/list of {self.cmd}: more than {MAX_LIST_PAGES} pages")
            except LocalServerError as e:
                self._failed(e, None)
                raise
            except asyncio.CancelledError:
                self._ended(INTERRUPTED)
                raise

    def _failed(self, error: LocalServerError, during: str | None) -> None:
        if isinstance(error, LocalServerUnavailableError):
            return  # never started, or already noted
        if isinstance(error, LocalServerTimeoutError):
            self._ended(TIMED_OUT, during)
        elif isinstance(error, _ProtocolError):
            self._ended(PROTOCOL_ERROR, during)
        else:
            self._ended(EXITED, during)

    async def call(self, ctx: ForwardContext) -> Any:
        """
        Forward ``tools/call`` and return the server's response to it; the messages
        it sends first are recorded and forwarded (``mcp_received``). Calls wait
        their turn. A call that cannot complete ends the process (module docstring).

        Raises:
            LocalServerError: the process exited, stayed silent, or could not start.
        """
        use_id = ctx.use_task_id
        async with self._lock:
            try:
                await self._ensure()
                await self._write(mcp_call_request(ctx))
                while True:
                    text = await self._read()
                    try:
                        message: Any = json.loads(text)
                    except ValueError:
                        message = text
                    answer = await mcp_received(ctx, message, text, use_id, self._write)
                    if answer is not None:
                        return answer
            except LocalServerError as e:
                self._failed(e, use_id)
                raise
            except asyncio.CancelledError:
                # The caller went away or the stream's lease ended (§7.8): the call
                # cannot be taken back from the server, so its process is ended.
                self._ended(INTERRUPTED, use_id)
                raise

    def close(self) -> asyncio.Task[None] | None:
        """End the session for good (its Task closed); returns the ending, if any."""
        self.closed = True
        process, self.process = self.process, None
        return self.pool.end(process) if process is not None else None


class _ProtocolError(LocalServerError):
    """Output the Construct cannot read as MCP."""


class LocalServers:
    """
    The local server processes of a Construct, one per ``(Task, route)``, at most
    ``limit`` at a time; ``grace`` is the time between ``SIGTERM`` and ``SIGKILL``.
    """

    def __init__(self, *, limit: int = 8, grace: float = 5.0):
        self.limit = limit
        self.grace = grace
        self.sessions: dict[tuple[str, str], StdioSession] = {}
        self._timers: dict[str, asyncio.TimerHandle] = {}
        self._background: set[asyncio.Task[Any]] = set()
        self._ending: dict[int, asyncio.subprocess.Process] = {}
        _at_exit(self)

    @property
    def live(self) -> int:
        """How many processes are held (reserved or running)."""
        return len(self.sessions)

    def get(self, task_id: str, cmd: str) -> StdioSession | None:
        return self.sessions.get((task_id, cmd))

    def reserve(
        self, task_id: str, cmd: str, server: StdioServer, expires_in: float
    ) -> StdioSession:
        """
        The session of ``(task_id, cmd)``, reserved if new (its process starts with
        its first request); the Task's sessions end in ``expires_in`` seconds (its
        deadline) unless ``close_task`` ends them sooner.

        Raises:
            LocalServerLimit: ``limit`` processes are already held.
        """
        session = self.sessions.get((task_id, cmd))
        if session is not None:
            return session
        if len(self.sessions) >= self.limit:
            raise LocalServerLimit(
                f"this Construct already runs {self.limit} local servers (its limit); "
                "try again when a Task has closed"
            )
        session = StdioSession(self, task_id, cmd, server)
        self.sessions[(task_id, cmd)] = session
        if task_id not in self._timers:
            loop = asyncio.get_running_loop()
            self._timers[task_id] = loop.call_later(max(0.0, expires_in), self._expire, task_id)
        return session

    def _expire(self, task_id: str) -> None:
        self._timers.pop(task_id, None)
        self.watch(self.close_task(task_id))

    def watch(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.get_running_loop().create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task

    def end(self, process: asyncio.subprocess.Process) -> asyncio.Task[None]:
        """End a process group in the background (``end_group``)."""
        self._ending[process.pid] = process

        async def ending() -> None:
            try:
                await end_group(process, self.grace)
            finally:
                self._ending.pop(process.pid, None)

        return self.watch(ending())

    async def close_task(self, task_id: str) -> None:
        """End every process of ``task_id`` and wait until they are gone."""
        timer = self._timers.pop(task_id, None)
        if timer is not None:
            timer.cancel()
        keys = [key for key in self.sessions if key[0] == task_id]
        endings = [self.sessions.pop(key).close() for key in keys]
        waiting = [e for e in endings if e is not None]
        if waiting:
            await asyncio.gather(*waiting, return_exceptions=True)

    async def close(self) -> None:
        """End every process (the Construct is shutting down)."""
        for task_id in {key[0] for key in self.sessions}:
            await self.close_task(task_id)
        current = asyncio.current_task()
        pending = [t for t in self._background if t is not current and not t.done()]
        if pending:
            # Endings finish within the grace; a reader of standard error ends with the
            # process, unless something that left the group still holds it open.
            _, left = await asyncio.wait(pending, timeout=self.grace + 5.0)
            for task in left:
                task.cancel()

    def kill_all(self) -> None:
        """Kill every process group now (interpreter exit: no event loop to wait on)."""
        processes = [s.process for s in self.sessions.values() if s.process is not None]
        for process in [*processes, *self._ending.values()]:
            _signal_group(process.pid, signal.SIGKILL)


def _at_exit(pool: LocalServers) -> None:
    ref = weakref.ref(pool)

    def kill() -> None:
        live = ref()
        if live is not None:
            live.kill_all()

    atexit.register(kill)


__all__ = [
    "LOCAL_SERVERS",
    "LocalServerError",
    "LocalServerLimit",
    "LocalServerTimeoutError",
    "LocalServerUnavailableError",
    "LocalServers",
    "StdioServer",
    "StdioSession",
    "end_group",
]
