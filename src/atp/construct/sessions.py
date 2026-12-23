"""
A Task kept open across several invocations of its agent — spec v0.3 §8.5 ("A Task kept
open", "Continuing an earlier Task", "Agents with token access"), §7.8

A Construct may keep its Task ``R`` open across the successive requests of one
conversation (a *session*). ``Sessions`` (``Construct.sessions``) opens ``R`` without
invoking the agent, runs each invocation (a *turn*) within it, and closes and commits ``R``:

========  ========================================================================
Open      ``open``: start ``R`` with the capability its principal sets for it (the
          ``Grant`` list) and, for a continuation, the earlier Task it continues
          (closed first if it is a session still open). Nothing is delegated and no
          call is served yet.
Turn      ``begin_turn`` then ``Turn.events``: sign fresh UCAN delegations rooted in
          ``R`` (or issue a fresh token), within ``R``'s capability and expiring with
          the invocation's deadline; invoke the agent with ``caller_task_id: R``;
          forward each message of its answer (stamped with ``atp/stream``, ``T`` is
          ``R``); report each use as it starts and once it is committed. When the
          answer is complete — or the turn is stopped, its deadline passes, the
          principal goes away, or the Construct restarts — no further call of the
          turn is served; the agent's outcome is verified against its commit (§8.2)
          with the stream checks of §7.8, and the omission check (§9.5) runs over the
          turn's uses.
Close     ``close`` (explicitly, or after ``idle_seconds`` without a turn under way):
          the omission check once more over every use, then ``R`` is committed with
          dependencies ``[R_prev?, A_1, …, A_n, U_last]`` and the outcome
          ``{"result": {"response": {"tasks": [{system_uri, task_id, proof_hash}, …]},
          "actions": []}, "status", "error"}`` — the index aiquilibria-desktop records
          (``construct/session.go``, ``sessionIndex``), so that either verifier reads
          the other's records.
========  ========================================================================

**Never a null ``proof_hash``, and ``R`` always committed.** ``R``'s outcome binds each
agent Task by the ``proof_hash`` of its commit. An ATP agent commits its Task before it
answers (§8.1); when the commit of the Task an answer names cannot be read, the answer
as received (every message of a streamed answer included) is kept in the Construct's
store and the commit is read again until ``Settings.agent_commit_seconds`` (300, never
more) after the answer was received: at the next turn's end, at ``close`` (which holds
``R``'s commit only until then: ``pending``, with ``held`` naming the Tasks awaited, and
a ``session_commit`` event), and at a ``session_settle`` event when the bound passes.
Read in time, the entry is ``{system_uri, task_id, proof_hash}``. Otherwise (§8.5, "An
agent Task that is not committed") the turn is *uncommitted*: its entry is ``{system_uri,
task_id, outcome}``, ``outcome`` the answer as received (``{"result": {"response",
"actions"}, "status", "error"[, "stream"]}``, as a token agent's), ``R`` still lists the
Task in its place with Integrity ``compromised``, a signed assessment of it is reported,
and ``R`` is committed. An answer that names no Task is uncommitted at once, with an entry
``{system_uri, outcome}`` and no dependency. A commit of the agent's Task made later does
not change ``R``. An invocation in which the agent gave no complete answer (unreachable,
refused, interrupted before its final message) has nothing to commit: no ``A_i``, no
entry.

**Agents with token access.** No agent Task exists: each turn issues a fresh token
bound to ``R``, and ``R`` records the answers as received. ``R``'s invocation input is
``{"label", "permitted", "parts": []}``; its dependencies are ``[R_prev?, U_last]`` (or
none); its ``outcome.result.response`` is ``{"answers": [{"request", "permitted",
"outcome"}, …]}``, one entry per turn in order, ``request`` the request to the agent as
sent (the token left out), ``outcome`` that turn's ``{"result": {"response",
"actions"}, "status", "error"[, "stream"]}`` with every message of a streamed answer in
``stream`` (§7.8), stored durably before it is forwarded.

**Classification.** ``R`` is classified as the principal chooses (``open(...,
classification=…)``; ``SESSION_CLASSIFICATION``, ``conversational``, is what a
conversation application passes) and otherwise as ``Settings.classification``
(``unclassified`` by default: the SDK defaults to no other identifier, §6.2); its uses
are ``tool-use`` as every use.

**Where the state lives.** Only in the Construct's ports, so that a per-request host
(AWS Lambda) and a long-lived process work alike: ``task:<R>`` (the record of ``R``:
state, capability, the running turn and its lease, the current delegations or token,
the uses and chain head, the stop flag), ``turn:<R>:<n>`` (each turn's record),
``answer:<R>:<n>`` (a token agent's recorded answers), ``sessions`` (the register of
open sessions and held commits), and the stream store for a token agent's answer in
progress. A turn runs inside the request that streams it; a stop from another request
sets the flag the running turn polls (``Settings.session_poll_seconds``); idle close is a
one-time ``session_idle`` event re-armed at each turn's end and checked when it fires;
a turn whose process stopped is ended as interrupted when its lease (the turn's
deadline) passes (``session_turn`` event, or ``recover`` at startup), and the session
stays open: the spec closes nothing because one invocation broke off.
"""

import asyncio
import json
import logging
import re
import time
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import httpx

from atp.construct.ports import ConditionFailedError
from atp.construct.runtime import (
    ANSWERED_WITHOUT_COMMIT,
    CLOSED,
    COMMITTED,
    EVENT,
    OPEN,
    PENDING,
    TASK_PREFIX,
    AgentTarget,
    Grant,
    OmissionReport,
    OpenedTask,
    ProofNotArchivedError,
    ServeError,
    _set_integrity,
    response_context,
)
from atp.construct.streams import STREAM_INTERRUPTED, StreamInterruptedError, StreamSink, UseStream
from atp.core.exceptions import ATPError
from atp.core.hashing import compute_proof_hash, hash_with_prefix
from atp.core.identity import did_from_system_uri, same_principal, system_uri_from_did
from atp.core.models import (
    Capability,
    Dependency,
    IntegrityAssessment,
    check_classification,
    classification_of,
    classification_record,
)
from atp.core.policy import validate_policy
from atp.core.proof import build_outcome, new_task_id, require_valid_task_id
from atp.core.signed_requests import delegate
from atp.core.transport import transport_security_error
from atp.core.ucan import command_covers, validate_command
from atp.core.verification import verify_outcome, verify_proof

if TYPE_CHECKING:
    from atp.construct.runtime import Construct

logger = logging.getLogger(__name__)

TURN_PREFIX = "turn:"
ANSWER_PREFIX = "answer:"
SESSION_REGISTRY = "sessions"
ANSWER_PIECE = 100_000  # characters of an answer's JSON per item (DynamoDB: 400 KB)

# A turn's state.
RUNNING = "running"
ANSWERED = "answered"
FAILED = "failed"
INTERRUPTED = "interrupted"

# The classification a conversation application gives the Construct's Task of a
# session (as aiquilibria-desktop does). Not a default: the SDK defaults to
# ``unclassified`` (spec §6.2).
SESSION_CLASSIFICATION = classification_of(["conversational"])

STOPPED = "the principal stopped the answer"
DISCONNECTED = "the principal disconnected"
TURN_DEADLINE = "the invocation reached its deadline"
RESTARTED = "the Construct stopped during the invocation"


class SessionError(ServeError):
    """A session operation refused; ``code`` is a short reason for an API."""

    http_status = 409
    reason = "session_refused"


class SessionNotFoundError(SessionError):
    """No Task kept open across invocations by that id."""

    http_status = 404
    reason = "session_not_found"


class SessionClosedError(SessionError):
    """The session is closed: open one that continues it."""

    reason = "session_closed"


class SessionBusyError(SessionError):
    """An invocation of the agent is under way: one at a time."""

    reason = "turn_in_progress"


class SessionFullError(SessionError):
    """
    ``R`` records as many invocations as ``Settings.max_session_turns`` allows: close
    it and open one that continues it.
    """

    reason = "session_full"


class GrantNotPermittedError(SessionError):
    """A turn's access is not within the capability the principal set for ``R``."""

    http_status = 403
    reason = "grant_not_permitted"


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass
class SessionInfo:
    """The state of a session, as an API shows it (``to_json``)."""

    task_id: str
    state: str
    agent: dict[str, Any]
    continues: str | None
    continued_by: str | None
    principal: str | None
    opened_at: float
    closed_at: float | None
    close_reason: str | None
    idle_seconds: float
    last_activity: float
    turn_count: int
    turn: int | None  # the turn under way, or None
    commit: dict[str, Any] | None  # R's commit state once closed

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ClosedSession:
    """
    A closed session: ``R``'s dependencies and outcome (``None`` while its commit is
    held), the omission check at close, whether ``R``'s commit is pending, and the
    agent Tasks whose commits it awaits (``held``).
    """

    task_id: str
    dependencies: list[Dependency]
    outcome: dict[str, Any] | None
    omissions: OmissionReport
    commit_pending: bool
    held: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "dependencies": [
                d.model_dump(mode="json", exclude_none=True) for d in self.dependencies
            ],
            "outcome": self.outcome,
            "omitted": self.omissions.omitted,
            "omission_pending": self.omissions.pending,
            "commit_pending": self.commit_pending,
            "held": self.held,
        }


_PROOF_HASH = re.compile(r"[0-9a-f]{64}")


def session_index(record: dict[str, Any]) -> list[dict[str, Any]] | None:
    """
    The agent Tasks a session's Proof (a JSON object) records, in order —
    ``outcome.result.response.tasks`` — or ``None`` when it records none (as
    ``SessionIndex`` of aiquilibria-desktop reads it).
    """
    try:
        tasks = record["outcome"]["result"]["response"]["tasks"]
    except KeyError, TypeError:
        return None
    return tasks if isinstance(tasks, list) else None


def check_session_index(record: dict[str, Any], turns: list[dict[str, Any]]) -> str | None:
    """
    Check that a session's Proof records exactly ``turns``, in order (as
    ``CheckSessionIndex`` of aiquilibria-desktop). A turn is ``{system_uri, task_id,
    proof_hash}`` (a committed agent Task: the ``proof_hash`` a string of 64 lowercase
    hexadecimal digits, never null) or ``{system_uri, task_id?, outcome}`` (an agent
    Task that was not committed, §8.5: the answer as received, compared by its hash).
    Every entry carries exactly one of ``proof_hash`` and ``outcome``. The dependencies
    list each turn that names a Task, in the same order, after the Task it continues
    (if any) and before the last use. Returns why not, or ``None``.
    """
    index = session_index(record)
    if index is None:
        return "the Proof records no agent Tasks by id and hash"
    if len(index) != len(turns):
        return f"the Proof records {len(index)} agent Tasks, not {len(turns)}"
    named = [t for t in turns if t.get("task_id")]
    dependencies = list(record.get("dependencies") or [])
    if (
        named
        and dependencies
        and (
            dependencies[0].get("system_uri") != named[0]["system_uri"]
            or dependencies[0].get("task_id") != named[0]["task_id"]
        )
    ):
        dependencies = dependencies[1:]
    k = 0
    for i, turn in enumerate(turns):
        entry = index[i]
        if not isinstance(entry, dict):
            return f"the entry at position {i + 1} is not an object"
        if ("proof_hash" in entry) == ("outcome" in entry):
            return (
                f"the agent Task at position {i + 1} is recorded without a proof_hash"
                if "outcome" not in entry
                else f"the entry at position {i + 1} carries both a proof_hash and an answer"
            )
        if (entry.get("system_uri"), entry.get("task_id")) != (
            turn["system_uri"],
            turn.get("task_id"),
        ):
            return f"another agent Task is recorded at position {i + 1} than {turn.get('task_id')}"
        if "outcome" in entry:
            if "outcome" not in turn:
                return f"the agent Task at position {i + 1} is recorded without a proof_hash"
            try:
                same = hash_with_prefix(entry["outcome"]) == hash_with_prefix(turn["outcome"])
            except Exception:  # no canonical form: cannot match
                same = False
            if not isinstance(entry["outcome"], dict) or not same:
                return f"another answer is recorded at position {i + 1}"
        else:
            if not isinstance(entry["proof_hash"], str):
                return f"the agent Task at position {i + 1} is recorded without a proof_hash"
            if not _PROOF_HASH.fullmatch(entry["proof_hash"]):
                return (
                    f"the agent Task at position {i + 1} is recorded with a proof_hash that "
                    "is not 64 lowercase hexadecimal digits"
                )
            if entry["proof_hash"] != turn.get("proof_hash"):
                return f"another agent Task is recorded at position {i + 1} than {turn['task_id']}"
        if not turn.get("task_id"):
            continue
        if k >= len(dependencies) or (
            dependencies[k].get("system_uri"),
            dependencies[k].get("task_id"),
        ) != (turn["system_uri"], turn["task_id"]):
            return f"the dependencies do not list {turn['task_id']} at position {k + 1}"
        k += 1
    return None


# ---------------------------------------------------------------------------
# A turn
# ---------------------------------------------------------------------------


class Turn:
    """
    One invocation of the agent within a session, begun by ``Sessions.begin_turn``.
    ``events`` runs it and yields, as dicts with a ``type``:

    ==================  ==============================================================
    ``turn_opened``     ``{session_id, seq, deadline, started_at}``
    ``message``         ``{seq, message}``: a message of the agent's answer as
                        forwarded, with ``atp/stream`` (``T`` is ``R``; ``seq`` and
                        ``chain`` count from the start of this turn), for preview —
                        uncommitted until ``turn_result``
    ``use_started``     ``{use_id, cmd, tool, by, at}``: a use the turn caused, when
                        its call is claimed (``by``: the caller's DID, or the token
                        agent's label)
    ``use_committed``   ``{use_id, cmd, tool, request, outcome, status, committed,
                        commit_pending}``: once the use's Proof is stored and
                        committed (or its commit is pending); ``request`` is the
                        request as received, ``outcome`` as recorded
    ``heartbeat``       nothing happened for ``Settings.stream_heartbeat_seconds``
    ``turn_result``     the end (see ``Sessions.end_turn``): ``{session_id, seq,
                        state, response, outcome, error, agent_task, verification,
                        atp_metadata, uses, commit, timing}``
    ==================  ==============================================================

    Leaving the iterator before ``turn_result`` (the principal went away) interrupts
    the answer; the turn is ended with what was received.
    """

    def __init__(
        self,
        sessions: Sessions,
        session_id: str,
        seq: int,
        opened: OpenedTask,
        started_at: float,
        uses_from: int,
        store_key: str | None,
    ):
        self.sessions = sessions
        self.session_id = session_id
        self.seq = seq
        self.opened = opened
        self.started_at = started_at
        self.uses_from = uses_from
        self.store_key = store_key
        self._started: set[str] = set()
        self._committed: set[str] = set()
        self.result: dict[str, Any] | None = None

    @property
    def deadline(self) -> float:
        return self.opened.deadline.timestamp()

    async def _use_events(self) -> list[dict[str, Any]]:
        construct = self.sessions.construct
        record = construct.task_record(self.session_id) or {}
        events: list[dict[str, Any]] = []
        for use in (record.get("uses") or [])[self.uses_from :]:
            use_id = use["task_id"]
            if use_id not in self._started:
                self._started.add(use_id)
                events.append(
                    {
                        "type": "use_started",
                        "use_id": use_id,
                        "cmd": use.get("cmd"),
                        "tool": use.get("tool"),
                        "by": use.get("iss") or use.get("token"),
                        "at": use.get("used_at"),
                    }
                )
            if use_id in self._committed:
                continue
            state = construct.commit_state(use_id)
            if state is None or state.get("state") not in (COMMITTED, PENDING):
                continue
            proof = await construct.proofs.get_record(use_id)
            if proof is None:
                continue
            self._committed.add(use_id)
            parts = ((proof.get("invocation") or {}).get("input") or {}).get("parts") or []
            outcome = proof.get("outcome") or {}
            events.append(
                {
                    "type": "use_committed",
                    "use_id": use_id,
                    "cmd": use.get("cmd"),
                    "tool": use.get("tool"),
                    "request": parts[-1] if parts else None,
                    "outcome": outcome,
                    "status": outcome.get("status"),
                    "committed": state.get("state") == COMMITTED,
                    "commit_pending": state.get("state") == PENDING,
                }
            )
        return events

    def _stop_requested(self) -> bool:
        record = self.sessions.construct.task_record(self.session_id) or {}
        return record.get("stop") == self.seq

    async def events(self) -> AsyncGenerator[dict[str, Any]]:
        sessions, construct = self.sessions, self.sessions.construct
        settings = construct.settings
        agent = self.opened.agent
        sink = StreamSink("a2a" if agent.transport == "a2a" else "http")
        token_agent = agent.token is not None
        stream = UseStream(
            self.session_id,
            sink=sink,
            store=construct.streams if token_agent else None,
            lease_until=self.deadline,
            store_key=self.store_key,
        )
        wake = construct.listen(self.session_id)
        invoked = asyncio.ensure_future(construct.invoke_agent(self.opened, stream=stream))
        get: asyncio.Future[dict[str, Any]] | None = None
        ended = False
        abort_reason: str | None = None
        try:
            yield {
                "type": "turn_opened",
                "session_id": self.session_id,
                "seq": self.seq,
                "deadline": int(self.deadline),
                "started_at": self.started_at,
            }
            quiet_since = time.monotonic()
            heartbeat = settings.stream_heartbeat_seconds or None
            while True:
                if get is None:
                    get = asyncio.ensure_future(sink.queue.get())
                woken = asyncio.ensure_future(wake.wait())
                done, _ = await asyncio.wait(
                    {get, invoked, woken},
                    timeout=settings.session_poll_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                woken.cancel()
                wake.clear()
                if get in done:
                    message = get.result()
                    get = None
                    quiet_since = time.monotonic()
                    yield {"type": "message", "seq": self.seq, "message": message}
                for event in await self._use_events():
                    quiet_since = time.monotonic()
                    yield event
                if invoked.done():
                    break
                if self._stop_requested():
                    abort_reason = STOPPED
                elif construct._clock() >= self.deadline:
                    abort_reason = TURN_DEADLINE
                if abort_reason is not None:
                    sink.abort(abort_reason)
                    invoked.cancel()
                    await asyncio.gather(invoked, return_exceptions=True)
                    break
                if heartbeat and time.monotonic() - quiet_since >= heartbeat:
                    quiet_since = time.monotonic()
                    yield {"type": "heartbeat"}
            if get is not None:
                get.cancel()
                get = None
            while not sink.queue.empty():
                yield {"type": "message", "seq": self.seq, "message": sink.queue.get_nowait()}
            response, error = _answer_of(invoked, agent, stream, abort_reason)
            ended = True
            result = await sessions.end_turn(
                self.session_id,
                self.seq,
                response=response,
                error=error,
                stream=stream,
                interrupted=abort_reason is not None,
            )
            for event in await self._use_events():
                yield event
            self.result = result
            yield result
        finally:
            if get is not None:
                get.cancel()
            construct.unlisten(self.session_id, wake)
            if not ended:
                sink.abort(DISCONNECTED)
                if not invoked.done():
                    invoked.cancel()
                await asyncio.gather(invoked, return_exceptions=True)
                error = {"code": STREAM_INTERRUPTED, "message": DISCONNECTED}
                try:
                    await sessions.end_turn(
                        self.session_id,
                        self.seq,
                        response=None,
                        error=error,
                        stream=stream,
                        interrupted=True,
                    )
                except Exception as e:  # recovered when the turn's lease ends
                    logger.warning(f"Ending turn {self.seq} of {self.session_id} failed: {e}")


def _answer_of(
    invoked: asyncio.Future[Any],
    agent: AgentTarget,
    stream: UseStream,
    abort_reason: str | None,
) -> tuple[Any, dict[str, str] | None]:
    """The agent's answer, or the error that ends the turn."""
    if abort_reason is not None:
        return None, {"code": STREAM_INTERRUPTED, "message": abort_reason}
    try:
        return invoked.result(), None
    except (httpx.HTTPError, ValueError, ATPError) as e:
        reason = transport_security_error(e, agent.url) or e
        broken = isinstance(e, StreamInterruptedError) or stream.received_any
        code = STREAM_INTERRUPTED if broken else "agent_unavailable"
        return None, {"code": code, "message": str(reason)}
    except asyncio.CancelledError:
        return None, {"code": STREAM_INTERRUPTED, "message": DISCONNECTED}


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


class Sessions:
    """The sessions of a ``Construct`` (``construct.sessions``); see the module docstring."""

    def __init__(self, construct: Construct):
        self.construct = construct
        self.instance = uuid.uuid4().hex  # this process, as the owner of the turns it runs

    # -- storage -----------------------------------------------------------

    @property
    def kv(self) -> Any:
        return self.construct.kv

    def _record(self, session_id: str) -> dict[str, Any]:
        record = self.construct.task_record(session_id)
        if record is None or not record.get("session"):
            raise SessionNotFoundError(f"no session {session_id}")
        return record

    def _update(self, session_id: str, change: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        key = TASK_PREFIX + session_id
        for _ in range(self.construct.settings.claim_attempts):
            item = self.kv.get(key)
            if item is None or not item.value.get("session"):
                raise SessionNotFoundError(f"no session {session_id}")
            updated = change(item.value)
            try:
                self.kv.put(key, updated, expect=item.version)
            except ConditionFailedError:
                continue
            return item.value, updated
        raise SessionBusyError(f"the record of session {session_id} stayed contended")

    @staticmethod
    def _turn_key(session_id: str, seq: int) -> str:
        return f"{TURN_PREFIX}{session_id}:{seq}"

    def turn_record(self, session_id: str, seq: int) -> dict[str, Any] | None:
        """The record of turn ``seq`` (from 1) of a session."""
        item = self.kv.get(self._turn_key(session_id, seq))
        return item.value if item is not None else None

    def _put_turn(self, session_id: str, seq: int, change: Any) -> dict[str, Any]:
        key = self._turn_key(session_id, seq)
        for _ in range(self.construct.settings.claim_attempts):
            item = self.kv.get(key)
            updated = change(item.value if item is not None else None)
            try:
                self.kv.put(key, updated, expect=item.version if item is not None else None)
            except ConditionFailedError:
                continue
            return dict(updated)
        raise SessionBusyError(f"the record of turn {seq} of {session_id} stayed contended")

    def turns(self, session_id: str) -> list[dict[str, Any]]:
        """The records of a session's turns, in order."""
        record = self._record(session_id)
        found = []
        for seq in range(1, int(record.get("turn_count", 0)) + 1):
            turn = self.turn_record(session_id, seq)
            if turn is not None:
                found.append(turn)
        return found

    def _put_answer(self, session_id: str, seq: int, answer: dict[str, Any]) -> None:
        """A token agent's recorded answer, durably, in pieces (create-only)."""
        data = json.dumps(answer, separators=(",", ":"))
        pieces = [data[i : i + ANSWER_PIECE] for i in range(0, len(data), ANSWER_PIECE)] or [""]
        key = f"{ANSWER_PREFIX}{session_id}:{seq}"
        for k, piece in enumerate(pieces[1:], start=1):
            try:
                self.kv.put(f"{key}.{k}", {"data": piece}, expect=None)
            except ConditionFailedError:
                pass  # written by an earlier attempt: create-only, the same bytes
        try:
            self.kv.put(key, {"data": pieces[0], "pieces": len(pieces)}, expect=None)
        except ConditionFailedError:
            pass

    def answer(self, session_id: str, seq: int) -> dict[str, Any] | None:
        """The recorded answer of turn ``seq`` of a token agent's session."""
        key = f"{ANSWER_PREFIX}{session_id}:{seq}"
        item = self.kv.get(key)
        if item is None:
            return None
        data = str(item.value.get("data", ""))
        for k in range(1, int(item.value.get("pieces", 1))):
            piece = self.kv.get(f"{key}.{k}")
            if piece is None:
                raise ATPError(f"a piece of {key} is missing")
            data += str(piece.value.get("data", ""))
        value: dict[str, Any] = json.loads(data)
        return value

    def _registry(self, change: Any) -> None:
        for _ in range(self.construct.settings.claim_attempts):
            item = self.kv.get(SESSION_REGISTRY)
            current = dict(item.value) if item is not None else {}
            current.setdefault("open", {})
            current.setdefault("held", {})
            updated = change(current)
            try:
                self.kv.put(
                    SESSION_REGISTRY, updated, expect=item.version if item is not None else None
                )
                return
            except ConditionFailedError:
                continue
        raise SessionBusyError("the register of sessions stayed contended")

    def registry(self) -> dict[str, dict[str, Any]]:
        """``{"open": {R: opened_at}, "held": {R: since}}``."""
        item = self.kv.get(SESSION_REGISTRY)
        value = dict(item.value) if item is not None else {}
        return {"open": dict(value.get("open", {})), "held": dict(value.get("held", {}))}

    def info(self, session_id: str) -> SessionInfo:
        """The state of a session (``SessionNotFoundError`` when there is none)."""
        record = self._record(session_id)
        running = record.get("turn")
        return SessionInfo(
            task_id=session_id,
            state=record["state"],
            agent=record["agent"],
            continues=record.get("continues"),
            continued_by=record.get("continued_by"),
            principal=record.get("principal"),
            opened_at=record["opened_at"],
            closed_at=record.get("closed_at"),
            close_reason=record.get("close_reason"),
            idle_seconds=float(record.get("idle_seconds", 0)),
            last_activity=float(record.get("last_activity", record["opened_at"])),
            turn_count=int(record.get("turn_count", 0)),
            turn=int(running["seq"]) if running else None,
            commit=self.construct.commit_state(session_id) if record["state"] == CLOSED else None,
        )

    # -- scheduling --------------------------------------------------------

    def _schedule(self, name: str, at: float, event: dict[str, Any]) -> None:
        if self.construct.scheduler is not None:
            self.construct.scheduler.schedule(name, datetime.fromtimestamp(at, tz=UTC), event)

    def _cancel(self, name: str) -> None:
        if self.construct.scheduler is not None:
            self.construct.scheduler.cancel(name)

    def _arm_idle(self, session_id: str, record: dict[str, Any]) -> None:
        """The one-time idle event, at the end of the idle period counted from now on."""
        at = float(record.get("last_activity", record["opened_at"])) + float(record["idle_seconds"])
        self._schedule(
            f"session-idle-{session_id}", at, {EVENT: "session_idle", "task_id": session_id}
        )

    # -- open --------------------------------------------------------------

    @staticmethod
    def _grant_json(g: Grant) -> dict[str, Any]:
        entry: dict[str, Any] = {"cmd": g.cmd, "pol": list(g.pol)}
        if g.max_depth is not None:
            entry["max_depth"] = g.max_depth
        return entry

    async def open(
        self,
        agent: AgentTarget,
        grants: Iterable[Grant],
        *,
        continues: str | None = None,
        principal: str | None = None,
        idle_seconds: float | None = None,
        classification: Capability | None = None,
    ) -> SessionInfo:
        """
        Open a session: the Task ``R`` kept open across invocations of ``agent``, with
        the capability ``grants`` (each a server's command, or ``/``, under a policy;
        every turn's delegations or token are within it). Nothing is delegated and no
        call is served until a turn begins.

        Args:
            continues: An earlier Task of this Construct that ``R`` continues (listed
                first among ``R``'s dependencies). A session still open is closed
                first (``close_reason`` ``"continued"``).
            principal: Who the session acts for (for the application's access
                checks; kept in the session's state, not in its record).
            idle_seconds: How long the session stays open with no turn under way
                (default ``Settings.session_idle_seconds``).
            classification: ``R``'s classification (default
                ``Settings.classification``, else ``unclassified``).

        Raises:
            SessionError: ``continues`` names no Task of this Construct, or a
                session whose turn is under way.
            ValueError: a malformed grant or classification, or a lenient token
                without a lenient address.
        """
        construct = self.construct
        grants = list(grants)
        for g in grants:
            validate_command(g.cmd)
            validate_policy(list(g.pol))
        if agent.token is not None and agent.token.lenient and not construct.settings.lenient_hosts:
            raise ValueError("a lenient token needs a lenient address (Settings.lenient_hosts)")
        if classification is not None:
            ok, reason = check_classification(classification)
            if not ok:
                raise ValueError(f"the session's classification: {reason}")
        if continues is not None:
            require_valid_task_id(continues)
            earlier = construct.task_record(continues)
            if earlier is None:
                raise SessionError(f"{continues} is not a Task of this Construct")
            if earlier["state"] == OPEN:
                if not earlier.get("session"):
                    raise SessionError(f"Task {continues} is still open")
                await self.close(continues, reason="continued")
        task_id = new_task_id()
        now = construct._clock()
        capability = [self._grant_json(g) for g in grants]
        if agent.token is not None:
            invocation_input: dict[str, Any] = {
                "label": agent.token.label,
                "permitted": [{"cmd": g["cmd"], "pol": g["pol"]} for g in capability],
                "parts": [],
            }
        else:
            # As aiquilibria-desktop records it (OpenSession), with the capability the
            # principal set for R.
            invocation_input = {"parts": [], "agent": agent.did, "capability": capability}
        record = {
            "task_id": task_id,
            "state": OPEN,
            "session": True,
            "opened_at": now,
            "deadline": 0,
            "agent": asdict(agent),
            "grants": [],
            "token": None,
            "invocation": {
                "method": "query",
                "trigger": {"source": "construct"},
                "input": invocation_input,
            },
            "uses": [],
            "head": None,
            "capability": capability,
            "classification": (
                classification_record(classification) if classification is not None else None
            ),
            "continues": continues,
            "continued_by": None,
            "principal": principal,
            "idle_seconds": float(
                idle_seconds
                if idle_seconds is not None
                else construct.settings.session_idle_seconds
            ),
            "last_activity": now,
            "turn": None,
            "turn_count": 0,
            "stop": None,
        }
        construct.kv.put(TASK_PREFIX + task_id, record, expect=None)
        self._registry(lambda r: {**r, "open": {**r["open"], task_id: now}})
        if continues is not None:
            try:
                construct._update_task(
                    continues, lambda r: {**r, "continued_by": r.get("continued_by") or task_id}
                )
            except ServeError as e:
                logger.warning(f"Marking {continues} as continued by {task_id} failed: {e}")
        self._arm_idle(task_id, record)
        return self.info(task_id)

    # -- turns -------------------------------------------------------------

    def _within(self, capability: list[dict[str, Any]], g: Grant) -> bool:
        """A turn's grant is within one of ``R``'s: a command it covers, every one of
        its policy statements (policies are conjunctive), no greater depth."""
        validate_command(g.cmd)
        validate_policy(list(g.pol))
        for c in capability:
            if not command_covers(c["cmd"], g.cmd):
                continue
            if not all(statement in list(g.pol) for statement in c["pol"]):
                continue
            depth = c.get("max_depth")
            if depth is not None and (g.max_depth is None or g.max_depth > depth):
                continue
            return True
        return False

    async def begin_turn(
        self,
        session_id: str,
        request: Any,
        *,
        grants: Iterable[Grant] | None = None,
        deadline_seconds: float | None = None,
    ) -> Turn:
        """
        Begin an invocation of the agent within the session (§8.5, "A Task kept
        open"): fresh UCAN delegations rooted in ``R`` (or a fresh token bound to
        ``R``), one per grant — ``R``'s capability, or ``grants`` within it —
        expiring at the turn's deadline (``deadline_seconds``, default
        ``Settings.session_turn_seconds``, at most ``Settings.stream_lease_seconds``).
        Run it with ``Turn.events``.

        Raises:
            SessionNotFoundError, SessionClosedError, SessionBusyError (a turn is
            under way), SessionFullError, GrantNotPermittedError.
        """
        construct = self.construct
        settings = construct.settings
        record = self._record(session_id)
        if record["state"] != OPEN:
            raise SessionClosedError(f"session {session_id} is closed")
        if record.get("turn") is not None:
            raise SessionBusyError("an invocation of the agent is under way")
        if int(record.get("turn_count", 0)) >= settings.max_session_turns:
            raise SessionFullError(
                "the session records as many invocations as it may; close it and open one "
                "that continues it"
            )
        capability = record["capability"]
        if grants is None:
            chosen = [
                Grant(c["cmd"], list(c["pol"]), max_depth=c.get("max_depth")) for c in capability
            ]
        else:
            chosen = list(grants)
            for g in chosen:
                if not self._within(capability, g):
                    raise GrantNotPermittedError(
                        f"{g.cmd} under {g.pol!r} is not within the session's capability"
                    )
        now = construct._clock()
        seconds = (
            deadline_seconds if deadline_seconds is not None else settings.session_turn_seconds
        )
        seconds = max(1.0, min(float(seconds), settings.stream_lease_seconds))
        deadline = int(now + seconds)
        agent = AgentTarget(**record["agent"])
        delegations = []
        issued = None
        digest = None
        permitted: list[dict[str, Any]] = []
        if agent.token is not None:
            issued, digest, permitted = construct._issue_token(
                session_id, agent.token, chosen, deadline
            )
        else:
            assert agent.did is not None
            delegations = [
                delegate(
                    construct.signer,
                    iss=construct.did,
                    aud=agent.did,
                    cmd=g.cmd,
                    pol=list(g.pol),
                    exp=min(g.exp, deadline) if g.exp is not None else deadline,
                    root_task_id=session_id,
                    max_depth=g.max_depth,
                )
                for g in chosen
            ]
        body, headers, _, request_part = construct._agent_request(
            session_id, agent, request, delegations, issued, context_id=session_id
        )
        cids = [str(d.cid) for d in delegations]
        claimed: dict[str, Any] = {}

        def change(current: dict[str, Any]) -> dict[str, Any]:
            if current["state"] != OPEN:
                raise SessionClosedError(f"session {session_id} is closed")
            if current.get("turn") is not None:
                raise SessionBusyError("an invocation of the agent is under way")
            seq = int(current.get("turn_count", 0)) + 1
            if seq > settings.max_session_turns:
                raise SessionFullError("the session records as many invocations as it may")
            claimed["seq"], claimed["uses_from"] = seq, len(current["uses"])
            return {
                **current,
                "turn": {"seq": seq, "lease_until": deadline, "owner": self.instance},
                "turn_count": seq,
                "grants": cids,
                "token": digest,
                "deadline": deadline,
                "stop": None,
            }

        self._update(session_id, change)
        seq = claimed["seq"]
        store_key = f"{session_id}.turn{seq}" if agent.token is not None else None
        turn_record: dict[str, Any] = {
            "seq": seq,
            "state": RUNNING,
            "started_at": now,
            "deadline": deadline,
            "uses_from": claimed["uses_from"],
        }
        if agent.token is not None:
            turn_record["request"] = request_part
            turn_record["permitted"] = permitted
        self._put_turn(session_id, seq, lambda _: turn_record)
        self._cancel(f"session-idle-{session_id}")
        self._schedule(
            f"session-turn-{session_id}",
            deadline + 1,
            {EVENT: "session_turn", "task_id": session_id, "seq": seq},
        )
        if store_key is not None:
            construct._begin_stream(
                store_key, {"kind": "turn", "session": session_id, "seq": seq}, float(deadline)
            )
        opened = OpenedTask(
            session_id,
            agent,
            delegations,
            body,
            headers,
            datetime.fromtimestamp(deadline, tz=UTC),
            issued,
        )
        return Turn(self, session_id, seq, opened, now, claimed["uses_from"], store_key)

    async def turn(
        self,
        session_id: str,
        request: Any,
        *,
        grants: Iterable[Grant] | None = None,
        deadline_seconds: float | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """``begin_turn`` and ``Turn.events`` in one iterator (refusals raise on the
        first step)."""
        begun = await self.begin_turn(
            session_id, request, grants=grants, deadline_seconds=deadline_seconds
        )
        events = begun.events()
        try:
            async for event in events:
                yield event
        finally:
            await events.aclose()  # the principal went away: the turn is interrupted

    async def stop(self, session_id: str, seq: int | None = None) -> bool:
        """
        Ask the turn under way (``seq``, or whichever) to stop: the flag is set in the
        session's record, which the running turn polls, wherever it runs; its agent
        invocation is aborted and the turn ends as interrupted (§7.8, broken streams).
        Returns whether a turn was asked to stop.
        """
        asked: dict[str, bool] = {"asked": False}

        def change(record: dict[str, Any]) -> dict[str, Any]:
            running = record.get("turn")
            if running is None or (seq is not None and int(running["seq"]) != seq):
                asked["asked"] = False
                return record
            asked["asked"] = True
            return {**record, "stop": int(running["seq"])}

        self._update(session_id, change)
        self.construct.notify(session_id)
        return asked["asked"]

    async def _agent_commit(self, system_uri: str, task_id: str, *, wait: float) -> Any:
        """The commit of an agent Task, retried for ``wait`` seconds while not found;
        ``None`` when it cannot be read (yet)."""
        construct = self.construct
        return await construct.read_agent_commit(
            system_uri, task_id, until=construct._clock() + wait
        )

    async def end_turn(
        self,
        session_id: str,
        seq: int,
        *,
        response: Any,
        error: dict[str, str] | None,
        stream: UseStream,
        interrupted: bool = False,
    ) -> dict[str, Any]:
        """
        End turn ``seq``: from now on no call of it is served; the agent's outcome is
        verified against its commit (§8.2) with the stream checks of §7.8 (a mismatch
        marks the agent Task ``compromised``, is reported with a signed assessment,
        and is told in ``verification.stream_mismatch``); the uses it caused are
        awaited (bounded) and the omission check runs over them (§9.5); the agent
        Task is recorded by id and the ``proof_hash`` of its commit. While that
        commit cannot be read, the answer as received is kept and the commit is read
        again until ``Settings.agent_commit_seconds`` after now (``answer_due``);
        then the turn is uncommitted (``_settle``). A token agent's answer is
        recorded as received. Idempotent: a turn already ended returns its result.
        """
        construct = self.construct
        now = construct._clock()
        ending: dict[str, Any] = {}

        def change(record: dict[str, Any]) -> dict[str, Any]:
            running = record.get("turn")
            if running is None or int(running["seq"]) != seq:
                ending["already"] = True
                return record
            ending["record"] = record
            return {
                **record,
                "turn": None,
                "grants": [],
                "token": None,
                "deadline": 0,
                "stop": None,
                "last_activity": now,
            }

        _, after = self._update(session_id, change)
        if ending.get("already"):
            turn = self.turn_record(session_id, seq) or {"seq": seq, "state": INTERRUPTED}
            return self._result(session_id, turn, after)
        self._cancel(f"session-turn-{session_id}")
        record = ending["record"]
        turn = self.turn_record(session_id, seq) or {"seq": seq, "uses_from": len(record["uses"])}
        agent = AgentTarget(**record["agent"])
        uses = after["uses"][int(turn.get("uses_from", 0)) :]
        state = INTERRUPTED if interrupted else (FAILED if error is not None else ANSWERED)
        update: dict[str, Any] = {
            "state": state,
            "ended_at": now,
            "uses": [u["task_id"] for u in uses],
            "error": error,
            "stream": stream.meta(),
        }
        dependency: Dependency | None = None
        agent_outcome: Any = None
        if agent.did is not None:
            dependency, verification, received = await self._verify_agent(
                session_id, agent, response, error, stream
            )
            agent_outcome = received.pop("outcome", None)
            update.update(received)
            update["verification"] = verification
            if error is None and response is not None and received.get("proof_hash") is None:
                # A complete answer whose commit cannot be read (yet): kept as received,
                # every message of a streamed answer included (§8.5).
                self._put_answer(
                    session_id, seq, {"outcome": stream.outcome(build_outcome(response))}
                )
                if dependency is None:
                    # It names no Task: nothing to wait for.
                    update["uncommitted"] = True
                else:
                    update["answer_due"] = now + construct.settings.agent_commit_seconds
        else:
            outcome = build_outcome(response)
            if error is not None:
                outcome = build_outcome(response, status="error", error=error)
            answer = {
                "request": turn.get("request"),
                "permitted": turn.get("permitted", []),
                "outcome": stream.outcome(outcome),
            }
            self._put_answer(session_id, seq, answer)
            if stream.store_key in construct.streams.open():
                construct._finish_stream(stream.store_key)
            update["verification"] = None
        await construct._await_uses_committed(uses)
        omissions = await construct.check_omissions(
            session_id, uses, name=f"omission-{session_id}-{seq}"
        )
        if dependency is not None and dependency.task_id in omissions.omitted:
            _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
            update["verification"]["integrity"] = IntegrityAssessment.COMPROMISED.value
        if dependency is not None:
            update["agent_task"] = dependency.model_dump(mode="json", exclude_none=True)
        update["omitted"] = omissions.omitted
        update["omission_pending"] = omissions.pending
        turn = self._put_turn(session_id, seq, lambda current: {**(current or turn), **update})
        if turn.get("answer_due") is not None:
            self._arm_settle(session_id, seq, float(turn["answer_due"]))
        if after["state"] == OPEN:
            self._arm_idle(session_id, after)
        await self._settle_all(session_id, before=seq)
        result = self._result(session_id, turn, after)
        if agent.did is not None:
            # The answer as received, and the outcome the agent's Task records: shown,
            # not stored (every message of it is in the agent's own Task).
            result["response"] = response
            result["outcome"] = agent_outcome
        return result

    async def _verify_agent(
        self,
        session_id: str,
        agent: AgentTarget,
        response: Any,
        error: dict[str, str] | None,
        stream: UseStream,
    ) -> tuple[Dependency | None, dict[str, Any], dict[str, Any]]:
        """The agent Task of an ATP agent's answer, verified (§8.2, §7.8)."""
        construct = self.construct
        verification: dict[str, Any] = {"integrity": None, "stream_mismatch": None}
        received: dict[str, Any] = {}
        if response is None or error is not None:
            return None, verification, received
        context = response_context(response)
        meta = context.get("atp_metadata") if isinstance(context, dict) else None
        if not isinstance(meta, dict) or not isinstance(meta.get("responder_task_id"), str):
            verification["error"] = {
                "code": "no_response_context",
                "message": "the agent named no Task",
            }
            return None, verification, received
        assert context is not None and agent.did is not None
        received["outcome"] = context.get("outcome")
        system_uri = str(meta.get("responder_system_uri") or "")
        dependency = Dependency(system_uri=system_uri, task_id=meta["responder_task_id"])
        same = False
        try:
            same = same_principal(did_from_system_uri(system_uri), agent.did)
        except ValueError:
            same = False
        if not same:
            logger.warning(f"Session {session_id}: the response names another system")
            _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
            verification["integrity"] = IntegrityAssessment.COMPROMISED.value
            verification["error"] = {
                "code": "another_system",
                "message": "the answer names another system",
            }
            return dependency, verification, received
        checked = stream.check_upstream(context, agent.transport)
        if not checked.verified:
            verification["stream_mismatch"] = checked.reason
            logger.warning(f"Session {session_id}: the agent's stream: {checked.reason}")
            _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
            await construct.report_compromised(
                agent.did, dependency.task_id, session_id, "a stream that does not match"
            )
        commit = await self._agent_commit(
            system_uri, dependency.task_id, wait=construct.settings.hold_seconds
        )
        if commit is not None:
            ok, message = verify_outcome(context.get("outcome"), commit.proof_sketch)
            if not ok:
                logger.warning(f"Session {session_id}: agent outcome not verified: {message}")
            if checked.verified:
                _set_integrity(
                    dependency,
                    IntegrityAssessment.VERIFIED if ok else IntegrityAssessment.COMPROMISED,
                )
            received["proof_hash"] = compute_proof_hash(commit.proof_sketch)
        else:
            try:
                received["outcome_hash"] = hash_with_prefix(context.get("outcome"))
            except Exception:  # an outcome that cannot be hashed cannot match
                received["outcome_hash"] = None
            received["proof_hash"] = None
        verification["integrity"] = _integrity(dependency) or "pending"
        return dependency, verification, received

    def _result(
        self, session_id: str, turn: dict[str, Any], record: dict[str, Any]
    ) -> dict[str, Any]:
        """The ``turn_result`` event of a turn record."""
        construct = self.construct
        agent_task = turn.get("agent_task")
        uses = []
        for use_id in turn.get("uses") or []:
            state = construct.commit_state(use_id) or {}
            uses.append(
                {
                    "use_id": use_id,
                    "committed": state.get("state") == COMMITTED,
                    "commit_pending": state.get("state") == PENDING,
                }
            )
        started = float(turn.get("started_at") or 0)
        ended = turn.get("ended_at")
        outcome: Any = None
        response: Any = None
        if turn.get("uncommitted") or (
            agent_task is None and record.get("agent", {}).get("token") is not None
        ):
            answer = self.answer(session_id, int(turn["seq"]))
            if answer is not None:
                outcome = answer["outcome"]
                response = (outcome.get("result") or {}).get("response")
        return {
            "type": "turn_result",
            "session_id": session_id,
            "seq": int(turn["seq"]),
            "state": turn.get("state"),
            "response": response,
            "outcome": outcome,
            "error": turn.get("error"),
            "agent_task": (
                {
                    "system_uri": agent_task.get("system_uri"),
                    "task_id": agent_task.get("task_id"),
                    "proof_hash": turn.get("proof_hash"),
                }
                if agent_task
                else None
            ),
            # The agent answered and did not commit its Task in time: ``R`` records
            # the answer as received (§8.5, "An agent Task that is not committed").
            "uncommitted": bool(turn.get("uncommitted")),
            "verification": {
                **(turn.get("verification") or {}),
                "omitted": turn.get("omitted") or {},
                "omission_pending": turn.get("omission_pending") or [],
            },
            "atp_metadata": {
                "responder_system_uri": construct.system_uri,
                "responder_task_id": session_id,
                "stream": turn.get("stream"),
            },
            "uses": uses,
            "commit": {
                "session": "open" if record["state"] == OPEN else "closed",
                # A session's Task is committed when it closes (§8.5); until then the
                # turn is recorded in the Construct's store (and, for an ATP agent, in
                # the agent's own committed Task).
                "turn": "recorded",
            },
            "timing": {
                "started_at": started,
                "ended_at": ended,
                "seconds": (float(ended) - started) if ended is not None else None,
            },
        }

    async def recover_turn(self, session_id: str, seq: int) -> bool:
        """
        End a turn whose process stopped (§7.8, broken streams): as interrupted, with
        what was stored of a token agent's answer. The session stays open. Returns
        whether the turn was still under way.
        """
        try:
            record = self._record(session_id)
        except SessionNotFoundError:
            return False
        running = record.get("turn")
        if running is None or int(running["seq"]) != seq:
            return False
        key = f"{session_id}.turn{seq}"
        construct = self.construct
        if key in construct.streams.open():
            stream = UseStream.restored(session_id, construct.streams.entries(key))
            stream.store_key = key
        else:
            stream = UseStream(session_id, store_key=key)
        await self.end_turn(
            session_id,
            seq,
            response=None,
            error={"code": STREAM_INTERRUPTED, "message": RESTARTED},
            stream=stream,
            interrupted=True,
        )
        return True

    # -- close -------------------------------------------------------------

    async def close(self, session_id: str, *, reason: str = "closed") -> ClosedSession:
        """
        Close the session (§8.5): no call is served afterward; the omission check
        runs once more over every use; ``R`` is committed with ``[R_prev?, A_1, …,
        A_n, U_last]`` (a token agent: ``[R_prev?, U_last]``) — or, while an agent
        Task's commit cannot be read and its bound has not passed, held
        (``ClosedSession.held``) and retried until it has: ``R`` is always committed.
        A closed session may be closed again: that retries a held commit.

        Raises:
            SessionBusyError: a turn is under way and its lease has not ended (stop
                it first).
        """
        construct = self.construct
        record = self._record(session_id)
        omissions = OmissionReport()
        if record["state"] == OPEN:
            running = record.get("turn")
            if running is not None:
                if construct._clock() <= float(running["lease_until"]):
                    raise SessionBusyError("an invocation of the agent is under way; stop it first")
                await self.recover_turn(session_id, int(running["seq"]))
            now = construct._clock()

            def change(current: dict[str, Any]) -> dict[str, Any]:
                if current.get("turn") is not None:
                    raise SessionBusyError("an invocation of the agent is under way")
                if current["state"] != OPEN:
                    return current
                return {
                    **current,
                    "state": CLOSED,
                    "closed_at": now,
                    "close_reason": reason,
                    "grants": [],
                    "token": None,
                    "deadline": 0,
                }

            before, record = self._update(session_id, change)
            if before["state"] == OPEN:
                self._registry(
                    lambda r: {**r, "open": {k: v for k, v in r["open"].items() if k != session_id}}
                )
                self._cancel(f"session-idle-{session_id}")
                await construct._end_local_servers(session_id)
                omissions = await construct.check_omissions(
                    session_id, record["uses"], name=f"omission-{session_id}"
                )
                omitted = omissions.omitted
                self._update(session_id, lambda r: {**r, "omitted_at_close": omitted})
        return await self._commit(session_id, omissions)

    async def _commit(
        self, session_id: str, omissions: OmissionReport | None = None
    ) -> ClosedSession:
        """Commit a closed session's ``R`` once every agent Task's hash is known."""
        construct = self.construct
        omissions = omissions or OmissionReport()
        record = self._record(session_id)
        stored = await construct.proofs.get(session_id)
        if stored is not None:
            committed = construct.is_committed(session_id) or await construct.retry_commit(
                session_id
            )
            self._release(session_id)
            return ClosedSession(
                session_id, list(stored.dependencies), stored.outcome, omissions, not committed
            )
        turns = self.turns(session_id)
        agent = AgentTarget(**record["agent"])
        omitted = record.get("omitted_at_close") or {}
        waiting: list[str] = []
        entries: list[dict[str, Any]] = []
        dependencies: list[Dependency] = []
        if record.get("continues"):
            dependencies.append(
                Dependency(system_uri=construct.system_uri, task_id=record["continues"])
            )
        answers: list[dict[str, Any]] = []
        for turn in turns:
            if agent.token is not None:
                answer = self.answer(session_id, int(turn["seq"]))
                if answer is not None:
                    answers.append(answer)
                continue
            turn = await self._settle(session_id, turn)
            if turn.get("uncommitted") and not turn.get("agent_task"):
                # An answer that named no Task: recorded, no dependency.
                entries.append(
                    {
                        "system_uri": _agent_system_uri(construct, agent),
                        "outcome": self._recorded_outcome(session_id, turn),
                    }
                )
                continue
            if not turn.get("agent_task"):
                continue
            dependency = Dependency.model_validate(turn["agent_task"])
            if turn.get("proof_hash") is None and not turn.get("uncommitted"):
                waiting.append(dependency.task_id)
                continue
            if dependency.task_id in omitted:
                _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
            dependencies.append(dependency)
            if turn.get("uncommitted"):
                entries.append(
                    {
                        "system_uri": dependency.system_uri,
                        "task_id": dependency.task_id,
                        "outcome": self._recorded_outcome(session_id, turn),
                    }
                )
                continue
            entries.append(
                {
                    "system_uri": dependency.system_uri,
                    "task_id": dependency.task_id,
                    "proof_hash": turn["proof_hash"],
                }
            )
        if waiting:
            due = max(
                float(t.get("answer_due") or 0)
                for t in self.turns(session_id)
                if (t.get("agent_task") or {}).get("task_id") in waiting
            )
            return self._hold(session_id, record, turns, waiting, omissions, due)
        if record.get("head") is not None:
            dependencies.append(Dependency(system_uri=construct.system_uri, task_id=record["head"]))
        if agent.token is not None:
            outcome = build_outcome({"answers": answers})
        else:
            outcome = build_outcome({"tasks": entries})
        classification = (
            Capability.model_validate(record["classification"])
            if record.get("classification")
            else None
        )
        await construct._await_uses_committed(record["uses"])
        proof = construct._build(
            session_id, record["invocation"], outcome, dependencies, classification
        )
        try:
            committed = await construct._store_and_commit(proof)
        except ProofNotArchivedError as e:  # retried in the background
            logger.warning(str(e))
            committed = False
        self._release(session_id)
        return ClosedSession(session_id, dependencies, proof.outcome, omissions, not committed)

    async def _resolve(
        self, session_id: str, turn: dict[str, Any], dependency: Dependency
    ) -> dict[str, Any]:
        """Read the commit of a turn's agent Task now: its ``proof_hash`` and, from the
        hash of the outcome received, the integrity of the answer."""
        commit = await self._agent_commit(dependency.system_uri or "", dependency.task_id, wait=0)
        if commit is None:
            return turn
        proof_hash = compute_proof_hash(commit.proof_sketch)
        if _integrity(dependency) != IntegrityAssessment.COMPROMISED.value:
            matches = turn.get("outcome_hash") == commit.proof_sketch.cryptography.outcome_hash
            _set_integrity(
                dependency,
                IntegrityAssessment.VERIFIED if matches else IntegrityAssessment.COMPROMISED,
            )
        agent_task = dependency.model_dump(mode="json", exclude_none=True)
        verification = {**(turn.get("verification") or {}), "integrity": _integrity(dependency)}
        return self._put_turn(
            session_id,
            int(turn["seq"]),
            lambda current: {
                **(current or turn),
                "proof_hash": proof_hash,
                "agent_task": agent_task,
                "verification": verification,
            },
        )

    def _hold(
        self,
        session_id: str,
        record: dict[str, Any],
        turns: list[dict[str, Any]],
        waiting: list[str],
        omissions: OmissionReport,
        due: float,
    ) -> ClosedSession:
        """
        Hold ``R``'s commit while an agent Task's ``proof_hash`` is unknown and the
        bound of its answer (``answer_due``) has not passed; the commit is retried
        with backoff, the last time at ``due``, when every such turn is settled.
        """
        construct = self.construct
        state = construct.commit_state(session_id) or {}
        delay = float(state.get("delay") or construct.settings.retry_initial)
        delay = max(0.0, min(delay, due - construct._clock()))
        message = (
            f"awaiting the commit of the agent's Task{'s' if len(waiting) > 1 else ''} "
            + ", ".join(waiting)
        )
        now = construct._clock()
        self._registry(
            lambda r: {**r, "held": {**r["held"], session_id: r["held"].get(session_id, now)}}
        )
        next_delay = min(delay * 2, construct.settings.retry_max)
        construct._set_commit_state(
            session_id, {"state": PENDING, "held": waiting, "error": message, "delay": next_delay}
        )
        if construct.scheduler is not None:
            self._schedule(
                f"session-commit-{session_id}",
                now + delay,
                {EVENT: "session_commit", "task_id": session_id},
            )
        else:
            construct._spawn(self._retry_after(session_id, delay))
        logger.warning(f"Session {session_id}: commit held, {message}")
        return ClosedSession(session_id, [], None, omissions, True, waiting)

    async def _retry_after(self, session_id: str, delay: float) -> None:
        await asyncio.sleep(delay)
        await self.retry_commit(session_id)

    async def retry_commit(self, session_id: str) -> ClosedSession | None:
        """Retry a held commit (the ``session_commit`` event); stops at the end of the
        awaited agent Tasks' retention windows (then logged; see ``held_expired``)."""
        try:
            record = self._record(session_id)
        except SessionNotFoundError:
            return None
        if record["state"] != CLOSED or self.construct.is_committed(session_id):
            self._release(session_id)
            return None
        return await self._commit(session_id)

    # -- an agent Task that is not committed (§8.5) ------------------------

    def _arm_settle(self, session_id: str, seq: int, due: float) -> None:
        """Settle turn ``seq`` when the bound of its answer passes."""
        if self.construct.scheduler is not None:
            self._schedule(
                f"session-settle-{session_id}-{seq}",
                due,
                {EVENT: "session_settle", "task_id": session_id, "seq": seq},
            )
        else:
            self.construct._spawn(self._settle_after(session_id, seq, due))

    async def _settle_after(self, session_id: str, seq: int, due: float) -> None:
        await asyncio.sleep(max(0.0, due - self.construct._clock()))
        turn = self.turn_record(session_id, seq)
        if turn is not None:
            await self._settle(session_id, turn)

    async def _settle_all(self, session_id: str, *, before: int | None = None) -> None:
        """Settle every earlier turn whose agent Task's commit was not read yet."""
        for turn in self.turns(session_id):
            if before is not None and int(turn["seq"]) >= before:
                continue
            await self._settle(session_id, turn)

    async def _settle(self, session_id: str, turn: dict[str, Any]) -> dict[str, Any]:
        """
        A turn whose agent Task's commit could not be read: read it now; once the
        bound of its answer has passed and it still cannot be read, the turn is
        uncommitted (§8.5): the agent Task is marked Integrity ``compromised`` and a
        signed assessment of it is reported. Returns the turn as it is now.
        """
        task = turn.get("agent_task")
        if not task or turn.get("proof_hash") is not None or turn.get("uncommitted"):
            return turn
        if turn.get("state") == RUNNING:
            return turn
        dependency = Dependency.model_validate(task)
        turn = await self._resolve(session_id, turn, dependency)
        if turn.get("proof_hash") is not None:
            self._cancel(f"session-settle-{session_id}-{turn['seq']}")
            return turn
        construct = self.construct
        due = turn.get("answer_due")
        if due is None:  # a turn recorded before the bound existed
            due = float(turn.get("ended_at") or 0) + construct.settings.agent_commit_seconds
        if construct._clock() < float(due):
            return turn
        _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
        agent_task = dependency.model_dump(mode="json", exclude_none=True)
        verification = {
            **(turn.get("verification") or {}),
            "integrity": IntegrityAssessment.COMPROMISED.value,
        }
        settled: dict[str, Any] = {}

        def change(current: dict[str, Any] | None) -> dict[str, Any]:
            current = current or turn
            if current.get("uncommitted") or current.get("proof_hash") is not None:
                return current
            settled["now"] = True
            return {
                **current,
                "uncommitted": True,
                "agent_task": agent_task,
                "verification": verification,
            }

        turn = self._put_turn(session_id, int(turn["seq"]), change)
        if settled:
            logger.warning(
                f"Session {session_id}: the agent answered turn {turn['seq']} without "
                f"committing {dependency.task_id}; the Construct records its answer"
            )
            record = self._record(session_id)
            agent = AgentTarget(**record["agent"])
            if agent.did is not None:
                try:
                    same = same_principal(
                        did_from_system_uri(dependency.system_uri or ""), agent.did
                    )
                except ValueError:
                    same = False
                if same:
                    await construct.report_compromised(
                        agent.did, dependency.task_id, session_id, ANSWERED_WITHOUT_COMMIT
                    )
        return turn

    def _recorded_outcome(self, session_id: str, turn: dict[str, Any]) -> dict[str, Any]:
        """The answer an uncommitted turn's entry records, as received."""
        answer = self.answer(session_id, int(turn["seq"]))
        if answer is not None and isinstance(answer.get("outcome"), dict):
            outcome: dict[str, Any] = answer["outcome"]
            return outcome
        # Not kept (a turn recorded before answers were kept): said so, not invented.
        return build_outcome(
            None,
            status="error",
            error={"code": "answer_not_kept", "message": "the answer as received was not kept"},
        )

    def _release(self, session_id: str) -> None:
        if session_id in self.registry()["held"]:
            self._registry(
                lambda r: {**r, "held": {k: v for k, v in r["held"].items() if k != session_id}}
            )
            self._cancel(f"session-commit-{session_id}")

    # -- idle, recovery, events --------------------------------------------

    async def close_if_idle(self, session_id: str) -> bool:
        """Close the session if it has been idle (no turn under way) for its idle
        period; otherwise re-arm its idle event. Returns whether it closed."""
        try:
            record = self._record(session_id)
        except SessionNotFoundError:
            return False
        if record["state"] != OPEN or record.get("turn") is not None:
            return False  # a turn under way is activity; its end re-arms the event
        due = float(record.get("last_activity", record["opened_at"])) + float(
            record["idle_seconds"]
        )
        if self.construct._clock() + 0.001 < due:
            self._arm_idle(session_id, record)
            return False
        try:
            await self.close(session_id, reason="idle")
        except SessionBusyError:
            return False
        return True

    async def recover(self, *, orphaned: bool = False) -> dict[str, list[str]]:
        """
        After a restart (or periodically): end as interrupted every turn whose lease
        has passed — with ``orphaned``, also every turn another process of this
        Construct began (a long-lived host that is the only process serving its
        state); close sessions idle long enough and re-arm the idle event of the
        others; retry held commits. Returns what it did.
        """
        done: dict[str, list[str]] = {"interrupted": [], "closed": [], "retried": []}
        now = self.construct._clock()
        registry = self.registry()
        for session_id in list(registry["open"]):
            try:
                record = self._record(session_id)
            except SessionNotFoundError:
                continue
            if record["state"] != OPEN:
                self._registry(
                    lambda r, s=session_id: {
                        **r,
                        "open": {k: v for k, v in r["open"].items() if k != s},
                    }
                )
                continue
            running = record.get("turn")
            if running is not None:
                stale = now > float(running["lease_until"]) or (
                    orphaned and running.get("owner") != self.instance
                )
                if stale:
                    if await self.recover_turn(session_id, int(running["seq"])):
                        done["interrupted"].append(session_id)
                    record = self._record(session_id)
                else:
                    self._schedule(
                        f"session-turn-{session_id}",
                        float(running["lease_until"]) + 1,
                        {EVENT: "session_turn", "task_id": session_id, "seq": running["seq"]},
                    )
                    continue
            if await self.close_if_idle(session_id):
                done["closed"].append(session_id)
        for session_id in list(registry["held"]):
            if await self.retry_commit(session_id) is not None:
                done["retried"].append(session_id)
        return done

    async def handle_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """
        The scheduled events of sessions: ``session_idle`` (close if idle long
        enough), ``session_turn`` (a turn's lease ended: end it as interrupted if
        still under way), ``session_commit`` (retry a held commit), ``session_settle``
        (the bound of an answer whose agent Task's commit was not read has passed),
        ``session_recover`` (``recover``), and ``session_close`` (close now).
        """
        kind = event.get(EVENT)
        session_id = str(event.get("task_id", ""))
        if kind == "session_idle":
            return {"closed": await self.close_if_idle(session_id)}
        if kind == "session_turn":
            try:
                record = self._record(session_id)
            except SessionNotFoundError:
                return {"recovered": False}
            running = record.get("turn")
            if running is None or int(running["seq"]) != int(event.get("seq", 0)):
                return {"recovered": False}
            if self.construct._clock() <= float(running["lease_until"]):
                self._schedule(
                    f"session-turn-{session_id}",
                    float(running["lease_until"]) + 1,
                    dict(event),
                )
                return {"recovered": False}
            return {"recovered": await self.recover_turn(session_id, int(running["seq"]))}
        if kind == "session_commit":
            closed = await self.retry_commit(session_id)
            return {"committed": closed is not None and not closed.commit_pending}
        if kind == "session_settle":
            turn = self.turn_record(session_id, int(event.get("seq", 0)))
            if turn is None:
                return {"uncommitted": False}
            turn = await self._settle(session_id, turn)
            return {"uncommitted": bool(turn.get("uncommitted"))}
        if kind == "session_recover":
            return await self.recover(orphaned=bool(event.get("orphaned")))
        if kind == "session_close":
            closed = await self.close(session_id, reason=str(event.get("reason", "closed")))
            return closed.to_json()
        raise ValueError(f"unknown event {kind!r}")

    # -- reading back ------------------------------------------------------

    async def _verified(self, system_uri: str, task_id: str, proof: Any) -> dict[str, Any]:
        commit = await self._agent_commit(system_uri, task_id, wait=0)
        if commit is None:
            return {"verified": None, "message": "not committed (yet)"}
        ok, message = verify_proof(proof, commit.proof_sketch)
        return {"verified": ok, "message": message, "cataloged_at": commit.cataloged_at_raw}

    async def _challenge(self, did: str, task_id: str, session_id: str) -> dict[str, Any]:
        """The full Proof of an agent Task, by a Challenge (§12.2), unverified."""
        construct = self.construct
        system = await construct.resolver.system(did)
        if not system.url:
            raise ATPError(f"{did} registered no url")
        payload = construct.client.challenge_request(task_id, did, caller_task_id=session_id)
        async with construct.http(system.url, 30.0) as http:
            response = await http.post(system.url, json=payload)
        data = response.json()
        if not isinstance(data, dict) or "result" not in data:
            raise ATPError(
                f"the Challenge of {task_id} was answered {data.get('error') if isinstance(data, dict) else data!r}"
            )
        result: dict[str, Any] = data["result"]
        return result

    async def history(
        self, session_id: str, *, proofs: bool = True, verify: bool = True
    ) -> dict[str, Any]:
        """
        A session read back: its state, its turns (as the ``turn_result`` events
        reported them), its index (from ``R``'s Proof once stored, else from the
        turns), and with ``proofs`` the Proofs: ``R``'s and each use's from the
        Construct's store, each agent Task's by a Challenge to the agent (an ATP
        agent), each verified against its commit with ``verify`` (the Construct as
        verifier of record).
        """
        construct = self.construct
        record = self._record(session_id)
        info = self.info(session_id).to_json()
        turns = self.turns(session_id)
        own = await construct.proofs.get_record(session_id)
        index = session_index(own) if own is not None else None
        if index is None:
            index = [
                {
                    "system_uri": t["agent_task"].get("system_uri"),
                    "task_id": t["agent_task"].get("task_id"),
                    **(
                        {"outcome": self._recorded_outcome(session_id, t)}
                        if t.get("uncommitted")
                        else {"proof_hash": t.get("proof_hash")}
                    ),
                }
                for t in turns
                if t.get("agent_task")
            ]
        result: dict[str, Any] = {
            "session": info,
            "index": index,
            "turns": [self._result(session_id, t, record) for t in turns],
        }
        if not proofs:
            return result
        uri = construct.system_uri
        own_entry: dict[str, Any] | None = None
        if own is not None:
            own_entry = {"proof": own}
            if verify:
                own_entry.update(await self._verified(uri, session_id, own))
        result["proof"] = own_entry
        use_entries = []
        for use in record["uses"]:
            use_id = use["task_id"]
            try:
                stored = await construct.proofs.get_record(use_id)
            except ATPError as e:
                use_entries.append({"use_id": use_id, "error": str(e)})
                continue
            entry: dict[str, Any] = {
                "use_id": use_id,
                "cmd": use.get("cmd"),
                "tool": use.get("tool"),
                "proof": stored,
            }
            if stored is not None and verify:
                entry.update(await self._verified(uri, use_id, stored))
            use_entries.append(entry)
        result["uses"] = use_entries
        agent_entries = []
        agent = AgentTarget(**record["agent"])
        for t in turns:
            task = t.get("agent_task")
            if not task or agent.did is None or t.get("uncommitted"):
                continue
            entry = {"seq": t["seq"], "task_id": task.get("task_id")}
            try:
                proof = await self._challenge(agent.did, task["task_id"], session_id)
                entry["proof"] = proof
                if verify:
                    entry.update(await self._verified(task["system_uri"], task["task_id"], proof))
            except (ATPError, httpx.HTTPError, ValueError) as e:
                entry["error"] = str(transport_security_error(e) or e)
            agent_entries.append(entry)
        result["agent_tasks"] = agent_entries
        return result


def _agent_system_uri(construct: Construct, agent: AgentTarget) -> str:
    """The system URI of an ATP agent, from its DID."""
    try:
        return system_uri_from_did(agent.did or "")
    except ValueError:
        return ""


def _integrity(dependency: Dependency) -> str | None:
    for evaluation in dependency.evaluations:
        if evaluation.evaluation_type == "integrity":
            return str(evaluation.evaluation_result)
    return None


__all__ = [
    "ClosedSession",
    "GrantNotPermittedError",
    "SESSION_CLASSIFICATION",
    "SessionBusyError",
    "SessionClosedError",
    "SessionError",
    "SessionFullError",
    "SessionInfo",
    "SessionNotFoundError",
    "Sessions",
    "Turn",
    "check_session_index",
    "session_index",
]
