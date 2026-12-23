"""
Sessions: a Task kept open across several invocations of its agent (spec v0.3 §8.5, "A
Task kept open", "Continuing an earlier Task", "Agents with token access"), with the
stand-in agents of examples/standin_agents.
"""

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from atp.construct import AgentTarget, ConstructApp, Grant, HttpRequest, TokenAccess
from atp.construct.local import FileObjectStore, LocalScheduler, SQLiteKeyValueStore
from atp.construct.runtime import Construct
from atp.construct.sessions import (
    SESSION_CLASSIFICATION,
    GrantNotPermittedError,
    SessionBusyError,
    SessionClosedError,
    SessionFullError,
    check_session_index,
    session_index,
)
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.hashing import compute_proof_hash
from atp.core.models import ProofSketch
from atp.core.streams import stream_chain, unstamp
from atp.core.verification import verify_proof

from ._world import EXCHANGE, MemoryStore
from .conftest import CONSTRUCT_HOST, StaticSecrets
from .test_link_and_listing import mcp_call

sys.path.insert(0, str(Path(__file__).parents[2] / "examples"))

from standin_agents.atp_agent import StandinAtpAgent  # noqa: E402
from standin_agents.common import ToolSpec  # noqa: E402
from standin_agents.token_agent import StandinTokenAgent  # noqa: E402

NOTES = "/notes/create"
CRM = "/crm/contacts/read"
NOTE_TOOL = ToolSpec(NOTES, "create_note", {"text": "{text}"})
AGENT_HOST = "agent.test"


def mount_app(router, host: str, app) -> None:
    """Serve an ``HttpApp`` at ``host``, its streamed answers chunk by chunk."""

    async def handler(request: httpx.Request) -> httpx.Response:
        answer = await app.handle(
            HttpRequest(request.method, request.url.path, dict(request.headers), request.content)
        )
        if answer.stream is None:
            return httpx.Response(answer.status, headers=answer.headers, content=answer.body)
        return httpx.Response(answer.status, headers=answer.headers, content=answer.stream)

    router.mount(host, handler)


@pytest.fixture
async def standin(router, exchange, gateway) -> StandinAtpAgent:
    from atp.core.keys import SigningKey

    key = SigningKey.generate()
    client = ATPClient(
        ATPConfig(
            api_key="test-key", exchange_url=EXCHANGE, signing_key=key, proof_ttl_seconds=3600
        )
    )
    agent = StandinAtpAgent(client, key, MemoryStore(), tool=NOTE_TOOL)
    await agent.start("standin", f"https://{AGENT_HOST}/")
    mount_app(router, AGENT_HOST, agent)
    return agent


def target(agent: StandinAtpAgent, transport: str = "http") -> AgentTarget:
    assert agent.client.did is not None
    return AgentTarget(did=agent.client.did, url=f"https://{AGENT_HOST}/", transport=transport)


async def run(turn) -> list[dict[str, Any]]:
    return [event async for event in turn]


def kinds(events: list[dict[str, Any]]) -> list[str]:
    return [e["type"] for e in events]


def committed_sketch(exchange, system_id: str, task_id: str) -> dict[str, Any]:
    found = exchange.sketch(system_id, task_id)
    assert found is not None, f"{task_id} is not committed"
    return found


# ---------------------------------------------------------------------------
# An ATP agent: turns, uses, the index
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("transport", ["http", "a2a"])
async def test_a_session_of_several_turns_records_its_agent_tasks_by_hash(
    gateway, standin, exchange, transport
):
    construct = gateway.construct
    info = await construct.open_session(
        target(standin, transport),
        [Grant(NOTES), Grant(CRM)],
        principal="member-1",
        classification=SESSION_CLASSIFICATION,
    )
    assert info.state == "open" and info.turn_count == 0 and info.principal == "member-1"
    session = info.task_id

    results = []
    for n in range(3):
        events = await run(construct.session_turn(session, f"note number {n}"))
        names = kinds(events)
        assert names[0] == "turn_opened" and names[-1] == "turn_result"
        assert "use_started" in names and "use_committed" in names
        assert names.index("use_started") < names.index("use_committed")
        messages = [e["message"] for e in events if e["type"] == "message"]
        result = events[-1]
        assert result["state"] == "answered", result
        assert result["verification"]["integrity"] == "verified"
        assert result["verification"]["stream_mismatch"] is None
        assert result["verification"]["omitted"] == {}
        assert isinstance(result["agent_task"]["proof_hash"], str)
        # The principal's check of the stream it was forwarded: T is R, seq from 1.
        binding = "a2a" if transport == "a2a" else "http"
        assert result["atp_metadata"]["responder_task_id"] == session
        assert result["atp_metadata"]["stream"]["count"] == len(messages) > 0
        clean = [unstamp(m, binding) for m in messages]
        assert [member["seq"] for _, member in clean] == list(range(1, len(messages) + 1))
        assert result["atp_metadata"]["stream"]["chain"] == stream_chain(
            session, [m for m, _ in clean]
        )
        (committed_use,) = [e for e in events if e["type"] == "use_committed"]
        assert committed_use["committed"] and committed_use["cmd"] == NOTES
        assert committed_use["request"]["type"] == "mcp/tools-call"
        assert committed_use["outcome"]["status"] == "success"
        assert result["uses"] == [
            {"use_id": committed_use["use_id"], "committed": True, "commit_pending": False}
        ]
        results.append(result)

    agent_tasks = [r["agent_task"]["task_id"] for r in results]
    # Each agent Task lists the one before it and the use it caused (§8.5).
    a2 = committed_sketch(exchange, standin.client.system_id, agent_tasks[1])
    assert [d["task_id"] for d in a2["dependencies"]] == [
        agent_tasks[0],
        results[1]["uses"][0]["use_id"],
    ]

    closed = await construct.close_session(session)
    assert not closed.commit_pending and closed.held == []
    r = committed_sketch(exchange, construct.system_id, session)
    uses = [res["uses"][0]["use_id"] for res in results]
    assert [d["task_id"] for d in r["dependencies"]] == [*agent_tasks, uses[-1]]
    assert all(
        d["evaluations"][0]["evaluation_result"] == "verified" for d in r["dependencies"][:3]
    )
    # The uses form one chain: U1 [R], U2 [R, U1], U3 [R, U2].
    for k, use in enumerate(uses):
        expected = [session] + ([uses[k - 1]] if k else [])
        assert [
            d["task_id"]
            for d in committed_sketch(exchange, construct.system_id, use)["dependencies"]
        ] == expected
    proof = await construct.proofs.get_record(session)
    assert proof is not None
    assert proof["atp_metadata"]["classification"]["ontology"]["capabilities"] == ["conversational"]
    assert proof["invocation"]["input"] == {
        "parts": [],
        "agent": standin.client.did,
        "capability": [{"cmd": NOTES, "pol": []}, {"cmd": CRM, "pol": []}],
    }
    # The index aiquilibria-desktop records: outcome.result.response.tasks.
    assert proof["outcome"] == {
        "result": {
            "response": {
                "tasks": [
                    {
                        "system_uri": standin.system_uri,
                        "task_id": a,
                        "proof_hash": compute_proof_hash(
                            ProofSketch.model_validate(
                                committed_sketch(exchange, standin.client.system_id, a)
                            )
                        ),
                    }
                    for a in agent_tasks
                ]
            },
            "actions": [],
        },
        "status": "success",
        "error": None,
    }
    turns = [
        {"system_uri": standin.system_uri, "task_id": a, "proof_hash": t["proof_hash"]}
        for a, t in zip(agent_tasks, session_index(proof) or [], strict=True)
    ]
    assert check_session_index(proof, turns) is None
    assert verify_proof(proof, ProofSketch.model_validate(r))[0]
    assert construct.session_info(session).state == "closed"
    assert exchange.assessments == []


async def test_no_call_is_served_between_turns_or_after_close(gateway, standin, exchange):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    begun = await construct.begin_turn(session, "first")
    chain = begun.opened.delegations
    assert [d.atp_meta["root_task_id"] for d in chain] == [session]
    assert all(d.exp <= begun.deadline for d in chain)
    await run(begun.events())

    # The delegation of the turn that ended is served no longer (§8.5).
    from .conftest import Participant

    holder = Participant("holder")
    holder.key = standin.key
    holder.client = standin.client
    status, body = await mcp_call(gateway, holder, chain, NOTES, "create_note", {"text": "x"})
    assert body["error"]["code"] == -32007, body
    assert "no invocation of the agent is under way" in body["error"]["message"]

    await construct.close_session(session)
    with pytest.raises(SessionClosedError):
        await construct.begin_turn(session, "again")


async def test_a_turns_access_is_within_the_sessions_capability(gateway, standin):
    construct = gateway.construct
    session = (
        await construct.open_session(
            target(standin), [Grant(NOTES, pol=[["==", ".name", "create_note"]])]
        )
    ).task_id
    with pytest.raises(GrantNotPermittedError):
        await construct.begin_turn(session, "x", grants=[Grant(CRM)])
    with pytest.raises(GrantNotPermittedError):  # drops the session's policy: wider
        await construct.begin_turn(session, "x", grants=[Grant(NOTES)])
    narrower = Grant(NOTES, pol=[["==", ".name", "create_note"], ["like", ".arguments.text", "n*"]])
    begun = await construct.begin_turn(session, "note", grants=[narrower])
    events = await run(begun.events())
    assert events[-1]["state"] == "answered"
    assert [d.pol for d in begun.opened.delegations] == [narrower.pol]


async def test_one_turn_at_a_time_and_a_cap_on_turns(make_gateway, router, standin):
    gateway = await make_gateway("capped", max_session_turns=1)
    from atp.construct import asgi

    router.mount_asgi(CONSTRUCT_HOST, asgi(gateway.app))
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    begun = await construct.begin_turn(session, "one")
    with pytest.raises(SessionBusyError):
        await construct.begin_turn(session, "two")
    with pytest.raises(SessionBusyError):
        await construct.close_session(session)
    await run(begun.events())
    with pytest.raises(SessionFullError):
        await construct.begin_turn(session, "two")


# ---------------------------------------------------------------------------
# Continuation, idle close, explicit close
# ---------------------------------------------------------------------------


async def test_a_session_continued_lists_the_earlier_task_first(gateway, standin, exchange):
    construct = gateway.construct
    first = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    one = await run(construct.session_turn(first, "before"))
    # The earlier session is closed before the new one opens (§8.5).
    second = (
        await construct.open_session(target(standin), [Grant(NOTES)], continues=first)
    ).task_id
    info = construct.session_info(first)
    assert info.state == "closed" and info.close_reason == "continued"
    assert info.continued_by == second
    assert construct.session_info(second).continues == first
    two = await run(construct.session_turn(second, "after"))
    await construct.close_session(second)
    r2 = committed_sketch(exchange, construct.system_id, second)
    assert [d["task_id"] for d in r2["dependencies"]] == [
        first,
        two[-1]["agent_task"]["task_id"],
        two[-1]["uses"][0]["use_id"],
    ]
    # The use chain of R' is its own: its first use depends on R' only.
    first_use = committed_sketch(exchange, construct.system_id, two[-1]["uses"][0]["use_id"])
    assert [d["task_id"] for d in first_use["dependencies"]] == [second]
    assert one[-1]["agent_task"]["task_id"] in [
        d["task_id"] for d in committed_sketch(exchange, construct.system_id, first)["dependencies"]
    ]


async def test_idle_close_by_the_scheduled_event(gateway, standin, exchange, clock):
    construct = gateway.construct
    session = (
        await construct.open_session(target(standin), [Grant(NOTES)], idle_seconds=300)
    ).task_id
    assert f"session-idle-{session}" in gateway.scheduler.pending
    await run(construct.session_turn(session, "hello"))
    # Re-armed at the turn's end: 300 s from then.
    at, event = gateway.scheduler.pending[f"session-idle-{session}"]
    assert event == {"atp_construct": "session_idle", "task_id": session}
    assert at >= clock() + 299
    clock.advance(200)
    assert await gateway.scheduler.run_due() == 0
    clock.advance(101)
    assert await gateway.scheduler.run_due() == 1
    info = construct.session_info(session)
    assert info.state == "closed" and info.close_reason == "idle"
    assert construct.is_committed(session)
    committed_sketch(exchange, construct.system_id, session)


async def test_idle_is_not_counted_while_a_turn_is_under_way(gateway, standin, clock):
    construct = gateway.construct
    session = (
        await construct.open_session(target(standin), [Grant(NOTES)], idle_seconds=1)
    ).task_id
    standin.gate = asyncio.Event()
    begun = await construct.begin_turn(session, "slow")
    assert f"session-idle-{session}" not in gateway.scheduler.pending
    events = begun.events()
    assert (await events.__anext__())["type"] == "turn_opened"
    # The idle event, if it fires during the turn, closes nothing.
    assert await construct.sessions.handle_event(
        {"atp_construct": "session_idle", "task_id": session}
    ) == {"closed": False}
    standin.gate.set()
    rest = [e async for e in events]
    assert rest[-1]["state"] == "answered"
    assert construct.session_info(session).state == "open"


async def test_an_event_closes_a_session_through_handle_event(gateway, standin, exchange):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    await run(construct.session_turn(session, "hi"))
    answer = await gateway.app.handle_event({"atp_construct": "session_close", "task_id": session})
    assert answer["commit_pending"] is False
    assert answer["task_id"] == session
    committed_sketch(exchange, construct.system_id, session)


# ---------------------------------------------------------------------------
# Stop, restart, held commit
# ---------------------------------------------------------------------------


async def test_stop_mid_turn_interrupts_the_answer_and_the_session_continues(
    gateway, standin, exchange
):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    standin.gate = asyncio.Event()
    begun = await construct.begin_turn(session, "never finished")
    events = begun.events()
    seen = []
    async for event in events:
        seen.append(event)
        if event["type"] == "use_committed":
            # The stop arrives in another request: a flag in the session's record.
            assert await construct.stop_turn(session)
    result = seen[-1]
    assert result["type"] == "turn_result" and result["state"] == "interrupted"
    assert result["error"] == {
        "code": "stream_interrupted",
        "message": "the principal stopped the answer",
    }
    assert result["agent_task"] is None  # the agent named no Task: not in the index
    assert construct.session_info(session).turn is None
    standin.gate = None
    after = await run(construct.session_turn(session, "next"))
    assert after[-1]["state"] == "answered"
    await construct.close_session(session)
    proof = await construct.proofs.get_record(session)
    assert [t["task_id"] for t in session_index(proof) or []] == [
        after[-1]["agent_task"]["task_id"]
    ]
    # The interrupted turn's use is on R's chain all the same.
    assert construct.task_record(session)["uses"][0]["task_id"] == seen[-1]["uses"][0]["use_id"]


async def test_a_principal_that_goes_away_interrupts_the_turn(gateway, standin):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    standin.gate = asyncio.Event()
    events = construct.session_turn(session, "bye")
    async for event in events:
        if event["type"] == "use_committed":
            break
    await events.aclose()
    turn = construct.sessions.turn_record(session, 1)
    assert turn["state"] == "interrupted"
    assert turn["error"]["message"] == "the principal disconnected"
    assert construct.session_info(session).state == "open"


async def second_instance(gateway, clock) -> Construct:
    """Another process of the same Construct, on the same state (a restart)."""
    old = gateway.construct
    construct = Construct(
        client=old.client,
        signer=old.signer,
        kv=gateway.kv,
        objects=gateway.objects,
        secrets=StaticSecrets({}),
        scheduler=LocalScheduler(auto=False, clock=clock),
        routes=old.routes,
        settings=old.settings,
        clock=clock,
    )
    construct.url = old.url
    return construct


async def test_a_restart_mid_turn_ends_it_as_interrupted_and_the_session_continues(
    gateway, standin, router, clock, exchange
):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    standin.gate = asyncio.Event()
    events = construct.session_turn(session, "crash")
    async for event in events:
        if event["type"] == "use_committed":
            break
    # The process stops here (its generator is never resumed). A new one starts.
    restarted = await second_instance(gateway, clock)
    from atp.construct import asgi

    router.mount_asgi(CONSTRUCT_HOST, asgi(ConstructApp(restarted)))
    done = await restarted.sessions.recover(orphaned=True)
    assert done["interrupted"] == [session]
    turn = restarted.sessions.turn_record(session, 1)
    assert turn["state"] == "interrupted"
    assert turn["error"]["message"] == "the Construct stopped during the invocation"
    standin.gate = None
    after = await run(restarted.session_turn(session, "resumed"))
    assert after[-1]["state"] == "answered" and after[-1]["seq"] == 2
    await restarted.close_session(session)
    committed_sketch(exchange, construct.system_id, session)
    await events.aclose()  # the old generator: its turn already ended
    assert restarted.sessions.turn_record(session, 1)["state"] == "interrupted"


async def test_a_turns_lease_ends_by_the_scheduled_event(gateway, standin, clock):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    begun = await construct.begin_turn(session, "lost", deadline_seconds=60)
    name = f"session-turn-{session}"
    at, event = gateway.scheduler.pending[name]
    assert event == {"atp_construct": "session_turn", "task_id": session, "seq": 1}
    clock.advance(62)
    assert await gateway.scheduler.run_due() >= 1
    assert construct.sessions.turn_record(session, 1)["state"] == "interrupted"
    assert construct.session_info(session).turn is None
    assert begun.seq == 1


async def test_rs_commit_is_held_until_every_proof_hash_is_readable(
    gateway, standin, exchange, router, clock
):
    construct = gateway.construct
    hidden: set[str] = set()
    original = router.handlers["exchange.test"]

    async def hiding(request: httpx.Request) -> httpx.Response:
        # The agent's commits are not readable yet (a lagging read, say).
        if request.method == "GET" and any(f"/{s}/tasks/" in request.url.path for s in hidden):
            return httpx.Response(404, json={"error": "no commit"})
        return await original(request)

    router.mount("exchange.test", hiding)
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    hidden.add(standin.client.system_id)
    events = await run(construct.session_turn(session, "lagging"))
    result = events[-1]
    assert result["state"] == "answered"
    assert result["agent_task"]["proof_hash"] is None
    assert result["verification"]["integrity"] == "pending"

    closed = await construct.close_session(session)
    assert closed.commit_pending and closed.held == [result["agent_task"]["task_id"]]
    assert exchange.sketch(construct.system_id, session) is None  # never a null hash
    state = construct.commit_state(session)
    assert state["state"] == "pending" and state["held"] == closed.held
    assert construct.sessions.registry()["held"].keys() == {session}

    hidden.clear()
    clock.advance(5)
    await gateway.scheduler.run_due()
    r = committed_sketch(exchange, construct.system_id, session)
    proof = await construct.proofs.get_record(session)
    (entry,) = session_index(proof) or []
    assert isinstance(entry["proof_hash"], str)
    assert entry["proof_hash"] == compute_proof_hash(
        ProofSketch.model_validate(
            committed_sketch(exchange, standin.client.system_id, entry["task_id"])
        )
    )
    assert r["dependencies"][0]["evaluations"][0]["evaluation_result"] == "verified"
    assert construct.sessions.registry()["held"] == {}


def integrity_of(dependency: dict[str, Any]) -> str | None:
    for e in dependency.get("evaluations") or []:
        if e["evaluation_type"] == "integrity":
            return str(e["evaluation_result"])
    return None


async def test_an_agent_task_never_committed_is_recorded_as_received_and_r_commits(
    gateway, standin, exchange, clock
):
    """§8.5, "An agent Task that is not committed": the agent answers turn 2 without
    committing; after the bound R records that answer as received, lists the Task with
    Integrity compromised, reports it, and is committed. A late commit changes nothing."""
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    first = (await run(construct.session_turn(session, "one")))[-1]
    events = await run(construct.session_turn(session, "two [nocommit]"))
    second = events[-1]
    assert second["state"] == "answered"
    assert second["agent_task"]["proof_hash"] is None and not second["uncommitted"]
    assert second["verification"]["integrity"] == "pending"
    uncommitted = second["agent_task"]["task_id"]
    assert standin.uncommitted == [uncommitted]
    third = (await run(construct.session_turn(session, "three")))[-1]
    assert third["verification"]["integrity"] == "verified"

    # Closed before the bound: held, never with a null hash.
    closed = await construct.close_session(session)
    assert closed.commit_pending and closed.held == [uncommitted]
    assert exchange.sketch(construct.system_id, session) is None

    # The bound passes: the turn is uncommitted and R is committed.
    clock.advance(construct.settings.agent_commit_seconds + 1)
    await gateway.scheduler.run_due()
    r = committed_sketch(exchange, construct.system_id, session)
    proof = await construct.proofs.get_record(session)
    index = session_index(proof) or []
    assert [set(e) for e in index] == [
        {"system_uri", "task_id", "proof_hash"},
        {"system_uri", "task_id", "outcome"},
        {"system_uri", "task_id", "proof_hash"},
    ]
    recorded = index[1]["outcome"]
    assert recorded["status"] == "success"
    assert recorded["result"]["response"]["text"] == "Echo: two [nocommit]"
    assert recorded["stream"] and all("message" in m for m in recorded["stream"])
    deps = r["dependencies"]
    assert [d["task_id"] for d in deps[:3]] == [
        first["agent_task"]["task_id"],
        uncommitted,
        third["agent_task"]["task_id"],
    ]
    assert [integrity_of(d) for d in deps[:3]] == ["verified", "compromised", "verified"]
    assert any(
        a["assessed_task_id"] == uncommitted
        and a["assessment"] == "compromised"
        and a["assessor_task_id"] == session
        for a in exchange.assessments
    )
    turns = [
        {
            "system_uri": t["agent_task"]["system_uri"],
            "task_id": t["agent_task"]["task_id"],
            **({"outcome": recorded} if t.get("uncommitted") else {"proof_hash": t["proof_hash"]}),
        }
        for t in construct.sessions.turns(session)
    ]
    assert check_session_index(proof, turns) is None
    # A null or missing hash, or an entry with both, is refused.
    forged = json.loads(json.dumps(proof))
    forged["outcome"]["result"]["response"]["tasks"][1]["proof_hash"] = "0" * 64
    assert check_session_index(forged, turns) is not None
    forged["outcome"]["result"]["response"]["tasks"][1].pop("outcome")
    assert check_session_index(forged, turns) is not None
    history = await construct.sessions.history(session, proofs=False)
    assert [t["uncommitted"] for t in history["turns"]] == [False, True, False]
    assert history["turns"][1]["response"]["text"] == "Echo: two [nocommit]"

    # A late commit of the agent's Task does not change R.
    stored = await standin.store.get(uncommitted)
    await standin.client.create_commit(standin.client.system_id, uncommitted, stored.to_sketch())
    assert exchange.sketch(standin.client.system_id, uncommitted) is not None
    assert await construct.close_session(session) is not None
    assert committed_sketch(exchange, construct.system_id, session) == r


async def test_an_answer_whose_commit_arrives_within_the_bound_is_verified(
    gateway, standin, exchange, clock
):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    result = (await run(construct.session_turn(session, "late [nocommit]")))[-1]
    task_id = result["agent_task"]["task_id"]
    stored = await standin.store.get(task_id)
    await standin.client.create_commit(standin.client.system_id, task_id, stored.to_sketch())
    closed = await construct.close_session(session)
    assert not closed.commit_pending
    proof = await construct.proofs.get_record(session)
    (entry,) = session_index(proof) or []
    assert set(entry) == {"system_uri", "task_id", "proof_hash"}
    r = committed_sketch(exchange, construct.system_id, session)
    assert integrity_of(r["dependencies"][0]) == "verified"


async def test_a_single_invocation_r_commits_when_the_agent_never_does(
    gateway, standin, exchange, clock
):
    """§8.5 step 6, the same rule for an R that invokes its agent once."""
    from datetime import UTC, datetime, timedelta

    construct = gateway.construct
    construct.settings.agent_commit_seconds = 0.3
    closed = await construct.run_task(
        target(standin),
        "once [nocommit]",
        [Grant(NOTES)],
        deadline=datetime.fromtimestamp(clock(), tz=UTC) + timedelta(seconds=60),
    )
    assert closed.agent_uncommitted and not closed.commit_pending
    r = committed_sketch(exchange, construct.system_id, closed.task_id)
    assert r["dependencies"][0]["task_id"] == closed.agent_task_id == standin.uncommitted[0]
    assert integrity_of(r["dependencies"][0]) == "compromised"
    assert closed.outcome["result"]["response"]["text"] == "Echo: once [nocommit]"
    assert any(a["assessed_task_id"] == closed.agent_task_id for a in exchange.assessments)


# ---------------------------------------------------------------------------
# An agent with token access
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("transport", ["http", "a2a"])
async def test_a_token_agents_session_records_its_answers_as_received(
    gateway, router, exchange, transport
):
    construct = gateway.construct
    bot = StandinTokenAgent(tool=NOTE_TOOL)
    mount_app(router, "bot.test", bot)
    agent = AgentTarget(
        url="https://bot.test/", transport=transport, token=TokenAccess("Support bot")
    )
    session = (await construct.open_session(agent, [Grant(NOTES)])).task_id
    results = []
    tokens = []
    for n in range(2):
        events = await run(construct.session_turn(session, f"hello {n}"))
        result = events[-1]
        assert result["state"] == "answered", result
        assert result["agent_task"] is None and result["verification"]["omitted"] == {}
        assert "use_committed" in kinds(events)
        results.append(result)
        servers = bot.requests[-1].metadata["mcp_servers"]
        tokens.append(servers[0]["authorization_token"])
    assert tokens[0] != tokens[1]  # a fresh token for each invocation

    # Between turns the token is refused.
    from .test_tokens import token_call

    status, _ = await token_call(gateway, tokens[1], NOTES, "create_note", {"text": "late"})
    assert status == 401

    await construct.close_session(session)
    r = committed_sketch(exchange, construct.system_id, session)
    last_use = results[-1]["uses"][0]["use_id"]
    assert [d["task_id"] for d in r["dependencies"]] == [last_use]
    proof = await construct.proofs.get_record(session)
    assert proof["invocation"]["input"] == {
        "label": "Support bot",
        "permitted": [{"cmd": NOTES, "pol": []}],
        "parts": [],
    }
    answers = proof["outcome"]["result"]["response"]["answers"]
    assert len(answers) == 2
    for n, answer in enumerate(answers):
        assert answer["permitted"] == [{"cmd": NOTES, "pol": []}]
        assert answer["outcome"]["status"] == "success"
        final = answer["outcome"]["result"]["response"]
        # Over A2A the answer as received is the JSON-RPC response that ended the stream.
        text = final["text"] if transport == "http" else final["result"]["parts"][0]["text"]
        assert text == f"Echo: hello {n}"
        stream = answer["outcome"]["stream"]
        assert [e["seq"] for e in stream] == list(range(1, len(stream) + 1)) and stream
    raw = json.dumps(proof)
    assert all(t not in raw for t in tokens)  # never the token itself


async def test_a_token_agents_turn_after_a_restart_keeps_what_was_received(
    gateway, router, clock, exchange
):
    construct = gateway.construct
    bot = StandinTokenAgent(tool=NOTE_TOOL)
    bot.gate = asyncio.Event()
    mount_app(router, "bot.test", bot)
    agent = AgentTarget(url="https://bot.test/", token=TokenAccess("Support bot"))
    session = (await construct.open_session(agent, [Grant(NOTES)])).task_id
    events = construct.session_turn(session, "cut")
    received = 0
    async for event in events:
        if event["type"] == "message":
            # Over HTTP the last event is the answer: an event is forwarded once the
            # next arrives, so the first comes after the tool's result.
            received += 1
            break
    restarted = await second_instance(gateway, clock)
    # Recovery through the stored stream (as recover_streams finds it at startup).
    assert f"{session}.turn1" in restarted.streams.open()
    await restarted.recover_streams()  # lease not over: scheduled, nothing yet
    assert restarted.sessions.turn_record(session, 1)["state"] == "running"
    done = await restarted.sessions.recover(orphaned=True)
    assert done["interrupted"] == [session]
    answer = restarted.sessions.answer(session, 1)
    assert answer["outcome"]["error"]["code"] == "stream_interrupted"
    assert len([e for e in answer["outcome"]["stream"] if "seq" in e]) == received
    await events.aclose()
    bot.gate.set()
    await restarted.close_session(session)
    proof = await restarted.proofs.get_record(session)
    assert proof["outcome"]["result"]["response"]["answers"][0] == answer


# ---------------------------------------------------------------------------
# Reading a session back
# ---------------------------------------------------------------------------


async def test_history_reads_the_index_and_verifies_every_proof(gateway, standin, exchange):
    construct = gateway.construct
    session = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
    for text in ("a", "b"):
        await run(construct.session_turn(session, text))
    await construct.close_session(session)
    history = await construct.session_history(session)
    assert history["session"]["state"] == "closed"
    assert len(history["index"]) == 2 and all(
        isinstance(e["proof_hash"], str) for e in history["index"]
    )
    assert [t["seq"] for t in history["turns"]] == [1, 2]
    assert history["proof"]["verified"] is True
    assert [u["verified"] for u in history["uses"]] == [True, True]
    assert [a["verified"] for a in history["agent_tasks"]] == [True, True]
    assert history["agent_tasks"][0]["proof"]["outcome"]["result"]["response"]["text"] == "Echo: a"


def test_check_session_index_refuses_a_null_hash():
    proof = {
        "outcome": {
            "result": {
                "response": {"tasks": [{"system_uri": "s", "task_id": "t", "proof_hash": None}]}
            }
        },
        "dependencies": [{"system_uri": "s", "task_id": "t"}],
    }
    reason = check_session_index(proof, [{"system_uri": "s", "task_id": "t", "proof_hash": None}])
    assert reason is not None and "without a proof_hash" in reason


@pytest.mark.parametrize("bad", ["", "sha256:" + "a" * 64, "A" * 64, "a" * 63, "g" * 64])
def test_check_session_index_refuses_a_malformed_hash(bad):
    proof = {
        "outcome": {
            "result": {
                "response": {"tasks": [{"system_uri": "s", "task_id": "t", "proof_hash": bad}]}
            }
        },
        "dependencies": [{"system_uri": "s", "task_id": "t"}],
    }
    reason = check_session_index(proof, [{"system_uri": "s", "task_id": "t", "proof_hash": bad}])
    assert reason is not None and "64 lowercase hexadecimal digits" in reason


async def test_sessions_on_the_local_backend_survive_a_new_store_handle(tmp_path, clock):
    kv = SQLiteKeyValueStore(tmp_path / "kv.db", clock=clock)
    kv.put("sessions", {"open": {"x": 1.0}, "held": {}}, expect=None)
    again = SQLiteKeyValueStore(tmp_path / "kv.db", clock=clock)
    assert again.get("sessions").value["open"] == {"x": 1.0}
    assert FileObjectStore(tmp_path / "objects")  # the Proof store is files


async def test_the_lambda_handler_delivers_the_idle_event(gateway, standin, clock, exchange):
    pytest.importorskip("boto3")
    from atp.construct import aws

    construct = gateway.construct
    session = (
        await construct.open_session(target(standin), [Grant(NOTES)], idle_seconds=60)
    ).task_id
    # The one-time schedule fires with the event as its input (EventBridge Scheduler).
    _, event = gateway.scheduler.pending[f"session-idle-{session}"]
    assert await aws.handle_lambda_event(dict(event), gateway.app) == {"closed": False}
    clock.advance(61)
    assert await aws.handle_lambda_event(dict(event), gateway.app) == {"closed": True}
    committed_sketch(exchange, construct.system_id, session)


def test_a_standin_agent_serves_tls_with_ml_kem_only(tmp_path):
    """examples/standin_agents/token_agent.py as a process with --tls-cert: an answer over
    TLS 1.3 with X25519MLKEM768, and the alert insufficient_security for a client that
    offers no ML-KEM group (spec §7.7)."""
    pytest.importorskip("uvicorn")
    import socket
    import ssl
    import subprocess
    import time

    from atp.core.transport import pq_ssl_context
    from tests._tls import write_certificate

    from ._served import free_port

    key, cert = write_certificate(tmp_path)
    port = free_port()
    script = Path(__file__).parents[2] / "examples" / "standin_agents" / "token_agent.py"
    process = subprocess.Popen(
        [
            sys.executable,
            str(script),
            "--port",
            str(port),
            "--tls-cert",
            cert,
            "--tls-key",
            key,
            "--delay",
            "0",
            "--log-level",
            "warning",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    url = f"https://localhost:{port}/"
    try:
        verify = pq_ssl_context(cafile=cert)
        until = time.monotonic() + 30
        while True:
            try:
                answer = httpx.post(url, json={"query": "over TLS"}, timeout=5, verify=verify)
                break
            except httpx.HTTPError:
                if time.monotonic() > until or process.poll() is not None:
                    raise
                time.sleep(0.2)
        assert answer.json() == {"text": "Echo: over TLS"}
        classical = ssl.create_default_context(cafile=cert)
        classical.minimum_version = ssl.TLSVersion.TLSv1_3
        classical.set_groups("X25519")
        with socket.create_connection(("localhost", port), timeout=5) as raw:
            with pytest.raises(ssl.SSLError) as refused:
                classical.wrap_socket(raw, server_hostname="localhost").do_handshake()
        assert refused.value.reason == "TLSV1_ALERT_INSUFFICIENT_SECURITY"
    finally:
        process.terminate()
        process.wait(timeout=10)
