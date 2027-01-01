"""Store, then commit: with a ``ProofReplica``, every Proof — each call's and ``R``'s —
is stored in the replica before its Proof Sketch is committed; when the ``put`` fails
nothing is committed and the call fails; the ``put`` and the commit are then retried."""

import asyncio
import json

import pytest

from atp.construct import (
    Grant,
    McpProxy,
    ProofNotReplicatedError,
    ReplicaError,
    Route,
)
from atp.core.proof import new_task_id

from ._streaming import StreamingMcp, log
from .conftest import agent_target
from .test_runtime import call, deadline, open_crm, sketch
from .test_streaming import parse, read_all, start_call
from .test_tokens import bot, token_call

SH = "/sh"


class Replica:
    """A ``ProofReplica`` that notes, for each ``put``, whether the Task was committed."""

    def __init__(self, exchange, construct):
        self.exchange = exchange
        self.construct = construct
        self.puts: list[tuple[str, bytes]] = []
        self.attempts = 0
        self.committed_at_put: dict[str, bool] = {}
        self.commits_at_put: dict[str, int] = {}
        self.failing = False
        self.error = ReplicaError("the replica is unreachable")

    async def put(self, task_id: str, proof: bytes) -> None:
        self.attempts += 1
        committed = self.exchange.sketch(self.construct.system_id, task_id) is not None
        self.committed_at_put.setdefault(task_id, committed)
        self.commits_at_put.setdefault(task_id, len(self.exchange.commit_order))
        if self.failing:
            raise self.error
        self.puts.append((task_id, proof))

    @property
    def stored(self) -> dict[str, bytes]:
        return dict(self.puts)


@pytest.fixture
async def world(make_gateway, router, exchange):
    upstream = StreamingMcp([])
    router.mount("sh.test", upstream)
    gateway = await make_gateway(routes=[Route(SH, McpProxy("https://sh.test/mcp"))])
    replica = Replica(exchange, gateway.construct)
    gateway.construct.replica = replica
    return gateway, upstream, replica


async def open_token(gateway, clock) -> tuple[str, str]:
    opened = await gateway.construct.open_task(
        bot(), {"q": "work"}, [Grant(SH)], deadline=deadline(clock)
    )
    return opened.task_id, opened.access.token


def commits(exchange, construct) -> list[str]:
    return [t for s, t in exchange.commit_order if s == construct.system_id]


# ---------------------------------------------------------------------------
# Calls
# ---------------------------------------------------------------------------


async def test_a_call_is_replicated_before_it_is_committed(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)

    status, answer = await token_call(gateway, token, SH, "run", {})

    assert status == 200
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]
    assert [task for task, _ in replica.puts] == [use_id]
    assert replica.committed_at_put[use_id] is False  # stored there first
    sketch(exchange, gateway.construct.system_id, use_id)  # then committed
    # The bytes are the Proof exactly as stored, which a Challenge is answered from.
    replicated = replica.stored[use_id]
    assert replicated == gateway.objects.get(gateway.construct.proofs.key(use_id))
    assert json.loads(replicated) == await gateway.construct.proofs.get_record(use_id)
    challenged = await gateway.app.challenges.proof_store.get_record(use_id)
    assert json.loads(replicated) == challenged


async def test_a_call_whose_put_fails_is_not_committed_and_the_call_fails(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = ["result"]
    task_id, token = await open_token(gateway, clock)
    replica.failing = True

    status, answer = await token_call(gateway, token, SH, "run", {})

    # A clear, retryable error, and no result.
    assert "result" not in answer
    assert answer["error"]["code"] == -32603
    assert "could not be stored in the Proof replica" in answer["error"]["message"]
    assert "nothing was committed" in answer["error"]["message"]
    [use] = gateway.construct.task_record(task_id)["uses"]
    use_id = use["task_id"]
    assert replica.attempts > 1  # retried while the call was held
    assert commits(exchange, gateway.construct) == []  # the commit was never sent
    state = gateway.construct.commit_state(use_id)
    assert state["state"] == "pending" and state["replicated"] is False
    assert "commit-" + use_id in gateway.scheduler.pending

    # Still failing: still nothing committed.
    clock.advance(1)
    await gateway.scheduler.run_due()
    assert commits(exchange, gateway.construct) == []

    # The replica is back: stored there, then committed.
    replica.failing = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert [task for task, _ in replica.puts] == [use_id]
    assert replica.committed_at_put[use_id] is False
    assert commits(exchange, gateway.construct) == [use_id]
    assert gateway.construct.is_committed(use_id)


async def test_a_failed_put_over_http_is_503(gateway, agent, exchange, clock):
    replica = Replica(exchange, gateway.construct)
    replica.failing = True
    gateway.construct.replica = replica
    opened = await open_crm(gateway, agent, clock)

    status, body = await call(gateway, agent, opened.delegations, clock=clock)

    assert status == 503
    assert body["error"]["code"] == -32603 and "outcome" not in body
    assert commits(exchange, gateway.construct) == []


async def test_an_put_the_replica_refuses_is_not_retried_while_held(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)
    replica.failing = True
    replica.error = ReplicaError("answered 403", retryable=False)

    _, answer = await token_call(gateway, token, SH, "run", {})

    assert answer["error"]["code"] == -32603 and replica.attempts == 1
    assert commits(exchange, gateway.construct) == []


async def test_an_put_that_fails_once_is_retried_within_the_hold(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)
    original = replica.put
    failures = [ReplicaError("502"), RuntimeError("a replica's own bug")]

    async def flaky(task_id: str, proof: bytes) -> None:
        if failures:
            raise failures.pop()
        await original(task_id, proof)

    replica.put = flaky

    status, answer = await token_call(gateway, token, SH, "run", {})

    assert status == 200 and "result" in answer
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]
    assert replica.committed_at_put[use_id] is False
    assert commits(exchange, gateway.construct) == [use_id]


async def test_a_pending_commit_is_not_stored_twice(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)
    exchange.down = True

    _, answer = await token_call(gateway, token, SH, "run", {})

    meta = answer["result"]["_meta"]["atp/response"]["atp_metadata"]
    assert meta["commit_pending"] is True  # replicated; the Exchange is the one that failed
    use_id = meta["responder_task_id"]
    exchange.down = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert gateway.construct.is_committed(use_id)
    assert replica.attempts == 1


# ---------------------------------------------------------------------------
# Streamed calls
# ---------------------------------------------------------------------------


async def test_a_streamed_call_is_replicated_before_its_final_message(world, clock, exchange):
    gateway, upstream, replica = world
    release = asyncio.Event()
    upstream.script = [log("one"), log("two"), release, "result"]
    _, token = await open_token(gateway, clock)
    response = await start_call(gateway, token)
    assert response.stream is not None

    # Intermediate messages are forwarded before anything reaches the replica or is committed.
    for _ in range(2):
        _, message = parse(await response.stream.__anext__())
        assert message["method"] == "notifications/message"
        assert replica.puts == [] and commits(exchange, gateway.construct) == []
    release.set()
    _, final = parse(await response.stream.__anext__())

    # The final message comes after the put and the commit, in that order.
    assert "result" in final
    [(use_id, replicated)] = replica.puts
    assert replica.committed_at_put[use_id] is False
    assert commits(exchange, gateway.construct) == [use_id]
    assert final["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"] == use_id
    assert [e["seq"] for e in json.loads(replicated)["outcome"]["stream"]] == [1, 2]
    assert gateway.construct.streams.open() == {}


async def test_a_streamed_call_whose_put_fails_gets_no_final_result(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = [log("one"), "result"]
    task_id, token = await open_token(gateway, clock)
    replica.failing = True

    events = await read_all(await start_call(gateway, token))

    *intermediate, (_, last) = events
    assert [m["method"] for _, m in intermediate] == ["notifications/message"]
    assert "result" not in last
    assert last["error"]["code"] == -32603
    assert "could not be stored in the Proof replica" in last["error"]["message"]
    assert commits(exchange, gateway.construct) == []
    assert gateway.construct.streams.open() == {}
    # Retried from the stored Proof once the replica is back.
    [use] = gateway.construct.task_record(task_id)["uses"]
    replica.failing = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert commits(exchange, gateway.construct) == [use["task_id"]]
    assert replica.committed_at_put[use["task_id"]] is False


# ---------------------------------------------------------------------------
# R at close
# ---------------------------------------------------------------------------


async def test_r_is_replicated_before_it_is_committed_and_after_its_uses(world, clock, exchange):
    gateway, upstream, replica = world
    upstream.script = ["result"]
    task_id, token = await open_token(gateway, clock)
    _, answer = await token_call(gateway, token, SH, "run", {})
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]

    closed = await gateway.construct.close_task(task_id, {"answer": "done"})

    assert not closed.commit_pending
    assert [task for task, _ in replica.puts] == [use_id, task_id]
    assert replica.committed_at_put == {use_id: False, task_id: False}
    assert replica.commits_at_put[task_id] == 1  # the use was committed; R was not
    assert commits(exchange, gateway.construct) == [use_id, task_id]
    assert json.loads(replica.stored[task_id]) == await gateway.construct.proofs.get_record(task_id)


async def test_r_whose_put_fails_is_not_committed_and_close_can_be_retried(world, clock, exchange):
    gateway, upstream, replica = world
    task_id, _ = await open_token(gateway, clock)
    replica.failing = True

    with pytest.raises(ProofNotReplicatedError) as raised:
        await gateway.construct.close_task(task_id, {"answer": "done"})

    assert raised.value.task_id == task_id and raised.value.http_status == 503
    assert commits(exchange, gateway.construct) == []
    assert gateway.construct.task_record(task_id)["state"] == "closed"  # no more uses
    assert await gateway.construct.proofs.get(task_id) is not None

    # Trying again while the replica is down fails the same way, and commits nothing.
    with pytest.raises(ProofNotReplicatedError):
        await gateway.construct.close_task(task_id, {"answer": "done"})
    assert commits(exchange, gateway.construct) == []

    replica.failing = False
    closed = await gateway.construct.close_task(task_id, {"answer": "done"})

    assert closed.task_id == task_id and not closed.commit_pending
    assert closed.outcome["result"]["response"] == {"answer": "done"}
    assert replica.committed_at_put[task_id] is False
    assert commits(exchange, gateway.construct) == [task_id]
    assert json.loads(replica.stored[task_id])["outcome"] == closed.outcome


async def test_r_is_committed_in_the_background_once_the_replica_is_back(world, clock, exchange):
    gateway, _, replica = world
    task_id, _ = await open_token(gateway, clock)
    replica.failing = True
    with pytest.raises(ProofNotReplicatedError):
        await gateway.construct.close_task(task_id, {"answer": "done"})

    replica.failing = False
    clock.advance(10)
    await gateway.scheduler.run_due()

    assert commits(exchange, gateway.construct) == [task_id]
    assert [task for task, _ in replica.puts] == [task_id]


async def test_the_deadline_event_reports_r_pending_when_the_put_fails(world, clock, exchange):
    gateway, _, replica = world
    task_id, _ = await open_token(gateway, clock)
    replica.failing = True

    clock.advance(601)
    result = await gateway.construct.handle_event({"atp_construct": "deadline", "task_id": task_id})

    assert result == {"closed": True, "commit_pending": True}
    assert commits(exchange, gateway.construct) == []


async def test_r_of_an_atp_agent_resumes_with_its_agent_dependency(gateway, agent, exchange, clock):
    replica = Replica(exchange, gateway.construct)
    gateway.construct.replica = replica
    opened = await gateway.construct.open_task(
        agent_target(agent), "work", [Grant("/crm")], deadline=deadline(clock)
    )
    agent_task = new_task_id()
    proof = await agent.record(agent_task, "work", {"answer": 42})
    task = {
        "atp_metadata": {
            "responder_system_uri": agent.system_uri,
            "responder_task_id": agent_task,
        },
        "outcome": proof.outcome,
    }
    replica.failing = True
    with pytest.raises(ProofNotReplicatedError):
        await gateway.construct.close_task(opened.task_id, task)
    replica.failing = False

    closed = await gateway.construct.close_task(opened.task_id, task)

    assert closed.agent_task_id == agent_task
    assert [d.task_id for d in closed.dependencies] == [agent_task]
    assert commits(exchange, gateway.construct) == [opened.task_id]


async def test_without_an_replica_nothing_changes(make_gateway, router, clock, exchange):
    upstream = StreamingMcp(["result"])
    router.mount("sh.test", upstream)
    gateway = await make_gateway(routes=[Route(SH, McpProxy("https://sh.test/mcp"))])
    assert gateway.construct.replica is None
    task_id, token = await open_token(gateway, clock)
    status, answer = await token_call(gateway, token, SH, "run", {})
    assert status == 200 and "result" in answer
    await gateway.construct.close_task(task_id, {"answer": "done"})
    assert len(commits(exchange, gateway.construct)) == 2
    assert gateway.kv.get("replicated:" + task_id) is None
