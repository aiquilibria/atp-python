"""
The context of a Task and what a caller and a callee check of each other (spec v0.3
4509e84): S1 the context every Task records and what identified its caller (§5.1); S5
the rule for an answer whose commit cannot be read, for any caller (§8.2), and the
omission check any callee may run, a finding only with a signed request (§9.5); S6 the
caller's inline check of the context (§8.2 step 4) and §9.2 step 13 against the
recorded request, with the rule for a Construct's Task for a call made with a token.
"""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from atp.adapters.base import MinimalAdapter
from atp.core.assessment_signature import evidence_hash
from atp.core.hashing import canonical_timestamp, hash_with_prefix
from atp.core.identity import same_system
from atp.core.models import Dependency, sketch_from_record
from atp.core.proof import (
    build_context,
    build_outcome,
    build_proof,
    build_request_context,
    new_task_id,
    record_request,
)
from atp.core.signed_requests import invoke
from atp.core.utils import ATPTaskContext
from atp.core.verification import (
    check_answer_context,
    check_recorded_context,
    context_of_recorded_request,
    is_token_call_record,
    token_call_invoker,
    verify_proof,
)

from ._world import Participant


def response_of(proof, *, pending: bool = False) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "responder_system_uri": proof.atp_metadata.system_uri,
        "responder_task_id": proof.task_id,
    }
    if pending:
        meta["commit_pending"] = True
    return {"atp_metadata": meta, "outcome": proof.outcome}


class FakeTime:
    """An injectable clock and sleep for the bounded wait of §8.2."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []
        self.on_sleep: Any = None

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds
        if self.on_sleep is not None:
            await self.on_sleep()


@pytest.fixture
async def caller(exchange) -> Participant:
    return await Participant("caller", "agent", url="https://caller.test/challenge").register()


@pytest.fixture
async def callee(exchange) -> Participant:
    return await Participant("callee", "toolbox", url="https://callee.test/challenge").register()


def answered(callee: Participant, caller: Participant, caller_task: str):
    """The callee's Proof of a Task invoked by ``caller_task`` (not committed)."""
    request = build_request_context(caller_task, requester_system_uri=caller.system_uri)
    invocation, context = record_request({"q": "x"}, request=request)
    return build_proof(
        system_uri=callee.system_uri,
        task_id=new_task_id(),
        invocation=invocation,
        outcome=build_outcome({"answer": 42}),
        ttl_seconds=3600,
        system_type="toolbox",
        context=context,
    )


# ---------------------------------------------------------------------------
# S1: every Task records its context and what identified its caller (§5.1)
# ---------------------------------------------------------------------------


def test_a_task_with_no_invoker_has_the_empty_context():
    proof = build_proof(
        system_uri="https://x.test/systems/a",
        task_id=new_task_id(),
        invocation={"method": "query", "trigger": {"source": "user_api"}, "input": {}},
        outcome=build_outcome("ok"),
        ttl_seconds=60,
    )
    assert proof.atp_metadata.context == {}
    assert proof.cryptography.context_hash == hash_with_prefix({})
    record = proof.model_dump(mode="json")
    assert record["atp_metadata"]["context"] == {}
    with pytest.raises(ValueError, match="invoked_by"):
        build_proof(
            system_uri="https://x.test/systems/a",
            task_id=new_task_id(),
            invocation={},
            outcome={},
            ttl_seconds=60,
            context={"caller": "x"},
        )


def test_an_unsigned_request_is_recorded_and_named():
    caller_task = new_task_id()
    request = build_request_context(caller_task, requester_system_uri="https://x.test/systems/c")
    invocation, context = record_request({"q": 1}, request=request)
    assert invocation["trigger"]["requester_system_uri"] == "https://x.test/systems/c"
    assert invocation["trigger"]["caller_task_id"] == caller_task
    assert context == build_context("https://x.test/systems/c", caller_task)
    # A request that names only one of the two identifies no caller.
    _, none = record_request({"q": 1}, request={"atp_metadata": {"caller_task_id": caller_task}})
    assert none == {}


async def test_a_signed_request_is_recorded_as_its_invocation_and_named(caller, callee):
    caller_task = new_task_id()
    signed = invoke(
        caller.key,
        iss=caller.did,
        aud=callee.did,
        cmd="/",
        args={"q": 1},
        caller_task_id=caller_task,
    )
    invocation, context = record_request({"q": 1}, signed=signed)
    assert invocation["input"]["parts"][0]["type"] == "ucan/invocation"
    assert context == {"invoked_by": {"system_uri": caller.system_uri, "task_id": caller_task}}
    proof = build_proof(
        system_uri=callee.system_uri,
        task_id=new_task_id(),
        invocation=invocation,
        outcome=build_outcome("ok"),
        ttl_seconds=60,
        context=context,
    )
    raw = proof.model_dump(mode="json")
    assert context_of_recorded_request(raw) == context
    assert check_recorded_context(raw)[0]


async def test_a_task_context_records_the_request_it_executes(caller, callee, exchange):
    """An agent's Task made with ``atp_task`` names the Task its request was made within."""
    caller_task = new_task_id()
    request = build_request_context(caller_task, requester_system_uri=caller.system_uri)
    async with ATPTaskContext(callee.client, callee.store, "q", request=request) as task:
        task.set_response("done")
    sketch = exchange.sketch(callee.system_id, task.atp_task_id)
    assert sketch["atp_metadata"]["context"] == {
        "invoked_by": {"system_uri": caller.system_uri, "task_id": caller_task}
    }
    assert task.proof.invocation["trigger"]["caller_task_id"] == caller_task
    # A request it makes within the Task carries caller_task_id and its system (§7.2).
    made = task.request_context()["atp_metadata"]
    assert made == {"requester_system_uri": callee.system_uri, "caller_task_id": task.atp_task_id}


async def test_the_minimal_adapter_records_the_request_context(caller, router, exchange):
    adapter = MinimalAdapter(Participant("adapted", "agent").config)
    await adapter.register(name="adapted-agent", url="https://adapted.test/challenge")
    caller_task = new_task_id()
    task_id = new_task_id()
    request = build_request_context(caller_task, requester_system_uri=caller.system_uri)
    await adapter.on_task_complete(task_id, "q", "a", request=request)
    sketch = exchange.sketch(adapter.system_id, task_id)
    assert sketch["atp_metadata"]["context"]["invoked_by"]["task_id"] == caller_task


# ---------------------------------------------------------------------------
# S6: §9.2 step 13 and the caller's inline check (§8.2 step 4)
# ---------------------------------------------------------------------------


async def test_step_13_refuses_a_context_the_recorded_signed_request_does_not_identify(
    caller, callee
):
    caller_task = new_task_id()
    signed = invoke(
        caller.key, iss=caller.did, aud=callee.did, cmd="/", args={}, caller_task_id=caller_task
    )
    invocation, _ = record_request({}, signed=signed)
    for context, ok in (
        ({"invoked_by": {"system_uri": caller.system_uri, "task_id": caller_task}}, True),
        ({"invoked_by": {"system_uri": caller.system_uri, "task_id": new_task_id()}}, False),
        ({"invoked_by": {"system_uri": callee.system_uri, "task_id": caller_task}}, False),
        ({}, False),
    ):
        proof = build_proof(
            system_uri=callee.system_uri,
            task_id=new_task_id(),
            invocation=invocation,
            outcome=build_outcome("ok"),
            ttl_seconds=60,
            context=context,
        )
        raw = proof.model_dump(mode="json")
        assert check_recorded_context(raw)[0] is ok, context
        assert verify_proof(raw, proof.to_sketch())[0] is ok, context


def token_call_proof(construct_uri: str, r: str | None, *, other: str | None = None):
    return build_proof(
        system_uri=construct_uri,
        task_id=new_task_id(),
        invocation={
            "method": "query",
            "trigger": {"source": "agent", "authenticated": True},
            "input": {"label": "bot", "permitted": [{"cmd": "/", "pol": []}], "parts": []},
        },
        outcome=build_outcome("ok"),
        ttl_seconds=60,
        system_type="construct",
        context=build_context(other or construct_uri, r) if r else {},
    )


async def test_step_13_for_a_call_made_with_a_token(callee, exchange):
    """§9.2: the context names the Construct's own system, and a Task of the Construct
    whose commitment lists the challenged Task (a Task not yet committed passes)."""
    construct = callee  # any registered system will do as the "Construct" here
    r = new_task_id()
    good = token_call_proof(construct.system_uri, r).model_dump(mode="json")
    assert check_recorded_context(good)[0]
    assert token_call_invoker(good) == {"system_uri": construct.system_uri, "task_id": r}
    for bad in (
        token_call_proof(construct.system_uri, None),
        token_call_proof(construct.system_uri, r, other="https://exchange.test/systems/zz"),
    ):
        assert not check_recorded_context(bad.model_dump(mode="json"))[0]
    # R not committed yet: passes; R committed without listing it: fails; listing it: passes.
    reader = (await Participant("reader", "agent").register()).client
    assert (await reader.check_token_call_listing(good))[0]
    proof = await construct.record(r, "R", "answer", [], source="construct")
    assert not (await reader.check_token_call_listing(good))[0]
    listed_r = new_task_id()
    listed = token_call_proof(construct.system_uri, listed_r).model_dump(mode="json")
    await construct.client.create_commit(
        construct.system_id,
        listed["atp_metadata"]["task_id"],
        sketch_from_record(listed),
    )
    await construct.record(
        listed_r,
        "R",
        "answer",
        [Dependency(system_uri=construct.system_uri, task_id=listed["atp_metadata"]["task_id"])],
        source="construct",
    )
    assert (await reader.check_token_call_listing(listed))[0]
    assert proof is not None


async def test_the_caller_checks_that_the_answer_names_its_task(caller, callee):
    caller_task = new_task_id()
    proof = answered(callee, caller, caller_task)
    await callee.client.create_commit(callee.system_id, proof.task_id, proof.to_sketch())
    ok, _, dependency = await caller.client.verify_response_context(
        response_of(proof), caller_task_id=caller_task
    )
    assert ok and dependency.evaluations[0].evaluation_result == "verified"
    ok, message, dependency = await caller.client.verify_response_context(
        response_of(proof), caller_task_id=new_task_id()
    )
    assert not ok and "invoker" in message
    assert dependency.evaluations[0].evaluation_result == "compromised"


# ---------------------------------------------------------------------------
# S5: an answer whose commit cannot be read (§8.2), for any caller
# ---------------------------------------------------------------------------


async def test_a_committed_answer_is_received_and_verified(caller, callee):
    caller_task = new_task_id()
    proof = answered(callee, caller, caller_task)
    await callee.client.create_commit(callee.system_id, proof.task_id, proof.to_sketch())
    check = await caller.client.receive_answer(response_of(proof), caller_task_id=caller_task)
    assert check.verified and not check.uncommitted
    assert check.dependency.evaluations[0].evaluation_result == "verified"


async def test_an_uncommitted_answer_is_recorded_listed_compromised_and_reported(
    caller, callee, exchange
):
    caller_task = new_task_id()
    proof = answered(callee, caller, caller_task)  # never committed
    time = FakeTime()
    check = await caller.client.receive_answer(
        response_of(proof),
        caller_task_id=caller_task,
        wait_seconds=10_000,  # never more than 300
        sleep=time.sleep,
        clock=time.clock,
    )
    assert check.uncommitted and not check.verified and check.reported
    assert time.now == pytest.approx(300.0)
    assert check.dependency.task_id == proof.task_id
    assert check.dependency.evaluations[0].evaluation_result == "compromised"
    # The answer as received, complete: the whole response, its context within it.
    assert check.answer == response_of(proof)
    [assessment] = exchange.assessments
    assert assessment["assessed_task_id"] == proof.task_id
    assert assessment["assessment"] == "compromised"
    assert assessment["assessor_task_id"] == caller_task
    assert assessment["evidence_hash"] == evidence_hash(response_of(proof))
    # The time the caller keeps its Task's Proof from (§5.1): the recorded_at.
    assert check.recorded_at is not None
    assert canonical_timestamp(check.recorded_at) == assessment["recorded_at"]


async def test_an_uncommitted_streamed_answer_is_recorded_with_every_message(caller, callee):
    """§8.2: the answer recorded holds every message of a streamed answer, as received,
    the final message last."""
    caller_task = new_task_id()
    proof = answered(callee, caller, caller_task)  # never committed
    time = FakeTime()
    messages = [{"jsonrpc": "2.0", "method": "notifications/progress", "params": {"n": 1}}]
    final = {"jsonrpc": "2.0", "id": 7, "result": {"_meta": {"atp/response": response_of(proof)}}}
    check = await caller.client.receive_answer(
        final, received=messages, caller_task_id=caller_task, sleep=time.sleep, clock=time.clock
    )
    assert check.uncommitted and check.dependency.task_id == proof.task_id
    assert check.received_entry() == {
        "system_uri": callee.system_uri,
        "task_id": proof.task_id,
        "answer": [*messages, final],
    }


async def test_a_commit_pending_answer_is_relied_on_once_its_commit_is_read(caller, callee):
    caller_task = new_task_id()
    proof = answered(callee, caller, caller_task)
    time = FakeTime()

    async def commit_late():
        if len(time.slept) == 2:
            await callee.client.create_commit(callee.system_id, proof.task_id, proof.to_sketch())

    time.on_sleep = commit_late
    check = await caller.client.receive_answer(
        response_of(proof, pending=True),
        caller_task_id=caller_task,
        sleep=time.sleep,
        clock=time.clock,
    )
    assert check.verified and not check.uncommitted and len(time.slept) == 2


async def test_an_answer_that_names_no_task_adds_no_dependency(caller):
    check = await caller.client.receive_answer({"answer": "plain"}, caller_task_id=new_task_id())
    assert not check.names_task and check.dependency is None and not check.uncommitted
    assert check.answer == {"answer": "plain"}


async def test_an_agent_that_receives_an_uncommitted_answer_records_it_and_commits(
    caller, callee, exchange
):
    """A caller that is not a Construct (an agent's Task made with ``atp_task``): the
    answer as received in its outcome, the callee's Task listed compromised (the one
    dependency on an uncommitted Task, which the Exchange accepts), its own Task
    committed (§8.2)."""
    time = FakeTime()
    async with ATPTaskContext(caller.client, caller.store, "ask the callee") as task:
        proof = answered(callee, caller, task.atp_task_id)
        check = await task.receive_answer(response_of(proof), sleep=time.sleep, clock=time.clock)
        task.set_response("relied on an answer without a commit")
    assert check.uncommitted
    # Its Proof, the finding's evidence, is kept proof_ttl_seconds from the finding's
    # recorded_at (§5.1), the Proof as stored unchanged.
    [finding] = exchange.assessments
    assert finding["assessor_task_id"] == task.atp_task_id
    ttl = timedelta(seconds=caller.config.proof_ttl_seconds)
    assert caller.store.retained[task.atp_task_id] == check.recorded_at + ttl
    assert canonical_timestamp(check.recorded_at) == finding["recorded_at"]
    assert caller.store.records[task.atp_task_id] == task.proof.model_dump(mode="json")
    sketch = exchange.sketch(caller.system_id, task.atp_task_id)
    assert sketch is not None  # committed, not held
    [entry] = sketch["dependencies"]
    assert entry["task_id"] == proof.task_id
    assert entry["evaluations"][0]["evaluation_result"] == "compromised"
    assert task.proof.outcome["received"] == [
        {"system_uri": callee.system_uri, "task_id": proof.task_id, "answer": response_of(proof)}
    ]
    # A late commit of the callee's Task does not change the caller's.
    await callee.client.create_commit(callee.system_id, proof.task_id, proof.to_sketch())
    assert exchange.sketch(caller.system_id, task.atp_task_id) == sketch


# ---------------------------------------------------------------------------
# S5: the omission check any callee may run (§9.5)
# ---------------------------------------------------------------------------


async def served(caller: Participant, callee: Participant, *, signed: bool):
    """The callee's Task for a request of ``caller`` (signed or not), stored."""
    caller_task = new_task_id()
    if signed:
        invocation = invoke(
            caller.key,
            iss=caller.did,
            aud=callee.did,
            cmd="/",
            args={},
            caller_task_id=caller_task,
        )
        recorded, context = record_request({}, signed=invocation)
    else:
        request = build_request_context(caller_task, requester_system_uri=caller.system_uri)
        recorded, context = record_request({}, request=request)
    proof = build_proof(
        system_uri=callee.system_uri,
        task_id=new_task_id(),
        invocation=recorded,
        outcome=build_outcome("ok"),
        ttl_seconds=3600,
        system_type=callee.system_type,
        context=context,
    )
    await callee.store.save(proof)
    await callee.client.create_commit(callee.system_id, proof.task_id, proof.to_sketch())
    return caller_task, proof


async def test_omission_check_with_a_signed_request_files_a_finding(caller, callee, exchange):
    caller_task, own = await served(caller, callee, signed=True)
    await caller.record(caller_task, "q", "a", [])  # omits the callee's Task
    evidence = await callee.store.get_record(own.task_id)
    check = await callee.client.check_omission(
        caller.system_uri, caller_task, own.task_id, evidence=evidence, signed=True
    )
    assert check.state == "omitted" and check.reported
    [finding] = exchange.assessments
    assert finding["assessed_task_id"] == caller_task
    assert finding["assessor_task_id"] == own.task_id
    assert finding["evidence_hash"] == evidence_hash(evidence)
    assert canonical_timestamp(check.recorded_at) == finding["recorded_at"]
    # Filed again (a duplicate, 409): counted from the time the response arrived.
    again = await callee.client.check_omission(
        caller.system_uri, caller_task, own.task_id, evidence=evidence, signed=True
    )
    assert not again.reported and again.recorded_at is not None
    assert again.recorded_at >= check.recorded_at


async def test_omission_check_with_an_unsigned_request_files_no_finding(caller, callee, exchange):
    caller_task, own = await served(caller, callee, signed=False)
    await caller.record(caller_task, "q", "a", [])
    check = await callee.client.check_omission(
        caller.system_uri,
        caller_task,
        own.task_id,
        evidence=await callee.store.get_record(own.task_id),
        signed=False,
    )
    assert check.state == "omitted" and not check.reported
    assert exchange.assessments == []


async def test_omission_check_listed_and_pending(caller, callee, exchange):
    caller_task, own = await served(caller, callee, signed=True)
    served_at = datetime.now(UTC)
    pending = await callee.client.check_omission(
        caller.system_uri, caller_task, own.task_id, served_at=served_at
    )
    assert pending.state == "pending"
    # §9.5: keep the evidence until the end of the caller's window (3600 s registered).
    assert pending.retain_until == served_at + timedelta(seconds=3600)
    exchange.systems[caller.system_id]["proof_ttl_seconds"] = None
    unread = await callee.client.check_omission(caller.system_uri, caller_task, own.task_id)
    assert unread.state == "pending" and unread.retain_until is None
    exchange.systems[caller.system_id]["proof_ttl_seconds"] = 3600
    await caller.record(
        caller_task, "q", "a", [Dependency(system_uri=callee.system_uri, task_id=own.task_id)]
    )
    listed = await callee.client.check_omission(caller.system_uri, caller_task, own.task_id)
    assert listed.state == "listed" and exchange.assessments == []
    # A caller Task with no commit by the end of its retention window counts as omitting.
    never = new_task_id()
    late = await callee.client.check_omission(
        caller.system_uri,
        never,
        own.task_id,
        evidence=json.loads(json.dumps(own.model_dump(mode="json"))),
        signed=True,
        served_at=datetime.now(UTC) - timedelta(seconds=3601),
    )
    assert late.state == "omitted" and late.reported


# ---------------------------------------------------------------------------
# System URIs compared by the system they identify (§5.1)
# ---------------------------------------------------------------------------

DEV = "http://localhost:8080/systems/c4ller"


def test_system_uris_are_compared_by_the_did_they_name():
    """An http development base and the https URL derived from a DID are one system;
    nothing looser matches: another host, port, path, a query, fragment, user
    information, or anything that is not an http(s) URL."""
    for same in (
        DEV,
        "https://localhost:8080/systems/c4ller",
        "HTTPS://LocalHost:8080/systems/c4ller/",
        "http://localhost:8080/systems/c4%6Cler",
    ):
        assert same_system(DEV, same) and same_system(same, DEV), same
    for other in (
        "https://localhost:8081/systems/c4ller",
        "https://localhost/systems/c4ller",
        "https://127.0.0.1:8080/systems/c4ller",
        "https://localhost:8080/systems/other",
        "https://localhost:8080/systems/c4ller/x",
        "https://localhost:8080/base/systems/c4ller",
        "https://localhost:8080/systems/c4ller?x=1",
        "https://localhost:8080/systems/c4ller#k1",
        "https://user@localhost:8080/systems/c4ller",
        "ftp://localhost:8080/systems/c4ller",
        "did:web:localhost%3A8080:systems:c4ller",
        "localhost:8080/systems/c4ller",
        "",
        None,
    ):
        assert not same_system(DEV, other) and not same_system(other, DEV), other
    assert not same_system("not a uri", "not a uri")


def _with_context(raw: dict[str, Any], system_uri: str, task_id: str) -> dict[str, Any]:
    changed = json.loads(json.dumps(raw))
    changed["atp_metadata"]["context"] = {
        "invoked_by": {"system_uri": system_uri, "task_id": task_id}
    }
    return changed


def test_step_13_for_an_unsigned_request_compares_systems_by_did():
    caller_task = new_task_id()
    request = build_request_context(caller_task, requester_system_uri=DEV)
    invocation, context = record_request({"q": 1}, request=request)
    raw = build_proof(
        system_uri="https://localhost:8080/systems/callee",
        task_id=new_task_id(),
        invocation=invocation,
        outcome=build_outcome("ok"),
        ttl_seconds=60,
        context=context,
    ).model_dump(mode="json")
    for same in ("https://localhost:8080/systems/c4ller", "https://LOCALHOST:8080/systems/c4ller/"):
        assert check_recorded_context(_with_context(raw, same, caller_task))[0], same
    for other in (
        "https://localhost:8081/systems/c4ller",
        "https://localhost:8080/systems/c4ller?x=1",
        "https://localhost:8080/systems/other",
    ):
        assert not check_recorded_context(_with_context(raw, other, caller_task))[0], other


async def test_the_inline_check_compares_systems_by_did(caller, callee):
    caller_task = new_task_id()
    request = build_request_context(
        caller_task, requester_system_uri="https://localhost:8080/systems/c4ller"
    )
    invocation, context = record_request({"q": "x"}, request=request)
    proof = build_proof(
        system_uri=callee.system_uri,
        task_id=new_task_id(),
        invocation=invocation,
        outcome=build_outcome({"answer": 42}),
        ttl_seconds=3600,
        system_type="toolbox",
        context=context,
    )
    sketch = proof.to_sketch()
    for same in (DEV, "https://LocalHost:8080/systems/c4ller/"):
        ok, _ = check_answer_context(sketch, caller_system_uri=same, caller_task_id=caller_task)
        assert ok, same
    for other in ("http://localhost:8081/systems/c4ller", DEV + "?x=1", DEV + "/x"):
        ok, _ = check_answer_context(sketch, caller_system_uri=other, caller_task_id=caller_task)
        assert not ok, other


async def test_the_omission_check_finds_a_listing_by_the_system_it_names(caller, callee, exchange):
    """The caller lists the callee's Task under another form of its System URI: the same
    system (§5.1), so listed; a Task of the same id under another system is not."""
    caller_task, own = await served(caller, callee, signed=True)
    other_form = callee.system_uri.replace("https://", "HTTPS://", 1) + "/"
    await caller.record(
        caller_task, "q", "a", [Dependency(system_uri=other_form, task_id=own.task_id)]
    )
    listed = await callee.client.check_omission(caller.system_uri, caller_task, own.task_id)
    assert listed.state == "listed"
    second_task, second = await served(caller, callee, signed=True)
    await caller.record(
        second_task,
        "q",
        "a",
        [Dependency(system_uri="https://exchange.test/systems/elsewhere", task_id=second.task_id)],
    )
    check = await callee.client.check_omission(caller.system_uri, second_task, second.task_id)
    assert check.state == "omitted"


async def test_a_token_call_is_listed_only_under_the_construct_s_system(callee, exchange):
    """§9.2 step 13: the Construct's Task must list the challenged Task itself, the same
    Task id under another system does not count."""
    construct = callee
    r = new_task_id()
    call = token_call_proof(construct.system_uri, r).model_dump(mode="json")
    reader = (await Participant("reader2", "agent").register()).client
    await construct.record(
        r,
        "R",
        "answer",
        [
            Dependency(
                system_uri="https://exchange.test/systems/elsewhere",
                task_id=call["atp_metadata"]["task_id"],
            )
        ],
        source="construct",
    )
    assert not (await reader.check_token_call_listing(call))[0]


def test_a_record_of_another_system_type_shaped_like_a_token_call_is_not_one():
    raw = token_call_proof("https://exchange.test/systems/k", new_task_id()).model_dump(mode="json")
    assert is_token_call_record(raw)
    raw["atp_metadata"]["system_type"] = "agent"
    assert not is_token_call_record(raw)
    assert not check_recorded_context(raw)[0]
