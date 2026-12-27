"""Store, then commit (desktop design §6), client side: with a Proof archive, every
Proof — each use's and ``R``'s — is uploaded before its Proof Sketch is committed; when
the upload fails nothing is committed and the call fails; the upload and the commit are
then retried. And the upload's request contract (``HttpProofArchive``)."""

import asyncio
import hashlib
import json
from typing import Any

import httpx
import pytest

from atp.construct import (
    ArchiveError,
    DirectoryProofArchive,
    Grant,
    HttpProofArchive,
    McpProxy,
    ProofNotArchivedError,
    Route,
)
from atp.construct.archive import ARCHIVE_COMMAND
from atp.core.identity import ExchangeResolver
from atp.core.proof import new_task_id
from atp.core.signed_requests import RequestVerifier, from_http_headers

from ._streaming import StreamingMcp, log
from ._world import Participant
from .conftest import agent_target
from .test_runtime import call, deadline, open_crm, sketch
from .test_streaming import parse, read_all, start_call
from .test_tokens import bot, token_call

SH = "/sh"


class Archive:
    """A ``ProofArchive`` that notes, for each upload, whether the Task was committed."""

    def __init__(self, exchange, construct):
        self.exchange = exchange
        self.construct = construct
        self.puts: list[tuple[str, bytes]] = []
        self.attempts = 0
        self.committed_at_put: dict[str, bool] = {}
        self.commits_at_put: dict[str, int] = {}
        self.failing = False
        self.error = ArchiveError("the archive is unreachable")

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
    archive = Archive(exchange, gateway.construct)
    gateway.construct.archive = archive
    return gateway, upstream, archive


async def open_token(gateway, clock) -> tuple[str, str]:
    opened = await gateway.construct.open_task(
        bot(), {"q": "work"}, [Grant(SH)], deadline=deadline(clock)
    )
    return opened.task_id, opened.access.token


def commits(exchange, construct) -> list[str]:
    return [t for s, t in exchange.commit_order if s == construct.system_id]


# ---------------------------------------------------------------------------
# Uses
# ---------------------------------------------------------------------------


async def test_a_use_is_archived_before_it_is_committed(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)

    status, answer = await token_call(gateway, token, SH, "run", {})

    assert status == 200
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]
    assert [task for task, _ in archive.puts] == [use_id]
    assert archive.committed_at_put[use_id] is False  # uploaded first
    sketch(exchange, gateway.construct.system_id, use_id)  # then committed
    # The bytes are the Proof exactly as stored, which a Challenge is answered from.
    uploaded = archive.stored[use_id]
    assert uploaded == gateway.objects.get(gateway.construct.proofs.key(use_id))
    assert json.loads(uploaded) == await gateway.construct.proofs.get_record(use_id)
    challenged = await gateway.app.challenges.proof_store.get_record(use_id)
    assert json.loads(uploaded) == challenged


async def test_a_use_whose_upload_fails_is_not_committed_and_the_call_fails(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = ["result"]
    task_id, token = await open_token(gateway, clock)
    archive.failing = True

    status, answer = await token_call(gateway, token, SH, "run", {})

    # A clear, retryable error, and no result.
    assert "result" not in answer
    assert answer["error"]["code"] == -32603
    assert "could not be stored in the Proof archive" in answer["error"]["message"]
    assert "nothing was committed" in answer["error"]["message"]
    [use] = gateway.construct.task_record(task_id)["uses"]
    use_id = use["task_id"]
    assert archive.attempts > 1  # retried while the call was held
    assert commits(exchange, gateway.construct) == []  # the commit was never sent
    state = gateway.construct.commit_state(use_id)
    assert state["state"] == "pending" and state["archived"] is False
    assert "commit-" + use_id in gateway.scheduler.pending

    # Still failing: still nothing committed.
    clock.advance(1)
    await gateway.scheduler.run_due()
    assert commits(exchange, gateway.construct) == []

    # The archive is back: uploaded, then committed.
    archive.failing = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert [task for task, _ in archive.puts] == [use_id]
    assert archive.committed_at_put[use_id] is False
    assert commits(exchange, gateway.construct) == [use_id]
    assert gateway.construct.is_committed(use_id)


async def test_a_failed_upload_over_http_is_503(gateway, agent, exchange, clock):
    archive = Archive(exchange, gateway.construct)
    archive.failing = True
    gateway.construct.archive = archive
    opened = await open_crm(gateway, agent, clock)

    status, body = await call(gateway, agent, opened.delegations, clock=clock)

    assert status == 503
    assert body["error"]["code"] == -32603 and "outcome" not in body
    assert commits(exchange, gateway.construct) == []


async def test_an_upload_the_archive_refuses_is_not_retried_while_held(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)
    archive.failing = True
    archive.error = ArchiveError("answered 403", retryable=False)

    _, answer = await token_call(gateway, token, SH, "run", {})

    assert answer["error"]["code"] == -32603 and archive.attempts == 1
    assert commits(exchange, gateway.construct) == []


async def test_an_upload_that_fails_once_is_retried_within_the_hold(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)
    original = archive.put
    failures = [ArchiveError("502"), RuntimeError("an archive's own bug")]

    async def flaky(task_id: str, proof: bytes) -> None:
        if failures:
            raise failures.pop()
        await original(task_id, proof)

    archive.put = flaky

    status, answer = await token_call(gateway, token, SH, "run", {})

    assert status == 200 and "result" in answer
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]
    assert archive.committed_at_put[use_id] is False
    assert commits(exchange, gateway.construct) == [use_id]


async def test_a_pending_commit_is_not_uploaded_twice(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = ["result"]
    _, token = await open_token(gateway, clock)
    exchange.down = True

    _, answer = await token_call(gateway, token, SH, "run", {})

    meta = answer["result"]["_meta"]["atp/response"]["atp_metadata"]
    assert meta["commit_pending"] is True  # archived; the Exchange is the one that failed
    use_id = meta["responder_task_id"]
    exchange.down = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert gateway.construct.is_committed(use_id)
    assert archive.attempts == 1


# ---------------------------------------------------------------------------
# Streamed uses
# ---------------------------------------------------------------------------


async def test_a_streamed_use_is_archived_before_its_final_message(world, clock, exchange):
    gateway, upstream, archive = world
    release = asyncio.Event()
    upstream.script = [log("one"), log("two"), release, "result"]
    _, token = await open_token(gateway, clock)
    response = await start_call(gateway, token)
    assert response.stream is not None

    # Intermediate messages are forwarded before anything is uploaded or committed.
    for _ in range(2):
        _, message = parse(await response.stream.__anext__())
        assert message["method"] == "notifications/message"
        assert archive.puts == [] and commits(exchange, gateway.construct) == []
    release.set()
    _, final = parse(await response.stream.__anext__())

    # The final message comes after the upload and the commit, in that order.
    assert "result" in final
    [(use_id, uploaded)] = archive.puts
    assert archive.committed_at_put[use_id] is False
    assert commits(exchange, gateway.construct) == [use_id]
    assert final["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"] == use_id
    assert [e["seq"] for e in json.loads(uploaded)["outcome"]["stream"]] == [1, 2]
    assert gateway.construct.streams.open() == {}


async def test_a_streamed_use_whose_upload_fails_gets_no_final_result(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = [log("one"), "result"]
    task_id, token = await open_token(gateway, clock)
    archive.failing = True

    events = await read_all(await start_call(gateway, token))

    *intermediate, (_, last) = events
    assert [m["method"] for _, m in intermediate] == ["notifications/message"]
    assert "result" not in last
    assert last["error"]["code"] == -32603
    assert "could not be stored in the Proof archive" in last["error"]["message"]
    assert commits(exchange, gateway.construct) == []
    assert gateway.construct.streams.open() == {}
    # Retried from the stored Proof once the archive is back.
    [use] = gateway.construct.task_record(task_id)["uses"]
    archive.failing = False
    clock.advance(10)
    await gateway.scheduler.run_due()
    assert commits(exchange, gateway.construct) == [use["task_id"]]
    assert archive.committed_at_put[use["task_id"]] is False


# ---------------------------------------------------------------------------
# R at close
# ---------------------------------------------------------------------------


async def test_r_is_archived_before_it_is_committed_and_after_its_uses(world, clock, exchange):
    gateway, upstream, archive = world
    upstream.script = ["result"]
    task_id, token = await open_token(gateway, clock)
    _, answer = await token_call(gateway, token, SH, "run", {})
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]

    closed = await gateway.construct.close_task(task_id, {"answer": "done"})

    assert not closed.commit_pending
    assert [task for task, _ in archive.puts] == [use_id, task_id]
    assert archive.committed_at_put == {use_id: False, task_id: False}
    assert archive.commits_at_put[task_id] == 1  # the use was committed; R was not
    assert commits(exchange, gateway.construct) == [use_id, task_id]
    assert json.loads(archive.stored[task_id]) == await gateway.construct.proofs.get_record(task_id)


async def test_r_whose_upload_fails_is_not_committed_and_close_can_be_retried(
    world, clock, exchange
):
    gateway, upstream, archive = world
    task_id, _ = await open_token(gateway, clock)
    archive.failing = True

    with pytest.raises(ProofNotArchivedError) as raised:
        await gateway.construct.close_task(task_id, {"answer": "done"})

    assert raised.value.task_id == task_id and raised.value.http_status == 503
    assert commits(exchange, gateway.construct) == []
    assert gateway.construct.task_record(task_id)["state"] == "closed"  # no more uses
    assert await gateway.construct.proofs.get(task_id) is not None

    # Trying again while the archive is down fails the same way, and commits nothing.
    with pytest.raises(ProofNotArchivedError):
        await gateway.construct.close_task(task_id, {"answer": "done"})
    assert commits(exchange, gateway.construct) == []

    archive.failing = False
    closed = await gateway.construct.close_task(task_id, {"answer": "done"})

    assert closed.task_id == task_id and not closed.commit_pending
    assert closed.outcome["result"]["response"] == {"answer": "done"}
    assert archive.committed_at_put[task_id] is False
    assert commits(exchange, gateway.construct) == [task_id]
    assert json.loads(archive.stored[task_id])["outcome"] == closed.outcome


async def test_r_is_committed_in_the_background_once_the_archive_is_back(world, clock, exchange):
    gateway, _, archive = world
    task_id, _ = await open_token(gateway, clock)
    archive.failing = True
    with pytest.raises(ProofNotArchivedError):
        await gateway.construct.close_task(task_id, {"answer": "done"})

    archive.failing = False
    clock.advance(10)
    await gateway.scheduler.run_due()

    assert commits(exchange, gateway.construct) == [task_id]
    assert [task for task, _ in archive.puts] == [task_id]


async def test_the_deadline_event_reports_r_pending_when_the_upload_fails(world, clock, exchange):
    gateway, _, archive = world
    task_id, _ = await open_token(gateway, clock)
    archive.failing = True

    clock.advance(601)
    result = await gateway.construct.handle_event({"atp_construct": "deadline", "task_id": task_id})

    assert result == {"closed": True, "commit_pending": True}
    assert commits(exchange, gateway.construct) == []


async def test_r_of_an_atp_agent_resumes_with_its_agent_dependency(gateway, agent, exchange, clock):
    archive = Archive(exchange, gateway.construct)
    gateway.construct.archive = archive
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
    archive.failing = True
    with pytest.raises(ProofNotArchivedError):
        await gateway.construct.close_task(opened.task_id, task)
    archive.failing = False

    closed = await gateway.construct.close_task(opened.task_id, task)

    assert closed.agent_task_id == agent_task
    assert [d.task_id for d in closed.dependencies] == [agent_task]
    assert commits(exchange, gateway.construct) == [opened.task_id]


async def test_without_an_archive_nothing_changes(make_gateway, router, clock, exchange):
    upstream = StreamingMcp(["result"])
    router.mount("sh.test", upstream)
    gateway = await make_gateway(routes=[Route(SH, McpProxy("https://sh.test/mcp"))])
    assert gateway.construct.archive is None
    task_id, token = await open_token(gateway, clock)
    status, answer = await token_call(gateway, token, SH, "run", {})
    assert status == 200 and "result" in answer
    await gateway.construct.close_task(task_id, {"answer": "done"})
    assert len(commits(exchange, gateway.construct)) == 2
    assert gateway.kv.get("archived:" + task_id) is None


# ---------------------------------------------------------------------------
# The archives
# ---------------------------------------------------------------------------


@pytest.fixture
async def http_archive(world, router, exchange):
    """An archive that checks each upload as the client contract says it will."""
    gateway, upstream, _ = world
    owner = await Participant("archive", "toolbox").register()
    received: list[dict[str, Any]] = []
    answers: list[int] = []

    async def archive(request: httpx.Request) -> httpx.Response:
        if answers:
            return httpx.Response(answers.pop(0))
        signed = from_http_headers(request.headers)
        assert signed is not None and signed.proofs == []
        verifier = RequestVerifier(ExchangeResolver(owner.client), owner.did)
        verified = await verifier.verify(signed, body=request.content)  # §7.5 checks 1-5
        received.append(
            {
                "method": request.method,
                "path": request.url.path,
                "content_type": request.headers["content-type"],
                "body": request.content,
                "invocation": verified.invocation,
                "caller_task_id": verified.caller_task_id,
            }
        )
        return httpx.Response(204)

    router.mount("archive.test", archive)
    gateway.construct.archive = HttpProofArchive(
        "https://archive.test/base/",
        owner.did,
        client=gateway.construct.client,
        signer=gateway.construct.signer,
    )
    return gateway, upstream, owner, received, answers


async def test_the_http_archive_request(http_archive, clock, exchange):
    gateway, upstream, owner, received, _ = http_archive
    upstream.script = ["result"]
    task_id, token = await open_token(gateway, clock)

    _, answer = await token_call(gateway, token, SH, "run", {})
    await gateway.construct.close_task(task_id, {"answer": "done"})

    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]
    assert [r["path"] for r in received] == [f"/base/proofs/{use_id}", f"/base/proofs/{task_id}"]
    for request, task in zip(received, (use_id, task_id), strict=True):
        assert request["method"] == "PUT"
        assert request["content_type"] == "application/json"
        # The body: the Proof exactly as stored.
        assert request["body"] == gateway.objects.get(gateway.construct.proofs.key(task))
        proof = json.loads(request["body"])
        assert proof["atp_metadata"]["task_id"] == task
        assert proof["atp_metadata"]["system_uri"] == gateway.construct.system_uri
        # The signed request: the Construct's, for the archive, binding the body.
        invocation = request["invocation"]
        assert invocation.iss.split("#")[0] == gateway.construct.did
        assert invocation.aud == owner.did and invocation.sub == owner.did
        assert invocation.cmd == ARCHIVE_COMMAND == "/atp/proofs/put"
        digest = "sha256:" + hashlib.sha256(request["body"]).hexdigest()
        assert invocation.args == {"digest": digest}
        assert invocation.prf == []
        assert request["caller_task_id"] == task
        assert invocation.exp - invocation.iat <= 300
    assert commits(exchange, gateway.construct) == [use_id, task_id]


@pytest.mark.parametrize(
    "status, retryable", [(500, True), (503, True), (429, True), (409, False), (403, False)]
)
async def test_http_archive_statuses(http_archive, status, retryable):
    gateway, _, _, received, answers = http_archive
    answers.append(status)
    with pytest.raises(ArchiveError, match=str(status)) as raised:
        await gateway.construct.archive.put("task-1", b"{}")
    assert raised.value.retryable is retryable
    await gateway.construct.archive.put("task-1", b"{}")  # 204
    assert received[-1]["path"] == "/base/proofs/task-1"


async def test_an_unreachable_http_archive_is_a_retryable_failure(http_archive, router):
    gateway, *_ = http_archive

    async def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    router.mount("archive.test", down)
    with pytest.raises(ArchiveError, match="connection refused") as raised:
        await gateway.construct.archive.put("task-1", b"{}")
    assert raised.value.retryable is True


def test_the_http_archive_needs_a_url_and_a_did(gateway):
    for url, did in (("", "did:web:x"), ("https://archive.test", "")):
        with pytest.raises(ValueError, match="url and a DID"):
            HttpProofArchive(
                url, did, client=gateway.construct.client, signer=gateway.construct.signer
            )


async def test_the_directory_archive_keeps_the_exact_bytes(tmp_path):
    archive = DirectoryProofArchive(tmp_path / "archive")
    await archive.put("task-1", b'{"a": 1}')
    assert (tmp_path / "archive" / "task-1.json").read_bytes() == b'{"a": 1}'
    assert archive.get("task-1") == b'{"a": 1}' and archive.get("task-2") is None
    await archive.put("task-1", b'{"a": 1}')  # the same bytes again: stored
    with pytest.raises(ArchiveError, match="another Proof") as raised:
        await archive.put("task-1", b'{"a": 2}')
    assert raised.value.retryable is False
    with pytest.raises(ArchiveError, match="not a task_id"):
        await archive.put("../escape", b"{}")


async def test_a_construct_with_a_directory_archive(world, clock, tmp_path, exchange):
    gateway, upstream, _ = world
    upstream.script = ["result"]
    archive = DirectoryProofArchive(tmp_path / "archive")
    gateway.construct.archive = archive
    task_id, token = await open_token(gateway, clock)
    _, answer = await token_call(gateway, token, SH, "run", {})
    await gateway.construct.close_task(task_id, {"answer": "done"})
    use_id = answer["result"]["_meta"]["atp/response"]["atp_metadata"]["responder_task_id"]
    for task in (use_id, task_id):
        assert archive.get(task) == gateway.objects.get(gateway.construct.proofs.key(task))


async def test_a_directory_archive_keeps_a_later_end_beside_the_proof(tmp_path):
    """Spec v0.3 §5.1: the later end of retention is kept beside the Proof, which is
    not rewritten; a Proof it does not hold cannot be kept longer."""
    from datetime import UTC, datetime, timedelta

    from atp.construct import DirectoryProofArchive
    from atp.construct.ports import ArchiveError

    archive = DirectoryProofArchive(tmp_path)
    task_id = new_task_id()
    await archive.put(task_id, b'{"atp_metadata": {}}')
    until = datetime.now(UTC) + timedelta(hours=1)
    await archive.retain(task_id, until)
    await archive.retain(task_id, until - timedelta(minutes=30))  # never earlier
    assert archive.retained_until(task_id) == until
    assert archive.get(task_id) == b'{"atp_metadata": {}}'
    with pytest.raises(ArchiveError) as refused:
        await archive.retain(new_task_id(), until)
    assert refused.value.retryable is False
