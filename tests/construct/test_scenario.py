"""End to end: a Construct, an agent, a subagent, a proxied CRM, and a linked ATP Toolbox
(the scenario of ``scenario.py``), against the in-process fake Exchange and, when
``ATP_LIVE_EXCHANGE_URL`` and ``ATP_LIVE_API_KEY`` are set, against a real Exchange."""

import os
import uuid

import httpx
import pytest

from atp.core.hashing import hash_with_prefix
from atp.core.ucan import decode_invocation

from ._world import EXCHANGE
from .scenario import CRM_TOKEN, KB_TOOL, run_scenario


def invoked_by(exchange, system_id, task_id):
    sketch = exchange.sketch(system_id, task_id)
    assert sketch is not None, f"{task_id} is not committed"
    named = sketch["atp_metadata"]["context"].get("invoked_by")
    if named is None:
        return None
    return named["system_uri"].rsplit("/", 1)[-1], named["task_id"]


def deps_of(exchange, system_id, task_id):
    sketch = exchange.sketch(system_id, task_id)
    assert sketch is not None, f"{task_id} is not committed"
    return [d["task_id"] for d in sketch["dependencies"]]


async def test_delegation_through_a_construct(router, exchange, tmp_path):
    out = await run_scenario(router, EXCHANGE, "test-key", tmp_path)
    t, construct = out.tasks, out.construct.system_id

    # The committed graph of §8.5: dependencies name what each Task relied on.
    assert deps_of(exchange, construct, t["R"]) == [t["A"]]
    assert deps_of(exchange, out.agent.system_id, t["A"]) == [t["S"], t["U1"], t["U2"]]
    assert deps_of(exchange, out.subagent.system_id, t["S"]) == [t["U3"]]
    assert deps_of(exchange, construct, t["U1"]) == []
    assert deps_of(exchange, construct, t["U2"]) == []
    assert deps_of(exchange, construct, t["U3"]) == [t["T"]]
    assert deps_of(exchange, out.toolbox.system_id, t["T"]) == []
    # The context of each names the Task that invoked it (§5.1).
    assert invoked_by(exchange, construct, t["R"]) is None
    assert invoked_by(exchange, out.agent.system_id, t["A"]) == (construct, t["R"])
    assert invoked_by(exchange, construct, t["U1"]) == (out.agent.system_id, t["A"])
    assert invoked_by(exchange, construct, t["U2"]) == (out.agent.system_id, t["A"])
    assert invoked_by(exchange, out.subagent.system_id, t["S"]) == (out.agent.system_id, t["A"])
    assert invoked_by(exchange, construct, t["U3"]) == (out.subagent.system_id, t["S"])
    assert invoked_by(exchange, out.toolbox.system_id, t["T"]) == (construct, t["U3"])

    # Each Task is committed before any Task that lists it.
    order = [task for system, task in exchange.commit_order if system == construct]
    assert order == [t["U1"], t["U2"], t["U3"], t["R"]]

    # Close: the outcome verified, no omission, the agent's Task challenged and verified.
    closed = out.closed
    assert closed.agent_task_id == t["A"] and closed.challenged
    assert closed.omissions.omitted == {} and sorted(closed.omissions.checked) == sorted(
        [t["A"], t["S"]]
    )
    assert closed.dependencies[0].evaluations[0].evaluation_result == "verified"
    assert [(a["assessed_task_id"], a["assessment"]) for a in exchange.assessments] == [
        (t["A"], "verified")
    ]
    # Signed by the Construct (verified at the Exchange), with the Proof examined (§9.3).
    [finding] = exchange.assessments
    assert finding["assessor_signature"]["kid"].startswith(out.construct.did + "#")
    challenged_proof = await out.agent.store.get_record(t["A"])
    assert finding["evidence_hash"] == hash_with_prefix(challenged_proof)
    assert len(out.crm_calls) == 2
    assert all(c.headers["authorization"] == f"Bearer {CRM_TOKEN}" for c in out.crm_calls)

    # Anyone can verify a use against its commit with a Challenge (§8.3).
    _, verified, message = await out.agent.client.challenge(
        "https://construct.test/",
        t["U3"],
        target_did=out.construct.did,
        target_system_id=construct,
    )
    assert verified, message


async def test_delegation_through_a_construct_over_mcp(router, exchange, tmp_path):
    """The subagent lists and calls its capability over MCP; the Construct links to the
    knowledge-base Toolbox over MCP. The committed graph is that of §8.5."""
    out = await run_scenario(router, EXCHANGE, "test-key", tmp_path, over_mcp=True)
    t, construct = out.tasks, out.construct.system_id

    # tools/list on /mcp/kb named exactly the Toolbox's tool, as the Toolbox lists it.
    [tool] = out.listed
    assert tool == {
        "name": "search",
        "description": "Search the knowledge base",
        "inputSchema": KB_TOOL["inputSchema"],
    }

    # The Construct reached the Toolbox with a signed MCP tools/call of "search", in the
    # MCP binding: cmd "/" (the Toolbox's endpoint), args {name, arguments}.
    [kb_call] = out.kb_requests
    assert kb_call["method"] == "tools/call" and kb_call["params"]["name"] == "search"
    invocation = decode_invocation(kb_call["params"]["_meta"]["atp/invocation"])
    assert invocation.cmd == "/"
    assert invocation.args == {"name": "search", "arguments": {"q": "atp delegation"}}
    assert kb_call["params"]["_meta"]["atp_metadata"]["caller_task_id"] == t["U3"]

    assert deps_of(exchange, construct, t["R"]) == [t["A"]]
    assert deps_of(exchange, out.agent.system_id, t["A"]) == [t["S"], t["U1"], t["U2"]]
    assert deps_of(exchange, out.subagent.system_id, t["S"]) == [t["U3"]]
    assert deps_of(exchange, construct, t["U3"]) == [t["T"]]
    assert invoked_by(exchange, out.toolbox.system_id, t["T"]) == (construct, t["U3"])
    [toolbox_dep] = [
        d for d in exchange.sketch(construct, t["U3"])["dependencies"] if d["task_id"] == t["T"]
    ]
    assert toolbox_dep["evaluations"][0]["evaluation_result"] == "verified"
    order = [task for system, task in exchange.commit_order if system == construct]
    assert order == [t["U1"], t["U2"], t["U3"], t["R"]]
    assert out.closed.omissions.omitted == {} and out.closed.challenged
    # Listing recorded no use.
    assert [u["task_id"] for u in out.construct.task_record(t["R"])["uses"]] == [
        t["U1"],
        t["U2"],
        t["U3"],
    ]


async def test_an_omitted_use_is_detected_end_to_end(router, exchange, tmp_path):
    out = await run_scenario(
        router, EXCHANGE, "test-key", tmp_path, subagent_omits=True, challenge_probability=0.0
    )
    t = out.tasks
    assert out.closed.omissions.omitted == {t["S"]: [t["U3"]]}
    assert not out.closed.challenged
    [finding] = exchange.assessments
    assert (finding["assessed_system_id"], finding["assessed_task_id"]) == (
        out.subagent.system_id,
        t["S"],
    )
    # By the Task recorded for the call, the signed request its Proof as evidence (§9.5).
    assert finding["assessment"] == "compromised" and finding["assessor_task_id"] == t["U3"]
    evidence = await out.construct.proofs.get_record(t["U3"])
    assert finding["evidence_hash"] == hash_with_prefix(evidence)


REAL_EXCHANGE = os.environ.get("ATP_LIVE_EXCHANGE_URL")
REAL_API_KEY = os.environ.get("ATP_LIVE_API_KEY")


@pytest.mark.skipif(
    not (REAL_EXCHANGE and REAL_API_KEY),
    reason="set ATP_LIVE_EXCHANGE_URL and ATP_LIVE_API_KEY to run against a real Exchange",
)
async def test_delegation_through_a_construct_at_a_real_exchange(router, tmp_path):
    router.fallback = httpx.AsyncHTTPTransport()  # the Exchange is reached over the network
    out = await run_scenario(
        router, REAL_EXCHANGE, REAL_API_KEY, tmp_path, suffix="-" + uuid.uuid4().hex[:8]
    )
    t, client = out.tasks, out.construct.client

    async def commit(participant, task_id):
        return await client.get_commit_by_system_and_task(participant, task_id)

    async def deps(system_id, task_id):
        return [d.task_id for d in (await commit(system_id, task_id)).proof_sketch.dependencies]

    construct = out.construct.system_id
    assert await deps(construct, t["R"]) == [t["A"], t["U3"]]
    assert await deps(out.agent.system_id, t["A"]) == [t["S"], t["U1"], t["U2"]]
    assert await deps(out.subagent.system_id, t["S"]) == [t["U3"]]
    assert await deps(construct, t["U1"]) == [t["R"]]
    assert await deps(construct, t["U2"]) == [t["R"], t["U1"]]
    assert await deps(construct, t["U3"]) == [t["R"], t["U2"], t["T"]]
    r_commit = await commit(construct, t["R"])
    for use in ("U1", "U2", "U3"):
        assert (await commit(construct, t[use])).cataloged_at <= r_commit.cataloged_at
    assert out.closed.omissions.omitted == {}
    assert out.closed.challenged
    assert out.closed.dependencies[0].evaluations[0].evaluation_result == "verified"
    assessments = await client.get_assessments(out.agent.system_id, t["A"])
    assert [(a.dimension.value, a.assessment) for a in assessments.assessments] == [
        ("integrity", "verified")
    ]
