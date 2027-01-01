"""Streamed responses (spec v0.3 §7.8): the running hash against the vectors, the placement
of ``atp/stream`` per binding, and the receiver's checks, which reject a stream whose
messages were altered, omitted, reordered, or not recorded."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from atp.core.hashing import canonical_json
from atp.core.streams import (
    StreamReceiver,
    chain_start,
    message_digest,
    stamp,
    stream_chain,
    unstamp,
    verify_stream,
    with_container,
)

VECTORS = json.loads(
    (Path(__file__).parent.parent / "vectors" / "vectors_v0.3.0_stream.json").read_text()
)
TASK = "7c9e6679-7425-40de-944b-e07fc1f90ae7"


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_vectors(case):
    task_id, binding = case["task_id"], case["binding"]
    assert chain_start(task_id).hex() == case["h_0"]
    received = []
    for step in case["steps"]:
        assert canonical_json(step["message_n"]) == step["canonical"]
        assert message_digest(step["message_n"]).hex() == step["digest"]
        received.append(step["forwarded"])
        clean, member = unstamp(step["forwarded"], binding)
        assert clean == step["message_n"]
        assert member == {"seq": len(received), "chain": step["chain"]}
    messages = [s["message_n"] for s in case["steps"]]
    assert stream_chain(task_id, messages) == case["final"]["chain"]
    # The responder's side: the forwarded messages as this SDK stamps them.
    h = chain_start(task_id)
    for seq, step in enumerate(case["steps"], start=1):
        from atp.core.streams import chain_next

        h = chain_next(h, step["message_n"])
        assert stamp(step["message_n"], binding, seq, h.hex()) == step["forwarded"]
    # The receiver's side.
    context = final(task_id, messages, case["final"])
    assert verify_stream(received, context, binding).verified


def final(task_id: str, messages: list[Any], declared: dict[str, Any] | None) -> dict[str, Any]:
    meta: dict[str, Any] = {"responder_system_uri": "x", "responder_task_id": task_id}
    if declared is not None:
        meta["stream"] = declared
    entries = [{"message": m, "seq": n} for n, m in enumerate(messages, start=1)]
    outcome: dict[str, Any] = {"result": {"response": "ok"}, "status": "success", "error": None}
    if entries:
        outcome["stream"] = entries
    return {"atp_metadata": meta, "outcome": outcome}


def log(text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": text}}


def streamed(texts: list[str], binding: str = "mcp") -> tuple[list[Any], dict[str, Any]]:
    """A well-formed stream: the messages as received, and the final response context."""
    from atp.core.streams import chain_next

    h = chain_start(TASK)
    received, messages = [], []
    for seq, text in enumerate(texts, start=1):
        message = with_container(log(text), binding)
        h = chain_next(h, message)
        messages.append(message)
        received.append(stamp(message, binding, seq, h.hex()))
    return received, final(TASK, messages, {"count": len(texts), "chain": h.hex()})


def test_the_object_created_for_atp_stream_stays_empty():
    message = log("a")  # params without _meta
    stamped = stamp(message, "mcp", 1, "00")
    assert stamped["params"]["_meta"] == {"atp/stream": {"seq": 1, "chain": "00"}}
    assert unstamp(stamped, "mcp")[0]["params"]["_meta"] == {}
    assert "_meta" not in message["params"]  # stamping copies
    event = {"kind": "status-update"}
    assert unstamp(stamp(event, "a2a", 1, "00"), "a2a")[0] == {
        "kind": "status-update",
        "metadata": {},
    }
    assert stamp({"line": 1}, "http", 2, "ab") == {
        "line": 1,
        "atp/stream": {"seq": 2, "chain": "ab"},
    }


def test_a_well_formed_stream_verifies():
    received, context = streamed(["one", "two", "three"])
    check = verify_stream(received, context, "mcp")
    assert check.verified, check.reason
    assert [m["params"]["data"] for m in check.messages] == ["one", "two", "three"]


def test_an_altered_message_is_rejected():
    received, context = streamed(["one", "two"])
    received[1]["params"]["data"] = "forged"
    assert not verify_stream(received, context, "mcp").verified


def test_an_omitted_message_is_rejected():
    received, context = streamed(["one", "two", "three"])
    del received[1]
    check = verify_stream(received, context, "mcp")
    assert not check.verified
    assert "counts 3" in check.reason


def test_a_dropped_last_message_is_rejected():
    received, context = streamed(["one", "two"])
    assert not verify_stream(received[:1], context, "mcp").verified


def test_reordered_messages_are_rejected():
    received, context = streamed(["one", "two"])
    assert not verify_stream(list(reversed(received)), context, "mcp").verified


def test_a_wrong_final_chain_is_rejected():
    received, context = streamed(["one"])
    context["atp_metadata"]["stream"]["chain"] = "0" * 64
    assert not verify_stream(received, context, "mcp").verified


def test_another_tasks_chain_is_rejected():
    received, context = streamed(["one"])
    context["atp_metadata"]["responder_task_id"] = "16fd2706-8baf-433b-82eb-8c7fada847da"
    assert not verify_stream(received, context, "mcp").verified


def test_a_record_that_differs_from_what_was_forwarded_is_rejected():
    received, context = streamed(["one", "two"])
    tampered = copy.deepcopy(context)
    tampered["outcome"]["stream"][0]["message"]["params"]["data"] = "other"
    assert "differs from the recorded outcome" in verify_stream(received, tampered, "mcp").reason
    missing = copy.deepcopy(context)
    missing["outcome"]["stream"] = missing["outcome"]["stream"][:1]
    assert not verify_stream(received, missing, "mcp").verified


def test_unrecorded_entries_without_seq_are_ignored():
    received, context = streamed(["one"])
    context["outcome"]["stream"].insert(0, {"message": {"not": "forwarded"}})
    assert verify_stream(received, context, "mcp").verified


def test_a_stream_without_a_declared_stream_is_rejected():
    received, context = streamed(["one"])
    del context["atp_metadata"]["stream"]
    assert not verify_stream(received, context, "mcp").verified
    assert verify_stream([], context, "mcp").verified  # a single response


def test_no_messages_declare_h0():
    _, context = streamed([])
    assert context["atp_metadata"]["stream"] == {"count": 0, "chain": chain_start(TASK).hex()}
    assert verify_stream([], context, "mcp").verified


def test_the_receiver_keeps_messages_uncommitted_until_the_final_check():
    received, context = streamed(["one", "two"], "mcp")
    receiver = StreamReceiver("mcp")
    for message in received:
        clean = receiver.receive(message)
        assert "atp/stream" not in clean["params"]["_meta"]
    assert receiver.check is None and len(receiver.partial) == 2
    assert receiver.finish(context).verified
    with pytest.raises(ValueError):
        StreamReceiver("smtp")
