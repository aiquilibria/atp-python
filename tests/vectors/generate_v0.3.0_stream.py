"""
Generate ``vectors_v0.3.0_stream.json``: the running hash of streamed responses (spec
v0.3 §7.8), computed without the SDK: hashlib, and canonical JSON as sorted compact
``json.dumps`` (equal to RFC 8785 for these messages, whose strings are ASCII and whose
numbers are integers). Run from the repository root:

    python tests/vectors/generate_v0.3.0_stream.py
"""

import copy
import hashlib
import json
from pathlib import Path

OUT = Path(__file__).parent / "vectors_v0.3.0_stream.json"


def jcs(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def holder(message: dict, binding: str) -> dict:
    """The object that carries atp/stream, created (empty) when absent."""
    if binding == "http":
        return message
    path = ["metadata"] if binding == "a2a" else ["params", "_meta"]
    node = message
    for name in path:
        node = node.setdefault(name, {})
    return node


def case(name: str, binding: str, task_id: str, received: list[dict]) -> dict:
    h = hashlib.sha256(("atp-stream|" + task_id).encode()).digest()
    steps = []
    for seq, message in enumerate(received, start=1):
        message_n = copy.deepcopy(message)
        holder(message_n, binding)  # the object holding atp/stream exists, maybe empty
        d = hashlib.sha256(jcs(message_n)).digest()
        h = hashlib.sha256(h + d).digest()
        forwarded = copy.deepcopy(message_n)
        holder(forwarded, binding)["atp/stream"] = {"seq": seq, "chain": h.hex()}
        steps.append(
            {
                "message_n": message_n,
                "canonical": jcs(message_n).decode(),
                "digest": d.hex(),
                "chain": h.hex(),
                "forwarded": forwarded,
            }
        )
    return {
        "name": name,
        "binding": binding,
        "task_id": task_id,
        "h_0": hashlib.sha256(("atp-stream|" + task_id).encode()).hexdigest(),
        "steps": steps,
        "final": {"count": len(steps), "chain": h.hex()},
    }


def main() -> None:
    cases = [
        case("no intermediate messages", "mcp", "0f8fad5b-d9cb-469f-a165-70867728950e", []),
        case(
            "MCP notifications (a log message without _meta, a progress notification with one)",
            "mcp",
            "7c9e6679-7425-40de-944b-e07fc1f90ae7",
            [
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"level": "info", "data": "line 1"},
                },
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": 7, "progress": 50, "_meta": {"x": 1}},
                },
            ],
        ),
        case(
            "A2A status-update events",
            "a2a",
            "3b241101-e2bb-4255-8caf-4136c566a962",
            [
                {
                    "kind": "status-update",
                    "taskId": "t-1",
                    "contextId": "c-1",
                    "status": {"state": "working"},
                    "final": False,
                },
                {
                    "kind": "artifact-update",
                    "taskId": "t-1",
                    "contextId": "c-1",
                    "artifact": {"artifactId": "a-1", "parts": [{"kind": "text", "text": "hi"}]},
                    "metadata": {"step": 2},
                },
            ],
        ),
        case(
            "HTTP server-sent events (JSON data, and text data as {data})",
            "http",
            "16fd2706-8baf-433b-82eb-8c7fada847da",
            [{"line": 1, "text": "starting"}, {"data": "plain text"}],
        ),
    ]
    vectors = {
        "spec": "https://agenttrustprotocol.org/spec/v0.3",
        "spec_version": "0.3.0",
        "status": "draft",
        "description": (
            "ATP v0.3.0 (draft) running hash of streamed responses (§7.8): h_0 = "
            "SHA256(UTF8('atp-stream|' + T)), d_n = SHA256(JCS(message_n)), h_n = "
            "SHA256(h_(n-1) || d_n) over the raw 32-byte digests, chain = hex(h_n). "
            "message_n is the message as forwarded without its atp/stream member (an object "
            "created to hold it stays, empty)."
        ),
        "carried_in": {
            "mcp": "params._meta['atp/stream']",
            "a2a": "metadata['atp/stream']",
            "http": "the event's JSON object, member 'atp/stream'",
        },
        "cases": cases,
    }
    OUT.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
