"""
Removed: a Task kept open across several invocations of its agent, and the index of
agent Tasks such a Task recorded in its outcome (earlier drafts of spec v0.3, §8.5). Spec
v0.3 (4509e84) has one Task per request of the principal (``Construct.run_task`` and
``run_task_stream``, with ``continues``), and nothing in this SDK records that index any
more.

Only the two readers below remain, unchanged, so that a tool that imports them (the
cross-implementation helper of aiquilibria-desktop, ``testdata/crossimpl/atp_cross.py``)
keeps importing while it moves to the new records; they read records of the earlier
drafts and are to be removed with that helper's use of them.
"""

import re
from typing import Any

from atp.core.hashing import hash_with_prefix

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




__all__ = ["check_session_index", "session_index"]
