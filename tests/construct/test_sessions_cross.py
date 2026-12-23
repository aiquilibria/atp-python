"""
A session recorded by the SDK, checked with aiquilibria-desktop's verifier
(cross-implementation, spec §8.5): R's Proof against its commit, the index
``outcome.result.response.tasks`` (``construct.SessionIndex``), each recorded
``proof_hash`` against the agent Task's commit, and ``construct.CheckSessionIndex``.

Skipped unless ``ATP_GO_REPO`` names a checkout of aiquilibria-desktop and ``go`` is
installed::

    ATP_GO_REPO=~/Documents/aiquilibria-desktop uv run --extra dev \\
        pytest tests/construct/test_sessions_cross.py

The Go side is ``tests/go/session_index/main.go``, run from inside the checkout
(``go run <file>``); nothing in aiquilibria-desktop is changed.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from atp.construct import Grant
from atp.construct.sessions import SESSION_CLASSIFICATION

from .test_sessions import NOTES, run, standin, target  # noqa: F401

GO_REPO = os.environ.get("ATP_GO_REPO", "")
HELPER = Path(__file__).resolve().parents[1] / "go" / "session_index" / "main.go"

pytestmark = pytest.mark.skipif(
    not GO_REPO or shutil.which("go") is None,
    reason="set ATP_GO_REPO to a checkout of aiquilibria-desktop (and install go) to run this",
)


def go_check(payload: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["go", "run", str(HELPER)],
        cwd=Path(GO_REPO).expanduser(),
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=600,
    )


@pytest.mark.parametrize("continued", [False, True])
async def test_the_go_verifier_reads_a_python_session(gateway, standin, exchange, continued):  # noqa: F811
    construct = gateway.construct
    earlier = None
    if continued:
        earlier = (await construct.open_session(target(standin), [Grant(NOTES)])).task_id
        await run(construct.session_turn(earlier, "before"))
    session = (
        await construct.open_session(
            target(standin),
            [Grant(NOTES)],
            continues=earlier,
            classification=SESSION_CLASSIFICATION,
        )
    ).task_id
    for text in ("one", "two", "three"):
        await run(construct.session_turn(session, text))
    await construct.close_session(session)
    proof = await construct.proofs.get_record(session)
    agents = {
        e["task_id"]: exchange.sketch(standin.client.system_id, e["task_id"])
        for e in proof["outcome"]["result"]["response"]["tasks"]
    }
    payload = {
        "proof": proof,
        "sketch": exchange.sketch(construct.system_id, session),
        "agent_sketches": agents,
    }
    done = go_check(payload)
    assert done.returncode == 0, done.stderr + done.stdout
    assert json.loads(done.stdout) == {"turns": 3}

    # A tampered index fails there too.
    forged = json.loads(json.dumps(proof))
    forged["outcome"]["result"]["response"]["tasks"][0]["proof_hash"] = "0" * 64
    done = go_check({**payload, "proof": forged})
    assert done.returncode != 0
