"""ATP v0.2.1 interoperability vectors (spec §5.3, §5.5, §11.4).

``tests/vectors/vectors_v0.2.1.json`` is copied verbatim from the specification
repository (github.com/aiquilibria/agenttrustprotocol, ``test-vectors/vectors_v0.2.1.json``
at commit e014b30, SHA-256 83f70d5b2986aa64e500ff1610fbff73c40487f2d1a23dca0f23ef6f3d2b7770),
where ``test-vectors/generate_v0.2.1.py`` produces it. Refresh it from there; do not edit it
by hand.
"""

import json
from pathlib import Path

import pytest

from atp.core.hashing import (
    canonical_json,
    canonical_timestamp,
    compute_dependencies_hash,
    compute_proof_hash,
    hash_with_prefix,
)

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "vectors_v0.2.1.json").read_text(encoding="utf-8")
)


def test_vectors_target_spec_v0_2_1():
    assert VECTORS["spec_version"] == "0.2.1"


@pytest.mark.parametrize("case", VECTORS["canonical_json"], ids=lambda c: c["name"])
def test_canonical_json(case):
    data = json.loads(case["input"])
    assert canonical_json(data) == case["canonical"]
    assert hash_with_prefix(data) == case["hash"]


@pytest.mark.parametrize(
    "case",
    [c for c in VECTORS["canonical_json"] if c["name"].startswith("dependencies_")],
    ids=lambda c: c["name"],
)
def test_dependencies_hash(case):
    assert compute_dependencies_hash(json.loads(case["input"])) == case["hash"]


@pytest.mark.parametrize("case", VECTORS["timestamps"], ids=lambda c: c["input"])
def test_canonical_timestamp(case):
    assert canonical_timestamp(case["input"]) == case["canonical"]


@pytest.mark.parametrize("case", VECTORS["timestamps"], ids=lambda c: c["input"])
def test_canonical_timestamp_from_datetime(case):
    # Parsing to a datetime and rendering gives the same canonical form.
    from datetime import datetime

    dt = datetime.fromisoformat(canonical_timestamp(case["input"]).replace("Z", "+00:00"))
    assert canonical_timestamp(dt) == case["canonical"]


@pytest.mark.parametrize("case", VECTORS["proof_hash"], ids=lambda c: c["timestamp"])
def test_proof_hash(case):
    assert (
        compute_proof_hash(
            case["system_uri"],
            case["task_id"],
            case["invocation_hash"],
            case["outcome_hash"],
            case["dependencies_hash"],
            case["timestamp"],
            spec_version="0.2.1",
        )
        == case["proof_hash"]
    )
