"""
Ontology v0.3.0 (spec v0.3 §6.2): the capability registry of each accepted ontology
version (v0.2.0, v0.2.1, v0.3.0), ``tool-use`` valid only under v0.3.0, and the
classification checks of verification (§9.2) and of a commit (§11.5 step 7).
"""

import os
import re
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPCommitError
from atp.core.models import (
    ACCEPTED_ONTOLOGY_URIS,
    CAPABILITY_REGISTRY,
    DEFAULT_CLASSIFICATION,
    ONTOLOGY_URI_0_2_0,
    ONTOLOGY_URI_0_2_1,
    ONTOLOGY_URI_0_3_0,
    TOOL_USE,
    TOOL_USE_CLASSIFICATION,
    UNCLASSIFIED,
    Capability,
    Ontology,
    check_classification,
    classification_of,
    classification_record,
    ontology_for,
)
from atp.core.proof import build_invocation, build_outcome, build_proof
from atp.core.verification import check_proof_hashes, check_sketch, verify_proof
from tests.conftest import TEST_SIGNING_KEY

EXCHANGE = "http://test.example.com"
SYSTEM_ID = "a1b2b3"
SYSTEM_URI = f"{EXCHANGE}/systems/{SYSTEM_ID}"
TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"

SPEC_REPO = Path(
    os.environ.get(
        "ATP_SPEC_REPO", Path(__file__).resolve().parents[3] / "agenttrustprotocol-desktop"
    )
)


def _classification(version: str, uri: str, *capabilities: str) -> Capability:
    return Capability(
        ontology=Ontology(
            ontology_version=version, ontology_uri=uri, capabilities=list(capabilities)
        )
    )


def _proof(classification: Capability):
    return build_proof(
        system_uri=SYSTEM_URI,
        task_id=TASK_ID,
        invocation=build_invocation({"tool": "read_file", "path": "notes.txt"}),
        outcome=build_outcome({"content": "hello"}),
        system_type="construct",
        classification=classification,
        timestamp=datetime(2026, 12, 22, 10, 30, tzinfo=UTC),
        ttl_seconds=86400,
    )


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------


def test_the_accepted_ontology_versions():
    assert ACCEPTED_ONTOLOGY_URIS == {
        "https://agenttrustprotocol.org/ontology/v0.2.0": "0.2.0",
        "https://agenttrustprotocol.org/ontology/v0.2.1": "0.2.1",
        "https://agenttrustprotocol.org/ontology/v0.3.0": "0.3.0",
    }
    assert ONTOLOGY_URI_0_3_0 == "https://agenttrustprotocol.org/ontology/v0.3.0"


def test_each_registry_is_exhaustive_for_its_version():
    v020, v021, v030 = (CAPABILITY_REGISTRY[v] for v in ("0.2.0", "0.2.1", "0.3.0"))
    assert TOOL_USE == "tool-use"
    assert v021 == v020 | {UNCLASSIFIED}
    assert v030 == v021 | {TOOL_USE}
    assert TOOL_USE not in v020 and TOOL_USE not in v021
    assert UNCLASSIFIED not in v020
    assert len(v020) == 48


def _published(page: Path) -> set[str]:
    text = page.read_text()
    registry = text.split("## Capability Registry", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"`([a-z0-9-]+)`", registry))


@pytest.mark.skipif(
    not (SPEC_REPO / "docs/ontology/v0.3.0.md").exists(),
    reason="the specification repository is not available (ATP_SPEC_REPO)",
)
def test_the_registries_equal_the_published_ontology_pages():
    for version in ("0.2.0", "0.2.1", "0.3.0"):
        page = SPEC_REPO / f"docs/ontology/v{version}.md"
        assert _published(page) == CAPABILITY_REGISTRY[version], version


# ---------------------------------------------------------------------------
# Classifications the SDK makes
# ---------------------------------------------------------------------------


def test_tool_use_is_recorded_under_ontology_v0_3_0():
    assert classification_record(TOOL_USE_CLASSIFICATION) == {
        "ontology": {
            "ontology_version": "0.3.0",
            "ontology_uri": "https://agenttrustprotocol.org/ontology/v0.3.0",
            "capabilities": ["tool-use"],
        }
    }
    assert check_classification(TOOL_USE_CLASSIFICATION)[0]


def test_the_default_stays_unclassified_under_v0_2_1():
    record = classification_record(DEFAULT_CLASSIFICATION)
    assert record["ontology"]["capabilities"] == [UNCLASSIFIED]
    assert record["ontology"]["ontology_uri"] == ONTOLOGY_URI_0_2_1
    assert check_classification(DEFAULT_CLASSIFICATION)[0]


def test_ontology_for_names_the_earliest_version_under_which_all_are_valid():
    assert ontology_for(["text-generation"]) == ("0.2.1", ONTOLOGY_URI_0_2_1)
    assert ontology_for([UNCLASSIFIED]) == ("0.2.1", ONTOLOGY_URI_0_2_1)
    assert ontology_for([TOOL_USE]) == ("0.3.0", ONTOLOGY_URI_0_3_0)
    assert ontology_for(["code-generation", TOOL_USE]) == ("0.3.0", ONTOLOGY_URI_0_3_0)
    assert classification_of([TOOL_USE]) == TOOL_USE_CLASSIFICATION
    # An unknown identifier names the latest, under which it is refused.
    unknown = classification_of(["code-review"])
    assert unknown.ontology.ontology_uri == ONTOLOGY_URI_0_3_0
    assert not check_classification(unknown)[0]


# ---------------------------------------------------------------------------
# check_classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "uri", "capability"),
    [
        ("0.2.0", ONTOLOGY_URI_0_2_0, "question-answering"),
        ("0.2.1", ONTOLOGY_URI_0_2_1, "question-answering"),
        ("0.2.1", ONTOLOGY_URI_0_2_1, UNCLASSIFIED),
        ("0.3.0", ONTOLOGY_URI_0_3_0, "question-answering"),
        ("0.3.0", ONTOLOGY_URI_0_3_0, UNCLASSIFIED),
        ("0.3.0", ONTOLOGY_URI_0_3_0, TOOL_USE),
    ],
)
def test_valid_under_each_accepted_version(version, uri, capability):
    assert check_classification(_classification(version, uri, capability)) == (
        True,
        "The classification is valid",
    )


@pytest.mark.parametrize(
    ("version", "uri", "capability"),
    [
        ("0.2.0", ONTOLOGY_URI_0_2_0, TOOL_USE),
        ("0.2.1", ONTOLOGY_URI_0_2_1, TOOL_USE),
        ("0.2.0", ONTOLOGY_URI_0_2_0, UNCLASSIFIED),
        ("0.3.0", ONTOLOGY_URI_0_3_0, "code-review"),
    ],
)
def test_an_identifier_outside_the_versions_registry_is_refused(version, uri, capability):
    ok, reason = check_classification(_classification(version, uri, capability))
    assert not ok and f"registry of ontology v{version}" in reason


@pytest.mark.parametrize(
    "uri",
    [
        "https://agenttrustprotocol.org/ontology/v0.2.2",  # drafted, never published
        "https://agenttrustprotocol.org/ontology/v0.4.0",
        "https://example.com/ontology",
    ],
)
def test_an_ontology_version_not_accepted_is_refused(uri):
    ok, reason = check_classification(
        {"ontology": {"ontology_uri": uri, "capabilities": ["text-generation"]}}
    )
    assert not ok and "names no accepted ontology version" in reason


def test_other_refusals():
    def refused(ontology: dict) -> str:
        ok, reason = check_classification({"ontology": ontology})
        assert not ok
        return reason

    assert "not the version of" in refused(
        {
            "ontology_version": "0.2.1",
            "ontology_uri": ONTOLOGY_URI_0_3_0,
            "capabilities": ["tool-use"],
        }
    )
    assert "at least one of" in refused({"ontology_uri": ONTOLOGY_URI_0_3_0})
    assert "at least one of" in refused(
        {"ontology_uri": ONTOLOGY_URI_0_3_0, "capabilities": [], "occupation": None}
    )
    assert "only capability" in refused(
        {"ontology_uri": ONTOLOGY_URI_0_3_0, "capabilities": [UNCLASSIFIED, TOOL_USE]}
    )
    assert "O*NET" in refused({"ontology_uri": ONTOLOGY_URI_0_3_0, "occupation": "nurse"})
    assert "list of strings" in refused({"ontology_uri": ONTOLOGY_URI_0_3_0, "capabilities": "x"})
    assert not check_classification(None)[0]
    assert not check_classification({"description": "no ontology"})[0]


def test_null_and_empty_members_count_as_absent():
    # As recorded by a system that keeps null members (the Exchange vectors do).
    assert check_classification(
        {
            "description": None,
            "ontology": {
                "ontology_uri": ONTOLOGY_URI_0_3_0,
                "ontology_version": "0.3.0",
                "occupation": None,
                "work_activities": [],
                "capabilities": [TOOL_USE],
            },
        }
    )[0]


# ---------------------------------------------------------------------------
# Verification accepts v0.2.0, v0.2.1, v0.3.0 (§6.2, §9.2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "uri", "capability"),
    [
        ("0.2.0", ONTOLOGY_URI_0_2_0, "question-answering"),
        ("0.2.1", ONTOLOGY_URI_0_2_1, UNCLASSIFIED),
        ("0.3.0", ONTOLOGY_URI_0_3_0, TOOL_USE),
    ],
)
def test_verification_accepts_each_ontology_version(version, uri, capability):
    proof = _proof(_classification(version, uri, capability))
    record = proof.model_dump(mode="json")
    sketch = proof.to_sketch()
    assert check_proof_hashes(record)[0]
    assert check_sketch(sketch)[0]
    assert verify_proof(record, sketch) == (True, "Proof matches the committed Proof Sketch")


def test_verification_refuses_tool_use_under_v0_2_1():
    # Hashes consistent, but tool-use is not an identifier of ontology v0.2.1.
    proof = _proof(_classification("0.2.1", ONTOLOGY_URI_0_2_1, TOOL_USE))
    record = proof.model_dump(mode="json")
    ok, reason = verify_proof(record, proof.to_sketch())
    assert not ok and "not in the registry of ontology v0.2.1" in reason
    ok, reason = check_sketch(proof.to_sketch())
    assert not ok and "Proof Sketch classification is not valid" in reason


def test_verification_refuses_an_unknown_ontology_version():
    proof = _proof(
        _classification("0.2.2", "https://agenttrustprotocol.org/ontology/v0.2.2", TOOL_USE)
    )
    ok, reason = verify_proof(proof.model_dump(mode="json"), proof.to_sketch())
    assert not ok and "names no accepted ontology version" in reason


# ---------------------------------------------------------------------------
# A commit refuses what the Exchange refuses (§11.5 step 7)
# ---------------------------------------------------------------------------


def _committing(client: ATPClient):
    response = MagicMock()
    response.status_code = 201
    response.json.return_value = {
        "commit_id": "5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d",
        "system_id": SYSTEM_ID,
        "task_id": TASK_ID,
        "status": "confirmed",
        "cataloged_at": "2026-12-22T10:30:00.41Z",
        "created_at": "2026-12-22T10:30:00.4Z",
        "message": "Commit confirmed",
    }
    http = AsyncMock()
    http.post = AsyncMock(return_value=response)
    return patch.object(client, "_get_client", return_value=http), http


@pytest.fixture
def client():
    return ATPClient(
        ATPConfig(api_key="test-key", exchange_url=EXCHANGE, signing_key=TEST_SIGNING_KEY)
    )


async def test_a_tool_use_commit_is_sent(client):
    proof = _proof(TOOL_USE_CLASSIFICATION)
    patcher, http = _committing(client)
    with patcher:
        await client.create_commit(SYSTEM_ID, TASK_ID, proof.to_sketch())
    sent = http.post.call_args.kwargs["json"]["proof"]["atp_metadata"]["classification"]
    assert sent == classification_record(TOOL_USE_CLASSIFICATION)


async def test_a_commit_of_tool_use_under_v0_2_1_is_refused_before_sending(client):
    proof = _proof(_classification("0.2.1", ONTOLOGY_URI_0_2_1, TOOL_USE))
    patcher, http = _committing(client)
    with patcher, pytest.raises(ATPCommitError, match="registry of ontology v0.2.1"):
        await client.create_commit(SYSTEM_ID, TASK_ID, proof.to_sketch())
    http.post.assert_not_awaited()


@pytest.mark.parametrize(
    ("version", "accepted"),
    [
        (None, True),  # absent or null: not checked
        ("0.3.0", True),  # the version the URI names
        ("0.2.1", False),  # another accepted version
        ("", False),  # empty: present, and not the version
        ("v0.3.0", False),
        ("0.3", False),
        (0.3, False),  # not a string
    ],
)
def test_ontology_version_must_be_the_version_the_uri_names(version, accepted):
    ontology = {"ontology_uri": ONTOLOGY_URI_0_3_0, "capabilities": [TOOL_USE]}
    if version is not None:
        ontology["ontology_version"] = version
    ok, reason = check_classification({"ontology": ontology})
    assert ok is accepted, reason
    if not accepted:
        assert "is not the version of" in reason
