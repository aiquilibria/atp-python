"""Wire-shape tests for Proof and Proof Sketch serialization (spec v0.2.1 §5.1, §5.3, §8.4)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from atp.core.hashing import compute_dependencies_hash, dependency_to_proof_entry
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    ONTOLOGY_URI,
    ONTOLOGY_VERSION,
    SPEC_VERSION,
    ATPMetadata,
    Cryptography,
    Dependency,
    DependencyEvaluation,
    ProofData,
    ProofDataTask,
    ProofSketch,
    StoredProof,
)

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
DEP_TASK_ID = "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"


def _request_context_dependency() -> Dependency:
    return Dependency(
        system_uri="https://exchange.example.com/systems/lab_analyzer",
        task_id=DEP_TASK_ID,
        challenge_url="https://lab-analyzer.example.com",
        reason="Lab results required as input context for this task",
        evaluations=[
            DependencyEvaluation(
                evaluation_type="integrity",
                evaluation_result="verified",
                evaluated_at=datetime(2026, 2, 7, 10, 30, 1, 234000, tzinfo=UTC),
            ),
            DependencyEvaluation(
                evaluation_type="quality",
                evaluation_policy="internal-qa-v1",
                evaluation_result="passed",
                # 11:30:02+01:00 is 10:30:02Z
                evaluated_at=datetime(2026, 2, 7, 11, 30, 2, tzinfo=timezone(timedelta(hours=1))),
            ),
        ],
    )


def _sketch(dependencies: list[Dependency]) -> ProofSketch:
    return ProofSketch(
        atp_metadata=ATPMetadata(
            system_uri="https://exchange.example.com/systems/a1b2b3",
            system_type="agent",
            task_id=TASK_ID,
            classification=DEFAULT_CLASSIFICATION,
        ),
        dependencies=dependencies,
        cryptography=Cryptography(
            invocation_hash="sha256:" + "a" * 64,
            outcome_hash="sha256:" + "b" * 64,
            dependencies_hash=compute_dependencies_hash(dependencies),
        ),
        timestamp=datetime(2026, 2, 7, 10, 30, 0, 120000, tzinfo=UTC),
    )


EXPECTED_ENTRY = {
    "system_uri": "https://exchange.example.com/systems/lab_analyzer",
    "task_id": DEP_TASK_ID,
    "evaluations": [
        {
            "evaluation_type": "integrity",
            "evaluation_result": "verified",
            "evaluated_at": "2026-02-07T10:30:01.234Z",
        },
        {
            "evaluation_type": "quality",
            "evaluation_policy": "internal-qa-v1",
            "evaluation_result": "passed",
            "evaluated_at": "2026-02-07T10:30:02Z",
        },
    ],
}

# vectors_v0.2.1.json, canonical_json["dependencies_with_evaluations"]
VECTOR_DEPS_HASH = "sha256:2414665f56566587bf8fa9c7780925b04d0c95aaa1c82ae77e9b7ee986a0f165"


class TestDependencyEntries:
    def test_request_context_members_are_stripped(self):
        assert dependency_to_proof_entry(_request_context_dependency()) == EXPECTED_ENTRY

    def test_hash_matches_vector_despite_request_context_members(self):
        assert compute_dependencies_hash([_request_context_dependency()]) == VECTOR_DEPS_HASH

    def test_empty_evaluations_and_null_policy_are_omitted(self):
        dep = Dependency(system_uri="https://x/systems/s", task_id=DEP_TASK_ID)
        assert dependency_to_proof_entry(dep) == {
            "system_uri": "https://x/systems/s",
            "task_id": DEP_TASK_ID,
        }
        entry = dependency_to_proof_entry(
            {
                "system_uri": "https://x/systems/s",
                "task_id": DEP_TASK_ID,
                "challenge_url": "https://worker",
                "evaluations": [
                    {
                        "evaluation_type": "integrity",
                        "evaluation_policy": None,
                        "evaluation_result": "verified",
                        "evaluated_at": "2026-02-07T10:30:00.000Z",
                    }
                ],
            }
        )
        assert entry["evaluations"] == [
            {
                "evaluation_type": "integrity",
                "evaluation_result": "verified",
                "evaluated_at": "2026-02-07T10:30:00Z",
            }
        ]
        assert "challenge_url" not in entry

    def test_system_uri_required_in_proof(self):
        with pytest.raises(ValueError, match="system_uri"):
            dependency_to_proof_entry(Dependency(task_id=DEP_TASK_ID))


class TestProofSketchSerialization:
    def test_sketch_json_shape(self):
        data = _sketch([_request_context_dependency()]).model_dump(mode="json")
        assert data["timestamp"] == "2026-02-07T10:30:00.12Z"
        assert data["dependencies"] == [EXPECTED_ENTRY]
        assert data["cryptography"]["dependencies_hash"] == VECTOR_DEPS_HASH
        meta = data["atp_metadata"]
        assert meta["spec_version"] == SPEC_VERSION == "0.2.1"
        assert meta["spec_uri"] == "https://agenttrustprotocol.org/spec/v0.2"
        ontology = meta["classification"]["ontology"]
        assert ontology["ontology_version"] == ONTOLOGY_VERSION == "0.2.0"
        assert ontology["ontology_uri"] == ONTOLOGY_URI

    def test_sketch_json_round_trips(self):
        sketch = _sketch([_request_context_dependency()])
        again = ProofSketch.model_validate_json(sketch.model_dump_json())
        assert again.model_dump(mode="json") == sketch.model_dump(mode="json")

    def test_whole_second_timestamp_has_no_fraction(self):
        sketch = _sketch([])
        sketch.timestamp = datetime(2026, 2, 7, 10, 30, tzinfo=UTC)
        assert sketch.model_dump(mode="json")["timestamp"] == "2026-02-07T10:30:00Z"
        assert sketch.model_dump(mode="json")["dependencies"] == []


class TestStoredProofSerialization:
    def test_stored_proof_timestamps_and_dependencies(self):
        now = datetime(2026, 2, 7, 10, 30, 5, 900000, tzinfo=UTC)
        stored = StoredProof(
            proof_data=ProofData(
                task=ProofDataTask(
                    system_uri="https://exchange.example.com/systems/a1b2b3",
                    task_id=TASK_ID,
                    invocation={},
                    invocation_hash="sha256:" + "a" * 64,
                    outcome={},
                    outcome_hash="sha256:" + "b" * 64,
                    timestamp=datetime(2026, 2, 7, 10, 30, 0, 123000, tzinfo=UTC),
                ),
                dependencies=[_request_context_dependency()],
            ),
            created_at=now,
            expires_at=now + timedelta(days=90),
        )
        data = stored.model_dump(mode="json")
        assert data["created_at"] == "2026-02-07T10:30:05.9Z"
        assert data["expires_at"] == "2026-05-08T10:30:05.9Z"
        assert data["proof_data"]["task"]["timestamp"] == "2026-02-07T10:30:00.123Z"
        assert data["proof_data"]["dependencies"] == [EXPECTED_ENTRY]
