"""Wire-shape tests for Proof and Proof Sketch serialization (spec v0.2.1 §5.1, §5.3, §8.4)."""

import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from atp.core.hashing import compute_dependencies_hash, dependency_to_proof_entry, hash_with_prefix
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    ONTOLOGY_URI,
    ONTOLOGY_VERSION,
    SPEC_VERSION,
    ATPMetadata,
    Cryptography,
    Dependency,
    DependencyEvaluation,
    ProofSketch,
)
from atp.core.proof import (
    build_invocation,
    build_outcome,
    build_proof,
    is_valid_task_id,
    new_task_id,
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
        assert meta["spec_version"] == SPEC_VERSION == "0.3.0"
        assert meta["spec_uri"] == "https://agenttrustprotocol.org/spec/v0.3"
        ontology = meta["classification"]["ontology"]
        assert ontology["ontology_version"] == ONTOLOGY_VERSION == "0.2.1"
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


class TestProofSerialization:
    def test_full_proof_shape(self):
        created = datetime(2026, 2, 7, 10, 30, 5, 900000, tzinfo=UTC)
        proof = build_proof(
            system_uri="https://exchange.example.com/systems/a1b2b3",
            task_id=TASK_ID,
            invocation=build_invocation("q"),
            outcome=build_outcome("a"),
            classification=DEFAULT_CLASSIFICATION,
            dependencies=[_request_context_dependency()],
            timestamp=datetime(2026, 2, 7, 10, 30, 0, 123000, tzinfo=UTC),
            created_at=created,
            ttl_seconds=90 * 86400,
        )
        data = proof.model_dump(mode="json")
        assert list(data) == [
            "atp_metadata",
            "invocation",
            "outcome",
            "dependencies",
            "cryptography",
            "timestamp",
            "storage",
        ]
        assert data["timestamp"] == "2026-02-07T10:30:00.123Z"
        assert data["storage"] == {
            "created_at": "2026-02-07T10:30:05.9Z",
            "ttl_days": 90,
            "expires_at": "2026-05-08T10:30:05.9Z",
        }
        assert data["dependencies"] == [EXPECTED_ENTRY]
        assert data["cryptography"]["dependencies_hash"] == VECTOR_DEPS_HASH

    def test_sketch_is_the_proof_without_content(self):
        proof = build_proof(
            system_uri="https://exchange.example.com/systems/a1b2b3",
            task_id=TASK_ID,
            invocation=build_invocation("q"),
            outcome=build_outcome("a"),
            ttl_seconds=3600,
        )
        sketch = proof.to_sketch().model_dump(mode="json")
        full = proof.model_dump(mode="json")
        assert set(sketch) == {"atp_metadata", "dependencies", "cryptography", "timestamp"}
        for key in sketch:
            assert sketch[key] == full[key]

    def test_extra_members_are_recorded_and_hashed(self):
        outcome = build_outcome("a")
        outcome["result"]["artifacts"] = {"chart": "c1"}
        proof = build_proof(
            system_uri="https://x/systems/s",
            task_id=TASK_ID,
            invocation=build_invocation("q", source="schedule", method="scheduled"),
            outcome=outcome,
            ttl_seconds=3600,
        )
        data = proof.model_dump(mode="json")
        assert data["outcome"]["result"]["artifacts"] == {"chart": "c1"}
        assert data["cryptography"]["outcome_hash"] == hash_with_prefix(data["outcome"])

    def test_build_proof_requires_uuid4(self):
        with pytest.raises(ValueError, match="version 4 UUID"):
            build_proof(
                system_uri="https://x/systems/s",
                task_id="task_456",
                invocation={},
                outcome={},
                ttl_seconds=60,
            )


class TestInvocationOutcomeShape:
    # vectors_v0.2.1.json, canonical_json["invocation"] and ["outcome"]
    INVOCATION_HASH = "sha256:e005c5534cb8a7938126f3f124c8a91392e7460b563477178ad4ea119731b38c"
    OUTCOME_HASH = "sha256:16249332061032857f6bb41db8e63dd8d4318b911fb3dc514ee4708a6e8ca8e7"

    def test_build_invocation_matches_vector(self):
        invocation = build_invocation(
            "Résumé of <patient> & labs?",
            source="user_api",
            requester_system_uri="https://exchange.example.com/systems/xyz",
            authenticated=True,
            context={},
            parameters={"temperature": 0.7, "max_tokens": 512},
        )
        assert hash_with_prefix(invocation) == self.INVOCATION_HASH

    def test_build_outcome_matches_vector(self):
        outcome = build_outcome("Diagnosis: “stable”")
        assert outcome == {
            "result": {"response": "Diagnosis: “stable”", "actions": []},
            "status": "success",
            "error": None,
        }
        assert hash_with_prefix(outcome) == self.OUTCOME_HASH

    def test_minimal_invocation(self):
        assert build_invocation("What is 2+2?") == {
            "method": "query",
            "trigger": {"source": "user_api"},
            "input": {"query": "What is 2+2?"},
        }


class TestTaskIds:
    def test_new_task_id_is_uuid4(self):
        tid = new_task_id()
        assert is_valid_task_id(tid)
        assert uuid.UUID(tid).version == 4

    @pytest.mark.parametrize(
        "bad",
        [
            "task_456",
            "",
            "1F0E6C58-9F3A-4D2B-8C47-5A9E2D7B6C1A",  # not lowercase
            "1f0e6c589f3a4d2b8c475a9e2d7b6c1a",  # not hyphenated
            "1f0e6c58-9f3a-1d2b-8c47-5a9e2d7b6c1a",  # version 1
        ],
    )
    def test_invalid_task_ids(self, bad):
        assert not is_valid_task_id(bad)
