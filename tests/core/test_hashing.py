"""
Tests for ATP hashing utilities
"""

import hashlib
import json
from datetime import UTC, datetime

import pytest

from atp.core.hashing import (
    JSONTextError,
    canonical_timestamp,
    check_context,
    compute_classification_hash,
    compute_context_hash,
    compute_data_hash,
    compute_dependencies_hash,
    compute_proof_hash,
    compute_sha256,
    hash_with_prefix,
    parse_json,
    parse_timestamp,
    proof_hash_formula,
)
from atp.core.models import DEFAULT_CLASSIFICATION, Dependency, DependencyEvaluation


class TestComputeResponseHash:
    """Test response hash computation."""

    def test_hash_simple_string(self):
        """Test hashing a simple string."""
        result = compute_data_hash("Hello, world!")
        assert isinstance(result, str)
        assert len(result) == 64  # SHA256 hex digest is 64 characters

    def test_hash_empty_string(self):
        """Test hashing an empty string."""
        result = compute_data_hash("")
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_unicode_string(self):
        """Test hashing a Unicode string."""
        result = compute_data_hash("Hello 世界 🌍")
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_multiline_string(self):
        """Test hashing a multi-line string."""
        text = """Line 1
Line 2
Line 3"""
        result = compute_data_hash(text)
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_deterministic(self):
        """Test that hashing is deterministic."""
        text = "Test message"
        hash1 = compute_data_hash(text)
        hash2 = compute_data_hash(text)
        assert hash1 == hash2

    def test_hash_different_inputs(self):
        """Test that different inputs produce different hashes."""
        hash1 = compute_data_hash("input1")
        hash2 = compute_data_hash("input2")
        assert hash1 != hash2

    def test_hash_dict_response(self):
        """Test hashing a dictionary response."""
        response = {"status": "success", "result": 42}
        result = compute_data_hash(response)
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_list_response(self):
        """Test hashing a list response."""
        response = [1, 2, 3, "a", "b", "c"]
        result = compute_data_hash(response)
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_other_types(self):
        """Test hashing other types (int, bool, etc)."""
        # Test integer
        result_int = compute_data_hash(42)
        assert isinstance(result_int, str)
        assert len(result_int) == 64

        # Test boolean
        result_bool = compute_data_hash(True)
        assert isinstance(result_bool, str)
        assert len(result_bool) == 64

        # Test None
        result_none = compute_data_hash(None)
        assert isinstance(result_none, str)
        assert len(result_none) == 64


class TestComputeTaskHash:
    """Test task hash computation."""

    def test_hash_simple_dict(self):
        """Test hashing a simple dictionary."""
        task_data = {"task_id": "123", "input": "test"}
        result = compute_data_hash(task_data)
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_empty_dict(self):
        """Test hashing an empty dictionary."""
        result = compute_data_hash({})
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_nested_dict(self):
        """Test hashing a nested dictionary."""
        task_data = {
            "task_id": "123",
            "params": {"a": 1, "b": 2},
            "metadata": {"timestamp": "2026-01-19"},
        }
        result = compute_data_hash(task_data)
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_with_list(self):
        """Test hashing a dictionary containing lists."""
        task_data = {"items": [1, 2, 3], "tags": ["a", "b", "c"]}
        result = compute_data_hash(task_data)
        assert isinstance(result, str)
        assert len(result) == 64

    def test_hash_deterministic(self):
        """Test that hashing is deterministic."""
        task_data = {"task_id": "123", "input": "test"}
        hash1 = compute_data_hash(task_data)
        hash2 = compute_data_hash(task_data)
        assert hash1 == hash2

    def test_hash_different_dicts(self):
        """Test that different dictionaries produce different hashes."""
        hash1 = compute_data_hash({"key": "value1"})
        hash2 = compute_data_hash({"key": "value2"})
        assert hash1 != hash2

    def test_hash_key_order_independent(self):
        """Test that key order doesn't affect hash (using sort_keys)."""
        dict1 = {"a": 1, "b": 2, "c": 3}
        dict2 = {"c": 3, "a": 1, "b": 2}
        hash1 = compute_data_hash(dict1)
        hash2 = compute_data_hash(dict2)
        # Hashes should be the same since JSON serialization sorts keys
        assert hash1 == hash2


class TestComputeDependenciesHash:
    """Tests for compute_dependencies_hash."""

    def test_none_produces_real_hash(self):
        """None input returns a sha256:-prefixed hash, not None."""
        result = compute_dependencies_hash(None)
        assert result.startswith("sha256:")
        assert len(result) == len("sha256:") + 64

    def test_empty_list_produces_real_hash(self):
        """Empty list returns a sha256:-prefixed hash, not None."""
        result = compute_dependencies_hash([])
        assert result.startswith("sha256:")
        assert len(result) == len("sha256:") + 64

    def test_none_and_empty_list_are_equal(self):
        """None and [] produce identical hashes — both mean 'no dependencies'."""
        assert compute_dependencies_hash(None) == compute_dependencies_hash([])

    def test_empty_deps_matches_sha256_of_empty_json_array(self):
        """Empty deps hash == sha256:SHA256('[]') — matches Go's ComputeDependenciesHash."""
        expected_hex = hashlib.sha256(b"[]").hexdigest()
        assert compute_dependencies_hash([]) == f"sha256:{expected_hex}"

    def test_deterministic(self):
        """Same input always produces the same hash."""
        dep = Dependency(
            system_uri="https://exchange.example.com/systems/sys_abc",
            task_id="task-123",
        )
        h1 = compute_dependencies_hash([dep])
        h2 = compute_dependencies_hash([dep])
        assert h1 == h2

    def test_different_deps_produce_different_hashes(self):
        """Different dependency lists produce different hashes."""
        dep_a = Dependency(system_uri="https://exchange.example.com/systems/sys_a", task_id="t1")
        dep_b = Dependency(system_uri="https://exchange.example.com/systems/sys_b", task_id="t2")
        assert compute_dependencies_hash([dep_a]) != compute_dependencies_hash([dep_b])

    def test_single_dep_without_evaluations_omits_evaluations_field(self):
        """
        A dependency with no evaluations must produce the same hash as
        Go's json.Marshal, which omits the evaluations field (omitempty).

        Expected JSON: [{"system_uri":"...","task_id":"..."}]
        """
        dep = Dependency(
            system_uri="https://exchange.example.com/systems/sys_abc",
            task_id="550e8400-e29b-41d4-a716-446655440000",
        )
        expected_json = json.dumps(
            [
                {
                    "system_uri": "https://exchange.example.com/systems/sys_abc",
                    "task_id": "550e8400-e29b-41d4-a716-446655440000",
                }
            ],
            separators=(",", ":"),
        )
        expected = "sha256:" + hashlib.sha256(expected_json.encode()).hexdigest()
        assert compute_dependencies_hash([dep]) == expected

    def test_dep_with_evaluation_included(self):
        """Dependencies with evaluations include the evaluations field."""
        ev = DependencyEvaluation(
            evaluation_type="integrity",
            evaluation_result="verified",
            evaluated_at=datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC),
        )
        dep = Dependency(
            system_uri="https://exchange.example.com/systems/sys_abc",
            task_id="task-123",
            evaluations=[ev],
        )
        result = compute_dependencies_hash([dep])
        # Must be different from a dep without evaluations
        dep_no_eval = Dependency(
            system_uri="https://exchange.example.com/systems/sys_abc",
            task_id="task-123",
        )
        assert result != compute_dependencies_hash([dep_no_eval])

    def test_dep_with_evaluation_policy_omitted_when_none(self):
        """evaluation_policy is omitted from the hash when None (matches Go omitempty)."""
        ev_with_policy = DependencyEvaluation(
            evaluation_type="integrity",
            evaluation_policy="strict",
            evaluation_result="verified",
            evaluated_at=datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC),
        )
        ev_without_policy = DependencyEvaluation(
            evaluation_type="integrity",
            evaluation_result="verified",
            evaluated_at=datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC),
        )
        dep_uri = "https://exchange.example.com/systems/sys_abc"
        dep_with = Dependency(system_uri=dep_uri, task_id="t1", evaluations=[ev_with_policy])
        dep_without = Dependency(system_uri=dep_uri, task_id="t1", evaluations=[ev_without_policy])
        # Different policy → different hash
        assert compute_dependencies_hash([dep_with]) != compute_dependencies_hash([dep_without])

    def test_accepts_dict_form(self):
        """compute_dependencies_hash also accepts plain dicts (useful for testing)."""
        dep_dict = {"system_uri": "https://exchange.example.com/systems/sys_x", "task_id": "t1"}
        dep_obj = Dependency(system_uri="https://exchange.example.com/systems/sys_x", task_id="t1")
        assert compute_dependencies_hash([dep_dict]) == compute_dependencies_hash([dep_obj])

    def test_multiple_deps_order_matters(self):
        """Dependency order affects the hash (list is ordered, not a set)."""
        dep_a = Dependency(system_uri="https://exchange.example.com/systems/sys_a", task_id="t1")
        dep_b = Dependency(system_uri="https://exchange.example.com/systems/sys_b", task_id="t2")
        assert compute_dependencies_hash([dep_a, dep_b]) != compute_dependencies_hash(
            [dep_b, dep_a]
        )

    def test_dep_with_evaluation_canonical_key_order(self):
        """
        Dependency with evaluations must produce a hash from alphabetically-sorted
        keys at every nesting level (ATP §5.3).

        Canonical JSON for a dep with one integrity evaluation must be:
          [{"evaluations":[{"evaluated_at":"...","evaluation_result":"...","evaluation_type":"..."}],
            "system_uri":"...","task_id":"..."}]

        Keys are sorted alphabetically:
          dep-level:  evaluations < system_uri < task_id  (e < s < t)
          eval-level: evaluated_at < evaluation_result < evaluation_type
                      ("d" < "r" < "t" at position 11 after "evaluation_")
        """
        ev = DependencyEvaluation(
            evaluation_type="integrity",
            evaluation_result="verified",
            evaluated_at=datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC),
        )
        dep = Dependency(
            system_uri="https://exchange.example.com/systems/sys_abc",
            task_id="550e8400-e29b-41d4-a716-446655440000",
            evaluations=[ev],
        )
        expected_json = json.dumps(
            [
                {
                    "evaluations": [
                        {
                            "evaluated_at": "2026-03-01T12:00:00Z",
                            "evaluation_result": "verified",
                            "evaluation_type": "integrity",
                        }
                    ],
                    "system_uri": "https://exchange.example.com/systems/sys_abc",
                    "task_id": "550e8400-e29b-41d4-a716-446655440000",
                }
            ],
            separators=(",", ":"),
        )
        expected = "sha256:" + hashlib.sha256(expected_json.encode()).hexdigest()
        assert compute_dependencies_hash([dep]) == expected

    def test_dep_with_evaluation_policy_canonical_key_order(self):
        """
        When evaluation_policy is present, sorted key order at eval level is:
          evaluated_at < evaluation_policy < evaluation_result < evaluation_type
          ("d" < "p" < "r" < "t" at position 11 after "evaluation_")
        """
        ev = DependencyEvaluation(
            evaluation_type="quality",
            evaluation_policy="internal-qa-v1",
            evaluation_result="passed",
            evaluated_at=datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC),
        )
        dep = Dependency(
            system_uri="https://exchange.example.com/systems/sys_abc",
            task_id="550e8400-e29b-41d4-a716-446655440000",
            evaluations=[ev],
        )
        expected_json = json.dumps(
            [
                {
                    "evaluations": [
                        {
                            "evaluated_at": "2026-03-01T12:00:00Z",
                            "evaluation_policy": "internal-qa-v1",
                            "evaluation_result": "passed",
                            "evaluation_type": "quality",
                        }
                    ],
                    "system_uri": "https://exchange.example.com/systems/sys_abc",
                    "task_id": "550e8400-e29b-41d4-a716-446655440000",
                }
            ],
            separators=(",", ":"),
        )
        expected = "sha256:" + hashlib.sha256(expected_json.encode()).hexdigest()
        assert compute_dependencies_hash([dep]) == expected


class TestComputeProofHash:
    """Tests for the updated compute_proof_hash (with dependencies_hash param)."""

    def test_hash(self):
        """New formula includes dependencies_hash between outcome_hash and timestamp."""
        ts = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)
        deps_hash = compute_dependencies_hash([])
        result = compute_proof_hash(
            "https://exchange.example.com/systems/sys_abc",
            "task-123",
            "sha256:aabbcc",
            "sha256:ddeeff",
            deps_hash,
            ts,
            spec_version="0.2.1",
        )
        # Must be a 64-char hex string
        assert isinstance(result, str)
        assert len(result) == 64

    def test_proof_sketch_form_uses_cryptography_dependencies_hash(self):
        """ProofSketch convenience form reads dependencies_hash from cryptography."""
        from atp.core.models import (
            ATPMetadata,
            Capability,
            Cryptography,
            Ontology,
            ProofSketch,
        )

        ts = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)
        deps_hash = compute_dependencies_hash([])
        sketch = ProofSketch(
            atp_metadata=ATPMetadata(
                spec_version="0.2.1",
                system_uri="https://exchange.example.com/systems/sys_abc",
                system_type="agent",
                task_id="task-123",
                classification=Capability(
                    ontology=Ontology(ontology_uri="https://agenttrustprotocol.org/ontology/v0.2.0")
                ),
            ),
            cryptography=Cryptography(
                invocation_hash="sha256:aabbcc",
                outcome_hash="sha256:ddeeff",
                dependencies_hash=deps_hash,
            ),
            timestamp=ts,
        )
        # ProofSketch convenience form
        h_sketch = compute_proof_hash(sketch)
        # Explicit args form
        h_explicit = compute_proof_hash(
            "https://exchange.example.com/systems/sys_abc",
            "task-123",
            "sha256:aabbcc",
            "sha256:ddeeff",
            deps_hash,
            ts,
            spec_version="0.2.1",
        )
        assert h_sketch == h_explicit

    def test_no_legacy_formula_without_dependencies_hash(self):
        """The formula without dependencies_hash is retired (spec v0.2.1 §5.5)."""
        ts = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)
        for missing in (None, ""):
            with pytest.raises(ValueError, match="dependencies_hash"):
                compute_proof_hash(
                    "https://exchange.example.com/systems/sys_abc",
                    "task-123",
                    "sha256:aabbcc",
                    "sha256:ddeeff",
                    missing,
                    ts,
                    spec_version="0.2.1",
                )


# ---------------------------------------------------------------------------
# The classification in proof_hash (spec v0.3 §5.5)
# ---------------------------------------------------------------------------

URI, TASK = "https://exchange.example.com/systems/a1b2b3", "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
INV, OUT = "sha256:" + "a" * 64, "sha256:" + "b" * 64
DEPS = compute_dependencies_hash([])
TS = "2026-12-07T10:30:00.123Z"
CTX = "sha256:" + compute_sha256("{}")
CLASSIFICATION = {"ontology": {"ontology_uri": "https://agenttrustprotocol.org/ontology/v0.2.1",
                               "capabilities": ["unclassified"]}}  # fmt: skip


class TestProofHashFormula:
    @pytest.mark.parametrize("version", ["0.3.0", "0.3.1", "0.3.10"])
    def test_v0_3(self, version):
        assert proof_hash_formula(version) == "v0.3"

    @pytest.mark.parametrize("version", ["0.2.0", "0.2.1"])
    def test_v0_2_1(self, version):
        assert proof_hash_formula(version) == "v0.2.1"

    @pytest.mark.parametrize(
        "version", ["0.30.0", "0.3", "0.4.0", "1.0.0", "v0.3.0", " 0.3.0", "", None, 0.3, 3]
    )
    def test_none(self, version):
        assert proof_hash_formula(version) is None

    def test_v0_3_message_ends_with_the_classification_and_context_hashes(self):
        c = compute_classification_hash(CLASSIFICATION)
        message = "|".join([URI, TASK, INV, OUT, DEPS, TS, c, CTX])
        assert compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, c, CTX) == compute_sha256(message)

    def test_the_earlier_draft_v0_3_formula_is_never_computed(self):
        """A message ending at classification_hash is retired (spec §5.5)."""
        c = compute_classification_hash(CLASSIFICATION)
        with pytest.raises(ValueError, match="context_hash"):
            compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, c)

    def test_context_hash_of_the_empty_context_is_the_hash_of_braces(self):
        assert compute_context_hash({}) == "sha256:" + compute_sha256("{}")
        named = {"invoked_by": {"task_id": TASK, "system_uri": URI}}
        assert compute_context_hash(named) == "sha256:" + compute_sha256(
            '{"invoked_by":{"system_uri":"' + URI + '","task_id":"' + TASK + '"}}'
        )

    def test_a_changed_context_changes_proof_hash(self):
        c = compute_classification_hash(CLASSIFICATION)
        other = compute_context_hash({"invoked_by": {"system_uri": URI, "task_id": TASK}})
        assert compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, c, CTX) != compute_proof_hash(
            URI, TASK, INV, OUT, DEPS, TS, c, other
        )

    def test_v0_2_1_refuses_a_context_hash(self):
        with pytest.raises(ValueError, match="v0.2.1"):
            compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, None, CTX, spec_version="0.2.1")

    @pytest.mark.parametrize(
        "context",
        [
            {},
            {
                "invoked_by": {
                    "system_uri": "https://x/systems/a",
                    "task_id": "4a7d1c2e-8b3f-4e6a-9c5d-2f1e0b9a8c7d",
                }
            },
        ],
    )
    def test_closed_context_accepted(self, context):
        assert check_context(context)[0]

    @pytest.mark.parametrize(
        "context",
        [
            None,
            [],
            {"invoked_by": None},
            {"invoked_by": {"system_uri": "https://x/systems/a"}},
            {"invoked_by": {"system_uri": "https://x/systems/a", "task_id": "t", "x": 1}},
            {"invoked_by": {"system_uri": "https://x/systems/a", "task_id": "t"}, "other": 1},
            {"caller": "x"},
            # invoked_by.task_id is the id of the caller's Task, a version 4 UUID (§5.1)
            {"invoked_by": {"system_uri": "https://x/systems/a", "task_id": "t"}},
            {
                "invoked_by": {
                    "system_uri": "https://x/systems/a",
                    "task_id": "4A7D1C2E-8B3F-4E6A-9C5D-2F1E0B9A8C7D",
                }
            },
            {
                "invoked_by": {
                    "system_uri": "https://x/systems/a",
                    "task_id": "4a7d1c2e8b3f4e6a9c5d2f1e0b9a8c7d",
                }
            },
            {
                "invoked_by": {
                    "system_uri": "https://x/systems/a",
                    "task_id": "4a7d1c2e-8b3f-1e6a-9c5d-2f1e0b9a8c7d",
                }
            },
        ],
    )
    def test_context_outside_the_closed_set_refused(self, context):
        assert not check_context(context)[0]

    def test_classification_hash_is_of_the_canonical_json_as_recorded(self):
        canonical = (
            '{"ontology":{"capabilities":["unclassified"],'
            '"ontology_uri":"https://agenttrustprotocol.org/ontology/v0.2.1"}}'
        )
        assert compute_classification_hash(CLASSIFICATION) == "sha256:" + compute_sha256(canonical)
        with_null = {"description": None, **CLASSIFICATION}
        assert compute_classification_hash(with_null) != compute_classification_hash(CLASSIFICATION)

    def test_a_capability_is_hashed_in_the_form_the_sdk_records(self):
        recorded = {
            "description": "Task not classified (SDK default)",
            "ontology": {
                "ontology_version": "0.2.1",
                "ontology_uri": "https://agenttrustprotocol.org/ontology/v0.2.1",
                "capabilities": ["unclassified"],
            },
        }
        assert compute_classification_hash(DEFAULT_CLASSIFICATION) == hash_with_prefix(recorded)

    def test_changed_classification_changes_proof_hash(self):
        a = compute_classification_hash(CLASSIFICATION)
        b = compute_classification_hash({"description": "other", **CLASSIFICATION})
        assert a != b
        assert compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, a, CTX) != compute_proof_hash(
            URI, TASK, INV, OUT, DEPS, TS, b, CTX
        )

    def test_v0_3_requires_a_classification_hash(self):
        with pytest.raises(ValueError, match="classification_hash"):
            compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS)
        with pytest.raises(ValueError, match="classification_hash"):
            compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, "sha256:" + "A" * 64)

    def test_v0_2_1_refuses_a_classification_hash(self):
        c = compute_classification_hash(CLASSIFICATION)
        with pytest.raises(ValueError, match="v0.2.1"):
            compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, c, spec_version="0.2.1")

    def test_no_formula_for_another_version(self):
        with pytest.raises(ValueError, match="selects no proof_hash formula"):
            compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, spec_version="0.4.0")

    def test_the_two_formulas_never_agree(self):
        """A v0.2.1 message ends in "Z", a v0.3 message in a hex digit (spec §5.5)."""
        c = compute_classification_hash(CLASSIFICATION)
        assert compute_proof_hash(URI, TASK, INV, OUT, DEPS, TS, c, CTX) != compute_proof_hash(
            URI, TASK, INV, OUT, DEPS, TS, spec_version="0.2.1"
        )


class TestStringsAreHashedAsCanonicalJson:
    """spec §5.3, §9.3: every hash of a record is over its canonical JSON."""

    def test_a_string_is_hashed_with_its_quotes(self):
        assert hash_with_prefix("report.pdf") == "sha256:" + compute_sha256('"report.pdf"')
        assert hash_with_prefix("report.pdf") != "sha256:" + compute_sha256("report.pdf")
        assert compute_data_hash("report.pdf") == compute_sha256('"report.pdf"')

    def test_a_string_is_hashed_with_its_escapes(self):
        assert hash_with_prefix('a"b\n') == "sha256:" + compute_sha256('"a\\"b\\n"')

    def test_a_value_that_is_not_json_is_refused(self):
        with pytest.raises(Exception):  # noqa: B017 - rfc8785's error type
            hash_with_prefix(object())


class TestParseJson:
    def test_accepts_json(self):
        assert parse_json(b'{"a":[1,2.5,"x",null,true],"b":{"a":1}}') == {
            "a": [1, 2.5, "x", None, True],
            "b": {"a": 1},
        }
        assert parse_json('{"n":9007199254740991,"e":1e16}') == {"n": 9007199254740991, "e": 1e16}
        assert parse_json('"\\ud83d\\ude00"') == "\U0001f600"

    @pytest.mark.parametrize(
        "text",
        [
            '{"a":1,"a":2}',
            '{"p":[{"k":"v","k":"v"}]}',
            '{"a":1,"\\u0061":2}',
            '{"s":"\\ud800"}',
            '{"s":["x",["\\udc00"]]}',
            '"\\ude00\\ud83d"',
            '["\\ud800"]',
            '{"\\ud800":1}',
            '{"n":9007199254740992}',
            "[-9007199254740992]",
            "NaN",
            "[Infinity]",
            "{",
            "",
            b"\xff",
        ],
    )
    def test_refuses(self, text):
        with pytest.raises(JSONTextError):
            parse_json(text)


class TestParseTimestamp:
    @pytest.mark.parametrize(
        "text,canonical",
        [
            ("2026-12-07T10:30:00Z", "2026-12-07T10:30:00Z"),
            ("2026-12-07T10:30:00.120000Z", "2026-12-07T10:30:00.12Z"),
            ("2026-12-07T10:30:00.123456789Z", "2026-12-07T10:30:00.123456Z"),
            ("2026-12-07T11:30:00+01:00", "2026-12-07T10:30:00Z"),
            ("2026-12-07T05:00:00.5-05:30", "2026-12-07T10:30:00.5Z"),
            ("2026-12-07t10:30:00z", "2026-12-07T10:30:00Z"),
        ],
    )
    def test_rfc_3339(self, text, canonical):
        assert canonical_timestamp(text) == canonical
        assert canonical_timestamp(parse_timestamp(text)) == canonical

    @pytest.mark.parametrize(
        "text",
        [
            "2026-12-07",
            "2026-12-07T10:30:00",
            "2026-12-07 10:30:00Z",
            "2026-12-07T10:30Z",
            "20261207T103000Z",
            "2026-12-07T10:30:00+0100",
            "2026-12-07T10:30:00+01",
            "2026-W50-1T10:30:00Z",
            "2026-12-07T10:30:00.Z",
            "2026-12-07T10:30:00,5Z",
            " 2026-12-07T10:30:00Z",
            "2026-12-07T10:30:00Z\n",
            "2026-13-07T10:30:00Z",
            "2026-02-30T10:30:00Z",
            "2026-12-07T24:00:00Z",
            "2026-12-07T10:30:60Z",
            "2026-12-07T10:30:00+24:00",
            "",
            1796385000,
            None,
        ],
    )
    def test_everything_else_is_refused(self, text):
        with pytest.raises(ValueError):
            parse_timestamp(text)
