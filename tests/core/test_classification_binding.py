"""
The Task classification under the commit signature (spec v0.3 §5.5, §9.2), and what the
SDK refuses at commit: a sketch that names another system's URI, a classification
that does not match its hash, a spec_version that selects no formula.
"""

import copy
import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pydantic
import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPCommitError
from atp.core.hashing import (
    compute_classification_hash,
    compute_dependencies_hash,
    compute_proof_hash,
    hash_with_prefix,
)
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    ATPMetadata,
    Capability,
    Commit,
    Cryptography,
    Ontology,
    ProofSketch,
    classification_record,
    sketch_from_record,
)
from atp.core.proof import build_invocation, build_outcome, build_proof
from atp.core.verification import check_proof_hashes, check_sketch, verify_proof
from tests.conftest import TEST_SIGNING_KEY

EXCHANGE = "http://test.example.com"
SYSTEM_ID = "a1b2b3"
SYSTEM_URI = f"{EXCHANGE}/systems/{SYSTEM_ID}"
TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
NURSING = Capability(
    description="Triage note",
    ontology=Ontology(
        ontology_version="0.2.1",
        ontology_uri="https://agenttrustprotocol.org/ontology/v0.2.1",
        occupation="29-1141.00",
        capabilities=["document-question-answering"],
    ),
)
OTHER = Capability(
    ontology=Ontology(
        ontology_uri="https://agenttrustprotocol.org/ontology/v0.2.1",
        capabilities=["text-generation"],
    )
)


def _proof(classification: Capability | None = NURSING, system_uri: str = SYSTEM_URI):
    return build_proof(
        system_uri=system_uri,
        task_id=TASK_ID,
        invocation=build_invocation("2+2?"),
        outcome=build_outcome("4"),
        classification=classification,
        timestamp=datetime(2026, 12, 7, 10, 30, tzinfo=UTC),
        ttl_seconds=86400,
    )


@pytest.fixture
def client():
    config = ATPConfig(api_key="test-key", exchange_url=EXCHANGE, signing_key=TEST_SIGNING_KEY)
    return ATPClient(config)


def _committing(client: ATPClient):
    response = MagicMock()
    response.status_code = 201
    response.json.return_value = {
        "commit_id": "5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d",
        "system_id": SYSTEM_ID,
        "task_id": TASK_ID,
        "status": "confirmed",
        "cataloged_at": "2026-12-07T10:30:00.41Z",
        "created_at": "2026-12-07T10:30:00.4Z",
        "message": "Commit confirmed",
    }
    http = AsyncMock()
    http.post = AsyncMock(return_value=response)
    return patch.object(client, "_get_client", return_value=http), http


async def _commit(client: ATPClient, sketch: ProofSketch) -> dict:
    patcher, http = _committing(client)
    with patcher:
        await client.create_commit(SYSTEM_ID, TASK_ID, sketch)
    return http.post.call_args.kwargs["json"]


async def _refused(client: ATPClient, sketch: ProofSketch, match: str) -> None:
    patcher, http = _committing(client)
    with patcher, pytest.raises(ATPCommitError, match=match):
        await client.create_commit(SYSTEM_ID, TASK_ID, sketch)
    http.post.assert_not_awaited()


# ---------------------------------------------------------------------------
# Building: the Proof carries the hash of its classification
# ---------------------------------------------------------------------------


def test_build_proof_hashes_the_classification_as_recorded():
    proof = _proof()
    record = proof.model_dump(mode="json")
    recorded = record["atp_metadata"]["classification"]
    assert recorded == {
        "description": "Triage note",
        "ontology": {
            "ontology_version": "0.2.1",
            "ontology_uri": "https://agenttrustprotocol.org/ontology/v0.2.1",
            "occupation": "29-1141.00",
            "capabilities": ["document-question-answering"],
        },
    }
    assert record["cryptography"]["classification_hash"] == hash_with_prefix(recorded)
    assert proof.to_sketch().model_dump(mode="json")["cryptography"] == record["cryptography"]
    assert check_proof_hashes(record) == (True, "Proof hashes are consistent")


def test_empty_and_null_members_are_omitted_from_the_record():
    assert classification_record(OTHER) == {
        "ontology": {
            "ontology_uri": "https://agenttrustprotocol.org/ontology/v0.2.1",
            "capabilities": ["text-generation"],
        }
    }


def test_build_proof_without_a_classification_records_unclassified():
    proof = _proof(classification=None)
    assert proof.atp_metadata.classification == DEFAULT_CLASSIFICATION
    assert proof.cryptography.classification_hash == compute_classification_hash(
        DEFAULT_CLASSIFICATION
    )


def test_a_received_classification_is_hashed_and_serialized_as_received():
    """Members a producer recorded as null stay: the hash covers what was recorded."""
    raw = _proof().to_sketch().model_dump(mode="json")
    raw["atp_metadata"]["classification"] = {
        "description": None,
        "ontology": {
            "ontology_uri": "https://agenttrustprotocol.org/ontology/v0.2.1",
            "occupation": None,
            "work_activities": [],
            "capabilities": ["unclassified"],
        },
    }
    raw["cryptography"]["classification_hash"] = hash_with_prefix(
        raw["atp_metadata"]["classification"]
    )
    sketch = sketch_from_record(copy.deepcopy(raw))
    assert sketch.model_dump(mode="json") == raw
    assert sketch.model_copy(deep=True).model_dump(mode="json") == raw
    assert check_sketch(sketch)[0]
    # Once the classification is replaced, the received form no longer applies.
    sketch.atp_metadata.classification = OTHER
    assert sketch.atp_metadata.classification_record() == classification_record(OTHER)
    assert not check_sketch(sketch)[0]


# ---------------------------------------------------------------------------
# Committing
# ---------------------------------------------------------------------------


async def test_commit_sends_the_v0_3_proof_hash(client):
    proof = _proof()
    payload = await _commit(client, proof.to_sketch())
    crypto = payload["proof"]["cryptography"]
    assert crypto["classification_hash"] == hash_with_prefix(
        payload["proof"]["atp_metadata"]["classification"]
    )
    assert payload["proof_hash"] == compute_proof_hash(
        SYSTEM_URI,
        TASK_ID,
        crypto["invocation_hash"],
        crypto["outcome_hash"],
        crypto["dependencies_hash"],
        payload["proof"]["timestamp"],
        crypto["classification_hash"],
        crypto["context_hash"],
    )
    assert crypto["context_hash"] == hash_with_prefix(payload["proof"]["atp_metadata"]["context"])
    # The Proof kept locally and the sketch committed agree.
    assert payload["proof"]["cryptography"] == proof.model_dump(mode="json")["cryptography"]


async def test_commit_refuses_a_classification_changed_after_the_proof_was_built(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.classification = OTHER
    await _refused(client, sketch, "classification_hash is not the hash")


async def test_commit_refuses_a_classification_hash_without_a_classification(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.classification = None
    await _refused(client, sketch, "no classification")


async def test_commit_completes_a_sketch_built_without_the_hash(client):
    sketch = _proof().to_sketch()
    sketch.cryptography.classification_hash = None
    payload = await _commit(client, sketch)
    assert payload["proof"]["cryptography"]["classification_hash"] == compute_classification_hash(
        NURSING
    )


async def test_commit_of_a_v0_2_1_sketch_uses_the_v0_2_1_formula(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.spec_version = "0.2.1"
    sketch.cryptography.classification_hash = None
    sketch.cryptography.context_hash = None
    sketch.atp_metadata.context = None
    payload = await _commit(client, sketch)
    crypto = payload["proof"]["cryptography"]
    assert "classification_hash" not in crypto
    assert "context_hash" not in crypto and "context" not in payload["proof"]["atp_metadata"]
    assert payload["proof_hash"] == compute_proof_hash(
        SYSTEM_URI,
        TASK_ID,
        crypto["invocation_hash"],
        crypto["outcome_hash"],
        crypto["dependencies_hash"],
        payload["proof"]["timestamp"],
        spec_version="0.2.1",
    )


async def test_commit_refuses_a_v0_2_1_sketch_with_a_context(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.spec_version = "0.2.1"
    sketch.cryptography.classification_hash = None
    await _refused(client, sketch, "v0.2.1 Proof Sketch carries no context")


async def test_commit_refuses_a_context_changed_after_the_proof_was_built(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.context = {"invoked_by": {"system_uri": SYSTEM_URI, "task_id": TASK_ID}}
    await _refused(client, sketch, "context_hash is not the hash")


async def test_commit_refuses_a_context_outside_the_closed_set(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.context = {"caller": "x"}
    sketch.cryptography.context_hash = None
    await _refused(client, sketch, "context is not valid")


async def test_commit_refuses_a_v0_2_1_sketch_with_a_classification_hash(client):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.spec_version = "0.2.1"
    await _refused(client, sketch, "v0.2.1 Proof Sketch carries no classification_hash")


@pytest.mark.parametrize("version", ["0.4.0", "0.30.0", "0.3", ""])
async def test_commit_refuses_a_spec_version_that_selects_no_formula(client, version):
    sketch = _proof().to_sketch()
    sketch.atp_metadata.spec_version = version
    await _refused(client, sketch, "selects no proof_hash formula")


# -- the sketch's system_uri (it was silently overwritten before) --------------


@pytest.mark.parametrize(
    "uri",
    [
        f"{EXCHANGE}/systems/c9d8e7",
        f"https://other-exchange.example.com/systems/{SYSTEM_ID}",
        f"{EXCHANGE}/systems/{SYSTEM_ID}/",
        "",
    ],
)
async def test_commit_refuses_a_sketch_of_another_system_uri(client, uri):
    sketch = _proof(system_uri=uri).to_sketch()
    await _refused(client, sketch, "is not the URI of system a1b2b3 at the Exchange")
    assert sketch.atp_metadata.system_uri == uri  # never rewritten


async def test_commit_uses_the_uri_returned_at_registration(client):
    """Behind a proxy the Exchange's base URL differs from the client's exchange_url."""
    authoritative = f"https://exchange.example.com/api/systems/{SYSTEM_ID}"
    client._system_uris[SYSTEM_ID] = authoritative
    await _refused(client, _proof().to_sketch(), "is not the URI of system")
    payload = await _commit(client, _proof(system_uri=authoritative).to_sketch())
    assert payload["proof"]["atp_metadata"]["system_uri"] == authoritative


# ---------------------------------------------------------------------------
# Verifying (§9.2 steps 7–9)
# ---------------------------------------------------------------------------


def _sketch_record(record: dict) -> dict:
    return {k: copy.deepcopy(record[k]) for k in ("atp_metadata", "dependencies", "cryptography", "timestamp")}  # fmt: skip


def test_proof_verifies_against_its_sketch():
    record = _proof().model_dump(mode="json")
    assert verify_proof(record, sketch_from_record(_sketch_record(record)))[0]


def test_classification_changed_in_the_proof_is_compromised():
    record = _proof().model_dump(mode="json")
    sketch = sketch_from_record(_sketch_record(record))
    record["atp_metadata"]["classification"]["ontology"]["occupation"] = "15-1252.00"
    ok, message = verify_proof(record, sketch)
    assert not ok and "classification" in message


def test_classification_and_its_hash_changed_in_the_proof_is_compromised():
    record = _proof().model_dump(mode="json")
    sketch = sketch_from_record(_sketch_record(record))
    record["atp_metadata"]["classification"]["description"] = "Something else"
    record["cryptography"]["classification_hash"] = hash_with_prefix(
        record["atp_metadata"]["classification"]
    )
    assert check_proof_hashes(record)[0]
    ok, message = verify_proof(record, sketch)
    assert not ok and "Classification hash doesn't match ATP Exchange" in message


def test_classification_changed_in_the_served_sketch_is_compromised():
    record = _proof().model_dump(mode="json")
    served = _sketch_record(record)
    served["atp_metadata"]["classification"]["ontology"]["capabilities"] = ["text-generation"]
    ok, message = verify_proof(record, sketch_from_record(served))
    assert not ok and "committed Proof Sketch" in message


def test_v0_3_sketch_relabeled_v0_2_1_does_not_keep_its_proof_hash():
    """Relabeling changes the formula, so the signed proof_hash no longer matches (§5.5)."""
    record = _proof().model_dump(mode="json")
    served = _sketch_record(record)
    signed = compute_proof_hash(sketch_from_record(copy.deepcopy(served)))
    served["atp_metadata"]["spec_version"] = "0.2.1"
    with pytest.raises(ValueError, match="v0.2.1 Proof carries no classification_hash"):
        compute_proof_hash(sketch_from_record(copy.deepcopy(served)))
    del served["cryptography"]["classification_hash"]
    with pytest.raises(ValueError, match="v0.2.1 Proof carries no context_hash"):
        compute_proof_hash(sketch_from_record(copy.deepcopy(served)))
    del served["cryptography"]["context_hash"]
    del served["atp_metadata"]["context"]
    served["atp_metadata"]["classification"]["description"] = "Something else"
    assert compute_proof_hash(sketch_from_record(served)) != signed


def test_countersignature_of_a_sketch_without_a_formula_does_not_verify(client):
    record = _sketch_record(_proof().model_dump(mode="json"))
    del record["atp_metadata"]["spec_version"]
    commit = Commit.from_api_response(
        {
            "id": "5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d",
            "system_id": SYSTEM_ID,
            "task_id": TASK_ID,
            "proof_sketch": record,
            "status": "confirmed",
            "signature": {"alg": "ML-DSA-65", "kid": "exchange-2026-12", "sig": "AAAA"},
            "cataloged_at": "2026-12-07T10:30:00.41Z",
            "created_at": "2026-12-07T10:30:00.4Z",
        }
    )
    assert commit.proof_sketch.atp_metadata.spec_version == ""
    assert client.verify_signature(commit, []) is False


# ---------------------------------------------------------------------------
# Strict input (spec §5.3): RFC 3339 timestamps, I-JSON bodies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "timestamp",
    ["2026-12-07 10:30:00Z", "2026-12-07T10:30:00", "2026-12-07", 1796385000, "20261207T103000Z"],
)
def test_proof_sketch_timestamp_must_be_rfc_3339(timestamp):
    record = _sketch_record(_proof().model_dump(mode="json"))
    record["timestamp"] = timestamp
    with pytest.raises(pydantic.ValidationError):
        ProofSketch.model_validate(record)


def test_proof_sketch_accepts_rfc_3339_with_an_offset_and_nanoseconds():
    record = _sketch_record(_proof().model_dump(mode="json"))
    record["timestamp"] = "2026-12-07T11:30:00.123456789+01:00"
    sketch = ProofSketch.model_validate(record)
    assert sketch.model_dump(mode="json")["timestamp"] == "2026-12-07T10:30:00.123456Z"


def test_evaluated_at_must_be_rfc_3339():
    record = _sketch_record(_proof().model_dump(mode="json"))
    record["dependencies"] = [
        {
            "system_uri": f"{EXCHANGE}/systems/x",
            "task_id": TASK_ID,
            "evaluations": [
                {
                    "evaluation_type": "integrity",
                    "evaluation_result": "verified",
                    "evaluated_at": "2026-12-07 10:30:00",
                }
            ],
        }
    ]
    with pytest.raises(pydantic.ValidationError):
        ProofSketch.model_validate(record)


def test_datetime_objects_are_still_accepted():
    sketch = ProofSketch(
        atp_metadata=ATPMetadata(system_uri=SYSTEM_URI, system_type="agent", task_id=TASK_ID),
        cryptography=Cryptography(
            invocation_hash=hash_with_prefix({}),
            outcome_hash=hash_with_prefix({}),
            dependencies_hash=compute_dependencies_hash([]),
        ),
        timestamp=datetime(2026, 12, 7, 10, 30),
    )
    assert sketch.model_dump(mode="json")["timestamp"] == "2026-12-07T10:30:00Z"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda body: body.replace(b'"status"', b'"status":"failed","status"', 1),
        lambda body: body.replace(b'"confirmed"', b'"\\ud800"', 1),
        lambda body: body.replace(b'"confirmed"', b"9007199254740993", 1),
    ],
    ids=["duplicate member", "lone surrogate", "integer beyond 2^53 - 1"],
)
async def test_exchange_response_that_canonical_json_refuses_is_refused(client, mutate):
    import httpx

    from atp.core.exceptions import ATPError

    record = _sketch_record(_proof().model_dump(mode="json"))
    body = json.dumps(
        {
            "id": "5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d",
            "system_id": SYSTEM_ID,
            "task_id": TASK_ID,
            "proof_sketch": record,
            "status": "confirmed",
            "cataloged_at": "2026-12-07T10:30:00.41Z",
            "created_at": "2026-12-07T10:30:00.4Z",
        }
    ).encode()
    assert mutate(body) != body
    real = httpx.AsyncClient

    def transport(content: bytes):
        return httpx.MockTransport(
            lambda request: httpx.Response(
                200, content=content, headers={"content-type": "application/json"}
            )
        )

    with patch("atp.core.client.httpx.AsyncClient", lambda **kw: real(transport=transport(body), **kw)):  # fmt: skip
        commit = await client.get_commit_by_system_and_task(SYSTEM_ID, TASK_ID)
        assert commit.proof_sketch.cryptography.classification_hash
    await client.close()
    with patch("atp.core.client.httpx.AsyncClient", lambda **kw: real(transport=transport(mutate(body)), **kw)):  # fmt: skip
        with pytest.raises(ATPError):
            await client.get_commit_by_system_and_task(SYSTEM_ID, TASK_ID)
    await client.close()
