"""Signed assessments (spec v0.3 §9.3): the assessor's signature over
``"atp-assess|"`` + the canonical JSON of the request, the optional ``evidence_hash``,
and verification of a read assessment against the assessor's key history."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.assessment_signature import (
    assessment_signature_message,
    evidence_hash,
    sign_assessment,
    verify_assessment_signature,
)
from atp.core.hashing import canonical_json, hash_with_prefix
from atp.core.identity import RegisteredKey
from atp.core.keys import SigningKey
from atp.core.models import AssessmentDimension, AssessmentsResponse, IntegrityAssessment
from tests.conftest import TEST_SIGNING_KEY
from tests.core._factory import make_proof

X = "did:web:exchange.example.com:systems:"
ASSESSOR = "c9d8e7"
TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
REQUEST = {
    "assessor_system_id": ASSESSOR,
    "assessed_system_id": "a1b2b3",
    "assessed_task_id": TASK_ID,
    "dimension": "quality",
    "assessment": "passed",
    "assessed_at": "2026-02-07T11:00:01.456Z",
    "assessor_task_id": "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c",
}
NOW = datetime(2026, 2, 7, 11, 0, 2, tzinfo=UTC)


def _keys(key: SigningKey = TEST_SIGNING_KEY, **validity) -> list[RegisteredKey]:
    return [RegisteredKey(key.kid, key.public_key, **validity)]


def test_message_is_prefix_and_canonical_json_without_the_signature():
    signed = {**REQUEST, "assessor_signature": {"kid": "x", "alg": "y", "sig": "z"}}
    expected = ("atp-assess|" + canonical_json(REQUEST)).encode("utf-8")
    assert assessment_signature_message(signed) == expected


def test_sign_and_verify():
    signature = sign_assessment(TEST_SIGNING_KEY, X + ASSESSOR, REQUEST)
    assert signature["kid"] == f"{X}{ASSESSOR}#{TEST_SIGNING_KEY.kid}"
    assert signature["alg"] == "ML-DSA-65"
    assert verify_assessment_signature(REQUEST, signature, _keys(), NOW, did=X + ASSESSOR)


@pytest.mark.parametrize(
    "change",
    [
        {"assessment": "failed"},
        {"assessed_task_id": "00000000-0000-4000-8000-000000000000"},
        {"evidence_hash": "sha256:" + "0" * 64},
    ],
)
def test_any_change_to_the_request_fails(change):
    signature = sign_assessment(TEST_SIGNING_KEY, X + ASSESSOR, REQUEST)
    assert not verify_assessment_signature({**REQUEST, **change}, signature, _keys(), NOW)


def test_wrong_did_unknown_kid_or_key_not_valid_at_receipt_fails():
    signature = sign_assessment(TEST_SIGNING_KEY, X + ASSESSOR, REQUEST)
    assert not verify_assessment_signature(REQUEST, signature, _keys(), NOW, did=X + "other")
    other = SigningKey.generate(kid="k9")
    assert not verify_assessment_signature(REQUEST, signature, _keys(other), NOW)
    later = _keys(valid_from=NOW + timedelta(days=1))
    assert not verify_assessment_signature(REQUEST, signature, later, NOW)
    revoked = _keys(compromised_since=NOW - timedelta(days=1))
    assert not verify_assessment_signature(REQUEST, signature, revoked, NOW)
    assert not verify_assessment_signature(REQUEST, None, _keys(), NOW)
    assert not verify_assessment_signature(REQUEST, {**signature, "sig": "!!"}, _keys(), NOW)


def test_evidence_hash_is_the_hash_of_the_canonical_json():
    proof = make_proof(task_id=TASK_ID).model_dump(mode="json")
    assert evidence_hash(proof) == hash_with_prefix(proof)
    assert evidence_hash(proof).startswith("sha256:")


# ---------------------------------------------------------------------------
# The client signs every assessment, and verifies read ones
# ---------------------------------------------------------------------------


def _client() -> ATPClient:
    client = ATPClient(
        ATPConfig(
            api_key="k", exchange_url="https://exchange.example.com", signing_key=TEST_SIGNING_KEY
        )
    )
    client._registered_systems = {"me": ASSESSOR}
    client._system_uris = {ASSESSOR: f"https://exchange.example.com/systems/{ASSESSOR}"}
    client.get_key_history = AsyncMock(return_value=_keys())
    return client


def _http(status: int, body: dict) -> MagicMock:
    response = MagicMock(status_code=status, text="ok")
    response.json.return_value = body
    http = MagicMock()
    http.post = AsyncMock(return_value=response)
    http.get = AsyncMock(return_value=response)
    return http


async def test_report_assessment_signs_the_request_with_evidence():
    client = _client()
    proof = make_proof(task_id=TASK_ID).model_dump(mode="json")
    http = _http(201, {"assessment_id": "id-1", "recorded_at": NOW.isoformat()})
    with patch.object(client, "_get_client", return_value=http):
        record = await client.report_assessment(
            assessed_system_id="a1b2b3",
            assessed_task_id=TASK_ID,
            dimension=AssessmentDimension.INTEGRITY,
            assessment=IntegrityAssessment.VERIFIED,
            assessed_at=NOW,
            evidence=proof,
        )
    payload = http.post.call_args.kwargs["json"]
    assert payload["evidence_hash"] == hash_with_prefix(proof)
    signature = payload["assessor_signature"]
    assert signature["kid"] == f"{X}{ASSESSOR}#{TEST_SIGNING_KEY.kid}"
    assert verify_assessment_signature(payload, signature, _keys(), NOW, did=X + ASSESSOR)
    assert record is not None and record.assessor_signature == signature
    assert record.evidence_hash == payload["evidence_hash"]
    assert await client.verify_assessment(record)


async def test_report_assessment_refuses_evidence_hash_that_does_not_match():
    client = _client()
    with pytest.raises(ValueError):
        await client.report_assessment(
            assessed_system_id="a1b2b3",
            assessed_task_id=TASK_ID,
            dimension=AssessmentDimension.INTEGRITY,
            assessment=IntegrityAssessment.VERIFIED,
            assessed_at=NOW,
            evidence={"a": 1},
            evidence_hash="sha256:" + "0" * 64,
        )


async def test_read_assessments_verify_over_signed_request_at_recorded_at():
    client = _client()
    request = {**REQUEST, "evidence_hash": "sha256:" + "a" * 64}
    signature = sign_assessment(TEST_SIGNING_KEY, X + ASSESSOR, request)

    def read(assessment_id: str, **changes) -> dict:
        return {
            **request,
            "assessment_id": assessment_id,
            "signed_request": request,
            "assessor_signature": signature,
            "recorded_at": "2026-02-07T11:00:02.000Z",
            **changes,
        }

    unsigned = {**REQUEST, "assessment_id": "id-2", "recorded_at": "2026-02-07T11:00:02.000Z"}
    forged = read("id-3", signed_request={**request, "assessment": "failed"})
    body = {
        "system_id": "a1b2b3",
        "task_id": TASK_ID,
        "assessments": [read("id-1"), unsigned, forged],
    }
    with patch.object(client, "_get_client", return_value=_http(200, body)):
        result = await client.get_assessments("a1b2b3", TASK_ID)
    assert isinstance(result, AssessmentsResponse)
    signed, plain, tampered = result.assessments
    assert signed.signed_request == request and signed.assessor_signature == signature
    assert signed.evidence_hash == request["evidence_hash"]
    assert signed.recorded_at == datetime(2026, 2, 7, 11, 0, 2, tzinfo=UTC)
    assert await client.verify_assessment(signed)
    assert plain.assessor_signature is None and not await client.verify_assessment(plain)
    assert not await client.verify_assessment(tampered)
    client.get_key_history.assert_awaited_with(ASSESSOR)
    # A key not yet valid at recorded_at does not verify.
    client.get_key_history = AsyncMock(return_value=_keys(valid_from=NOW + timedelta(days=1)))
    assert not await client.verify_assessment(signed)
