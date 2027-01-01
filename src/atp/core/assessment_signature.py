"""
Signed assessments — spec v0.3 §9.3

An assessment submitted via ``POST /assess`` carries the assessor's signature, so
that a verdict is attributable to its assessor without relying on the Exchange::

    "assessor_signature": {"kid": "<DID>#<kid>", "alg": "ML-DSA-65", "sig": "<base64url>"}

The signed message is the UTF-8 encoding of ``"atp-assess|"`` followed by the
canonical JSON (RFC 8785, §5.3) of the request without ``assessor_signature``. The
request MAY carry ``evidence_hash``: the ``sha256:`` hash of the canonical JSON of
the record the assessor examined (for an Integrity assessment, the Proof returned by
the Challenge). The Exchange verifies the signature with a key of the assessor valid
at receipt and returns ``assessor_signature`` and ``evidence_hash`` in later reads.

A read assessment returns the submitted request exactly as signed (``signed_request``)
with ``assessor_signature`` and the receipt time ``recorded_at``; a reader verifies the
signature over ``signed_request`` with a key of the assessor valid at ``recorded_at``.
"""

import re
from datetime import datetime
from typing import Any

from atp.core.exceptions import ATPKeyError
from atp.core.hashing import canonical_json, hash_with_prefix
from atp.core.identity import RegisteredKey
from atp.core.keys import Signer, b64url_decode, signature_object

ASSESSMENT_SIGNATURE_PREFIX = "atp-assess|"
_EVIDENCE_HASH = re.compile(r"sha256:[0-9a-f]{64}")


def evidence_hash(record: Any) -> str:
    """``evidence_hash`` of the record an assessor examined: ``sha256:`` of its canonical JSON."""
    return hash_with_prefix(record)


def is_evidence_hash(value: Any) -> bool:
    """True for a well-formed ``evidence_hash``: ``sha256:`` and 64 lowercase hex digits."""
    return isinstance(value, str) and _EVIDENCE_HASH.fullmatch(value) is not None


def assessment_signature_message(request: dict[str, Any]) -> bytes:
    """The message an assessor signs: ``"atp-assess|"`` + canonical JSON without the signature."""
    unsigned = {k: v for k, v in request.items() if k != "assessor_signature"}
    return (ASSESSMENT_SIGNATURE_PREFIX + canonical_json(unsigned)).encode("utf-8")


def sign_assessment(key: Signer, did: str, request: dict[str, Any]) -> dict[str, str]:
    """The ``assessor_signature`` of a ``POST /assess`` request; ``kid`` is a DID URL."""
    return signature_object(key, assessment_signature_message(request), kid=f"{did}#{key.kid}")


def verify_assessment_signature(
    request: dict[str, Any],
    signature: Any,
    keys: list[RegisteredKey],
    at: datetime,
    *,
    did: str | None = None,
) -> bool:
    """
    True when ``signature`` is a valid ``assessor_signature`` over ``request`` by the
    key its ``kid`` names among ``keys`` (the assessor's key history), valid at ``at``
    (receipt by the Exchange). With ``did``, the ``kid`` must be a key of that DID.
    A request whose ``evidence_hash`` is malformed is refused whatever its signature.
    """
    if not isinstance(signature, dict):
        return False
    if "evidence_hash" in request and not is_evidence_hash(request["evidence_hash"]):
        return False
    alg, kid, sig = signature.get("alg"), signature.get("kid"), signature.get("sig")
    if not isinstance(kid, str) or not isinstance(sig, str):
        return False
    kid_did, _, kid = kid.rpartition("#")
    if did is not None and kid_did != did:
        return False
    try:
        sig_bytes = b64url_decode(sig)
    except ATPKeyError:
        return False
    message = assessment_signature_message(request)
    return any(
        k.kid == kid and k.alg == alg and k.valid_at(at) and k.key.verify(sig_bytes, message)
        for k in keys
    )


__all__ = [
    "ASSESSMENT_SIGNATURE_PREFIX",
    "assessment_signature_message",
    "evidence_hash",
    "is_evidence_hash",
    "sign_assessment",
    "verify_assessment_signature",
]
