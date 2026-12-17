"""
ATP commit signatures — spec v0.3 §11.4, §11.6

**System commit signature (§11.6).** A commit request carries the committing
system's signature over its ``proof_hash``: the UTF-8 encoding of
``"atp-commit|" + proof_hash``, signed with a registered key and sent as
``"system_signature": {"kid": "<DID>#<kid>", "alg": "ML-DSA-65", "sig": "<base64url>"}``.

**Exchange countersignature (§11.4).**

The Exchange countersigns every accepted commit. The signed message is the UTF-8
encoding of::

    commit_id + "|" + task_id + "|" + system_id + "|" + proof_hash + "|" + cataloged_at

where ``cataloged_at`` is the exact string the Exchange returned. The Exchange signs
with ML-DSA-65 and returns the signature with its algorithm and key identifier::

    "signature": {"alg": "ML-DSA-65", "kid": "exchange-2026-12", "sig": "<base64url>"}

Its countersignature keys, with algorithms and validity periods, are published at
``GET /exchange/keys`` in the JOSE form of §4.6. A v0.2 Ed25519 countersignature does
not carry over to v0.3 (§13.3) and does not verify here.
"""

from datetime import datetime
from typing import Any

from atp.core.exceptions import ATPKeyError
from atp.core.hashing import parse_timestamp
from atp.core.identity import RegisteredKey
from atp.core.keys import ML_DSA_65, Signer, b64url_decode, signature_object

COUNTERSIGNATURE_ALGORITHM = ML_DSA_65
COMMIT_SIGNATURE_PREFIX = "atp-commit|"


def commit_signature_message(proof_hash: str) -> bytes:
    """The message a system signs for its commit (spec §11.6)."""
    return (COMMIT_SIGNATURE_PREFIX + proof_hash).encode("utf-8")


def sign_commit(key: Signer, did: str, proof_hash: str) -> dict[str, str]:
    """The ``system_signature`` of a commit request (spec §11.6); ``kid`` is a DID URL."""
    return signature_object(key, commit_signature_message(proof_hash), kid=f"{did}#{key.kid}")


def verify_commit_signature(
    signature: Any,
    proof_hash: str,
    keys: list[RegisteredKey],
    at: datetime,
    *,
    did: str | None = None,
) -> bool:
    """
    True when ``signature`` is a valid ``system_signature`` over ``proof_hash`` by the
    key its ``kid`` names among ``keys`` (the system's key history), valid at ``at``
    (the Exchange's receipt time, spec §11.6). With ``did``, the ``kid`` must be a
    key of that DID.
    """
    if not isinstance(signature, dict):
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
    message = commit_signature_message(proof_hash)
    return any(
        k.kid == kid and k.alg == alg and k.valid_at(at) and k.key.verify(sig_bytes, message)
        for k in keys
    )


def countersignature_message(
    commit_id: str,
    task_id: str,
    system_id: str,
    proof_hash: str,
    cataloged_at: str,
) -> str:
    """Return the message the Exchange signs (spec §11.4)."""
    return f"{commit_id}|{task_id}|{system_id}|{proof_hash}|{cataloged_at}"


def verify_countersignature(
    *,
    commit_id: str,
    task_id: str,
    system_id: str,
    proof_hash: str,
    cataloged_at: str,
    signature: Any,
    exchange_keys: list[RegisteredKey],
) -> bool:
    """
    Verify an Exchange commit countersignature (spec §11.4).

    Args:
        commit_id: Commit identifier (lowercase hyphenated UUID).
        task_id: Task identifier (lowercase hyphenated UUID).
        system_id: Committing system's identifier.
        proof_hash: The commit's ``proof_hash`` (64 lowercase hex digits, spec §5.5).
        cataloged_at: ``cataloged_at`` exactly as the Exchange returned it — pass the
            raw string, never a reformatted parsed datetime.
        signature: The ``{alg, kid, sig}`` object of the commit response.
        exchange_keys: The Exchange's countersignature keys (``GET /exchange/keys``).

    Returns:
        ``True`` if ``sig`` is a valid ML-DSA-65 signature over the message by the key
        ``kid``, and that key was valid at ``cataloged_at``; ``False`` otherwise,
        including any malformed encoding.
    """
    if not isinstance(signature, dict):
        return False
    alg, kid, sig = signature.get("alg"), signature.get("kid"), signature.get("sig")
    if alg != COUNTERSIGNATURE_ALGORITHM or not isinstance(kid, str) or not isinstance(sig, str):
        return False
    try:
        signed_at = parse_timestamp(cataloged_at)
        sig_bytes = b64url_decode(sig)
    except (ATPKeyError, ValueError, AttributeError):
        return False
    message = countersignature_message(
        commit_id, task_id, system_id, proof_hash, cataloged_at
    ).encode("utf-8")
    for key in exchange_keys:
        if key.kid == kid and key.alg == alg and key.valid_at(signed_at):
            if key.key.verify(sig_bytes, message):
                return True
    return False
