"""
ATP Commit Countersignature — spec v0.2 §11.4

The Exchange countersigns every accepted commit. The signed message is the UTF-8
encoding of::

    commit_id + "|" + task_id + "|" + system_id + "|" + proof_hash + "|" + cataloged_at

where ``cataloged_at`` is the exact string the Exchange returned. With Ed25519 the
signature is the 64-byte signature in base58 (Bitcoin alphabet) and the verification
key, served at ``GET /exchange/public-key``, is 32 bytes in lowercase hex.
"""

import base58
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

COUNTERSIGNATURE_ALGORITHM = "Ed25519"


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
    signature: str,
    public_key: str,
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
        signature: Base58-encoded Ed25519 signature.
        public_key: Exchange verification key, 32 bytes as lowercase hex.

    Returns:
        ``True`` if the signature is valid for the message and key; ``False`` if it
        is invalid or any encoding is malformed.
    """
    message = countersignature_message(commit_id, task_id, system_id, proof_hash, cataloged_at)
    try:
        key_bytes = bytes.fromhex(public_key)
        sig_bytes = base58.b58decode(signature)
        if len(key_bytes) != 32 or len(sig_bytes) != 64:
            return False
        VerifyKey(key_bytes).verify(message.encode("utf-8"), sig_bytes)
    except (BadSignatureError, ValueError, TypeError):
        return False
    return True
