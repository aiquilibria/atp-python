"""
ATP Integrity Verification — spec v0.2.1 §5.1, §9.2

A verifier hashes the objects it receives exactly as received: it never adds,
removes, or normalizes members, and never rebuilds a recorded object from other
data. These checks therefore operate on the raw JSON of a received Proof, not on
a parsed-and-reserialized model.
"""

from typing import Any

from atp.core.hashing import hash_with_prefix
from atp.core.models import ProofSketch


def check_proof_hashes(proof: Any) -> tuple[bool, str]:
    """
    Check a received full Proof against its own declared hashes (§9.2, locally).

    Hashes ``invocation``, ``outcome``, and ``dependencies`` as received and
    compares them with the hashes ``cryptography`` declares. A declared
    ``dependencies_hash`` may be absent (local records written by SDK 0.2.0
    never stored one); ``compare_with_sketch`` still checks the dependencies
    against the committed sketch.

    Returns:
        ``(ok, message)``
    """
    if not isinstance(proof, dict):
        return False, "Invalid proof structure: not an object"
    for member, kind in (
        ("invocation", dict),
        ("outcome", dict),
        ("dependencies", list),
        ("cryptography", dict),
    ):
        if not isinstance(proof.get(member), kind):
            return False, f"Invalid proof structure: {member} missing or malformed"
    crypto = proof["cryptography"]
    for member, label in (
        ("invocation", "invocation"),
        ("outcome", "outcome"),
        ("dependencies", "dependencies"),
    ):
        try:
            computed = hash_with_prefix(proof[member])
        except Exception as e:  # not representable as canonical JSON
            return False, f"Proof {label} cannot be canonicalized: {e}"
        declared = crypto.get(f"{member}_hash")
        if (declared is not None or member != "dependencies") and computed != declared:
            return False, f"Proof {label} hash mismatch (proof is invalid)"
    return True, "Proof hashes are consistent"


def compare_with_sketch(proof: dict[str, Any], sketch: ProofSketch) -> tuple[bool, str]:
    """
    Compare the hashes of a received Proof's objects, computed as received, with
    the committed Proof Sketch (§9.2 steps 1–6).

    Call after ``check_proof_hashes`` has passed.

    Returns:
        ``(ok, message)``
    """
    meta = proof.get("atp_metadata") or {}
    if isinstance(meta, dict) and meta.get("task_id") not in (None, sketch.atp_metadata.task_id):
        return False, "Task id doesn't match ATP Exchange"
    committed = sketch.cryptography
    if hash_with_prefix(proof["invocation"]) != committed.invocation_hash:
        return False, "Invocation hash doesn't match ATP Exchange"
    if hash_with_prefix(proof["outcome"]) != committed.outcome_hash:
        return False, "Outcome hash doesn't match ATP Exchange"
    if hash_with_prefix(proof["dependencies"]) != committed.dependencies_hash:
        return False, "Dependencies hash doesn't match ATP Exchange"
    return True, "Proof matches the committed Proof Sketch"


def verify_proof(proof: Any, sketch: ProofSketch) -> tuple[bool, str]:
    """Full §9.2 integrity check of a received Proof against its committed sketch."""
    ok, message = check_proof_hashes(proof)
    if not ok:
        return ok, message
    return compare_with_sketch(proof, sketch)


def verify_outcome(outcome: Any, sketch: ProofSketch) -> tuple[bool, str]:
    """
    Inline verification (§7.3, §8.2 step 4): hash the ``outcome`` received in a
    response, as received, and compare it with the committed ``outcome_hash``.
    """
    if not isinstance(outcome, dict):
        return False, "Response carries no recorded outcome object"
    try:
        computed = hash_with_prefix(outcome)
    except Exception as e:
        return False, f"Outcome cannot be canonicalized: {e}"
    if computed != sketch.cryptography.outcome_hash:
        return False, "Outcome hash doesn't match ATP Exchange"
    return True, "Outcome matches the committed Proof Sketch"


__all__ = ["check_proof_hashes", "compare_with_sketch", "verify_outcome", "verify_proof"]
