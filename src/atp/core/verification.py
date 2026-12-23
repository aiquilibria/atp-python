"""
ATP Integrity Verification — spec v0.3 §5.1, §5.5, §9.2

A verifier hashes the objects it receives exactly as received: it never adds,
removes, or normalizes members, and never rebuilds a recorded object from other
data. These checks therefore operate on the raw JSON of a received Proof, not on
a parsed-and-reserialized model.

A v0.3 Proof (``atp_metadata.spec_version`` beginning ``"0.3."``) binds its Task
classification: ``cryptography.classification_hash`` is the hash of
``atp_metadata.classification`` as recorded, and the last term of ``proof_hash``
(§5.5). A v0.2.1 Proof carries no such hash and its classification is not bound.

Either way the classification must be valid as far as the SDK knows the ontology
(§6.1, §6.2, ``check_classification``): an ``ontology_uri`` of ontology v0.2.0, v0.2.1,
or v0.3.0, and capability identifiers from the registry of the version it names.
"""

from typing import Any

from atp.core.hashing import (
    PROOF_HASH_V0_2_1,
    PROOF_HASH_V0_3,
    hash_with_prefix,
    proof_hash_formula,
)
from atp.core.models import ProofSketch, check_classification


def _spec_version(proof: dict[str, Any]) -> Any:
    meta = proof.get("atp_metadata")
    return meta.get("spec_version") if isinstance(meta, dict) else None


def check_proof_hashes(proof: Any) -> tuple[bool, str]:
    """
    Check a received full Proof against its own declared hashes (§9.2, locally).

    Hashes ``invocation``, ``outcome``, and ``dependencies`` as received and
    compares them with the hashes ``cryptography`` declares. A declared
    ``dependencies_hash`` may be absent (local records written by SDK 0.2.0
    never stored one); ``compare_with_sketch`` still checks the dependencies
    against the committed sketch.

    A Proof that declares itself v0.3 must also carry ``classification_hash``,
    equal to the hash of its ``atp_metadata.classification`` as received; a Proof
    that declares v0.2.1 must not carry one (§5.5). The classification it carries
    must be valid (``check_classification``: ontology v0.2.0, v0.2.1, or v0.3.0).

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
    formula = proof_hash_formula(_spec_version(proof))
    if formula == PROOF_HASH_V0_3:
        ok, message = _check_classification(proof, crypto.get("classification_hash"), "Proof")
        if not ok:
            return False, message
    elif formula == PROOF_HASH_V0_2_1 and "classification_hash" in crypto:
        return False, "A v0.2.1 Proof carries no classification_hash (proof is invalid)"
    meta = proof.get("atp_metadata")
    classification = meta.get("classification") if isinstance(meta, dict) else None
    if classification is not None:
        ok, message = check_classification(classification)
        if not ok:
            return False, f"Proof classification is not valid: {message}"
    return True, "Proof hashes are consistent"


def _check_classification(holder: dict[str, Any], declared: Any, label: str) -> tuple[bool, str]:
    """``holder.atp_metadata.classification``, as received, hashes to ``declared``."""
    if not isinstance(declared, str) or not declared:
        return False, f"{label} carries no classification_hash (required in v0.3, spec §5.5)"
    meta = holder.get("atp_metadata")
    classification = meta.get("classification") if isinstance(meta, dict) else None
    if not isinstance(classification, dict):
        return False, f"{label} carries no classification"
    try:
        computed = hash_with_prefix(classification)
    except Exception as e:
        return False, f"{label} classification cannot be canonicalized: {e}"
    if computed != declared:
        return False, f"{label} classification hash mismatch"
    return True, "ok"


def compare_with_sketch(proof: dict[str, Any], sketch: ProofSketch) -> tuple[bool, str]:
    """
    Compare the hashes of a received Proof's objects, computed as received, with
    the committed Proof Sketch (§9.2).

    Steps 1–6 compare ``invocation``, ``outcome``, and ``dependencies``. For a v0.3
    sketch, steps 7–8 compare the Proof's classification, as received, with the
    committed ``classification_hash``, and step 9 checks that the classification
    the sketch itself carries (as the Exchange served it) hashes to that value. The
    sketch's ``spec_version`` selects what applies; one that selects no formula
    fails (§5.5).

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
    formula = proof_hash_formula(sketch.atp_metadata.spec_version)
    if formula is None:
        return False, (
            f"The committed Proof Sketch's spec_version {sketch.atp_metadata.spec_version!r} "
            "selects no proof_hash formula (spec §5.5)"
        )
    if formula == PROOF_HASH_V0_2_1:
        if committed.classification_hash is not None:
            return False, "A v0.2.1 Proof Sketch carries no classification_hash (spec §5.5)"
        return True, "Proof matches the committed Proof Sketch"
    if not committed.classification_hash:
        return False, "The committed v0.3 Proof Sketch carries no classification_hash"
    if proof["cryptography"].get("classification_hash") != committed.classification_hash:
        return False, "Classification hash doesn't match ATP Exchange"
    ok, message = _check_classification(proof, committed.classification_hash, "Proof")
    if not ok:
        return False, message.replace("mismatch", "doesn't match ATP Exchange")
    served = {"atp_metadata": {"classification": sketch.atp_metadata.classification_record()}}
    ok, message = _check_classification(served, committed.classification_hash, "Proof Sketch")
    if not ok:
        return False, (
            "The classification in the committed Proof Sketch doesn't match its classification_hash"
        )
    return True, "Proof matches the committed Proof Sketch"


def check_sketch(sketch: ProofSketch) -> tuple[bool, str]:
    """
    Check a Proof Sketch read from the Exchange against §5.5, without the full Proof:
    its ``spec_version`` selects a ``proof_hash`` formula; a v0.3 sketch carries a
    ``classification_hash`` to which the classification it carries hashes; a v0.2.1
    sketch carries none. The classification must be valid (``check_classification``:
    ontology v0.2.0, v0.2.1, or v0.3.0). Together with the commit's signatures over ``proof_hash``
    this places the classification under the committing system's signature.

    Returns:
        ``(ok, message)``
    """
    formula = proof_hash_formula(sketch.atp_metadata.spec_version)
    if formula is None:
        return False, (
            f"spec_version {sketch.atp_metadata.spec_version!r} selects no proof_hash "
            "formula (spec §5.5)"
        )
    declared = sketch.cryptography.classification_hash
    record = sketch.atp_metadata.classification_record()
    if record is not None:
        ok, message = check_classification(record)
        if not ok:
            return False, f"Proof Sketch classification is not valid: {message}"
    if formula == PROOF_HASH_V0_2_1:
        if declared is not None:
            return False, "A v0.2.1 Proof Sketch carries no classification_hash (spec §5.5)"
        return True, "v0.2.1 Proof Sketch: the classification is not bound"
    served = {"atp_metadata": {"classification": record}}
    ok, message = _check_classification(served, declared, "Proof Sketch")
    if not ok:
        return False, message
    return True, "The classification matches classification_hash"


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


__all__ = [
    "check_proof_hashes",
    "check_sketch",
    "compare_with_sketch",
    "verify_outcome",
    "verify_proof",
]
