"""
ATP Integrity Verification — spec v0.3 §5.1, §5.5, §9.2

A verifier hashes the objects it receives exactly as received: it never adds,
removes, or normalizes members, and never rebuilds a recorded object from other
data. These checks therefore operate on the raw JSON of a received Proof, not on
a parsed-and-reserialized model.

A v0.3 Proof (``atp_metadata.spec_version`` beginning ``"0.3."``) binds its Task
classification and its context: ``cryptography.classification_hash`` is the hash of
``atp_metadata.classification`` as recorded, ``cryptography.context_hash`` the hash of
``atp_metadata.context`` as recorded (a closed set: ``{}`` or ``{"invoked_by":
{"system_uri", "task_id"}}``, §5.1), and both are the last terms of ``proof_hash``
(§5.5). On a Challenge the context is also checked against the request the Proof
records (§9.2 step 13, ``context_of_recorded_request``). A v0.2.1 Proof carries none of
them, and its classification is not bound.

Either way the classification must be valid as far as the SDK knows the ontology
(§6.1, §6.2, ``check_classification``): an ``ontology_uri`` of ontology v0.2.0, v0.2.1,
or v0.3.0, and capability identifiers from the registry of the version it names.
"""

from typing import Any

from atp.core.hashing import (
    PROOF_HASH_V0_2_1,
    PROOF_HASH_V0_3,
    check_context,
    hash_with_prefix,
    proof_hash_formula,
)
from atp.core.identity import did_from_system_uri, split_did_url, system_uri_from_did
from atp.core.models import ProofSketch, check_classification
from atp.core.parts import UCAN_INVOCATION
from atp.core.ucan import decode_invocation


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
    Likewise a v0.3 Proof carries ``atp_metadata.context``, of the closed form of
    §5.1, and ``context_hash``, its hash as received; a v0.2.1 Proof carries neither.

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
        ok, message = _check_context(proof, crypto.get("context_hash"), "Proof")
        if not ok:
            return False, message
    elif formula == PROOF_HASH_V0_2_1:
        if "classification_hash" in crypto:
            return False, "A v0.2.1 Proof carries no classification_hash (proof is invalid)"
        if "context_hash" in crypto or _has_context(proof):
            return False, "A v0.2.1 Proof carries no context or context_hash (proof is invalid)"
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


def _has_context(holder: dict[str, Any]) -> bool:
    meta = holder.get("atp_metadata")
    return isinstance(meta, dict) and "context" in meta


def _check_context(holder: dict[str, Any], declared: Any, label: str) -> tuple[bool, str]:
    """``holder.atp_metadata.context``, as received, is valid and hashes to ``declared``."""
    if not isinstance(declared, str) or not declared:
        return False, f"{label} carries no context_hash (required in v0.3, spec §5.5)"
    meta = holder.get("atp_metadata")
    if not isinstance(meta, dict) or "context" not in meta:
        return False, f"{label} carries no context (required in v0.3, spec §5.1)"
    context = meta["context"]
    ok, message = check_context(context)
    if not ok:
        return False, f"{label} context is not valid: {message}"
    try:
        computed = hash_with_prefix(context)
    except Exception as e:
        return False, f"{label} context cannot be canonicalized: {e}"
    if computed != declared:
        return False, f"{label} context hash mismatch"
    return True, "ok"


def _recorded_signed_request(proof: dict[str, Any]) -> Any:
    """The first ``ucan/invocation`` part the Proof's invocation records, decoded, or None."""
    invocation = proof.get("invocation")
    task_input = invocation.get("input") if isinstance(invocation, dict) else None
    parts = task_input.get("parts") if isinstance(task_input, dict) else None
    if not isinstance(parts, list):
        return None
    for part in parts:
        if isinstance(part, dict) and part.get("type") == UCAN_INVOCATION:
            try:
                return decode_invocation(part.get("data"))
            except Exception:
                return None
    return None


def context_of_recorded_request(proof: dict[str, Any]) -> dict[str, Any]:
    """
    The context the request recorded in a Proof's ``invocation`` identifies (spec v0.3
    §5.1, §9.2 step 13): for a signed request recorded as a ``ucan/invocation`` part,
    ``{"invoked_by": {"system_uri", "task_id"}}`` with the System URI whose DID is its
    ``iss`` and its ``meta.atp.caller_task_id``; for an unsigned request,
    ``invocation.trigger.requester_system_uri`` and ``invocation.trigger.caller_task_id``;
    ``{}`` when the invocation records no request that identifies both.
    """
    signed = _recorded_signed_request(proof)
    if signed is not None:
        caller_task_id = signed.atp_meta.get("caller_task_id")
        try:
            system_uri = system_uri_from_did(split_did_url(signed.iss)[0])
        except ValueError:
            return {}
        if isinstance(caller_task_id, str) and caller_task_id:
            return {"invoked_by": {"system_uri": system_uri, "task_id": caller_task_id}}
        return {}
    invocation = proof.get("invocation")
    trigger = invocation.get("trigger") if isinstance(invocation, dict) else None
    if isinstance(trigger, dict):
        uri, task = trigger.get("requester_system_uri"), trigger.get("caller_task_id")
        if isinstance(uri, str) and uri and isinstance(task, str) and task:
            return {"invoked_by": {"system_uri": uri, "task_id": task}}
    return {}


def is_token_call_record(proof: dict[str, Any]) -> bool:
    """
    Whether a Proof is a Construct's Task for a call made with a token (spec v0.3
    §5.6, §8.5): ``system_type`` ``construct``, ``trigger.source`` ``agent``, an input of
    ``{"label", "permitted", "parts"}``, and no request that identifies a caller.
    """
    meta = proof.get("atp_metadata")
    invocation = proof.get("invocation")
    if not isinstance(meta, dict) or not isinstance(invocation, dict):
        return False
    trigger = invocation.get("trigger")
    task_input = invocation.get("input")
    return (
        meta.get("system_type") == "construct"
        and isinstance(trigger, dict)
        and trigger.get("source") == "agent"
        and isinstance(task_input, dict)
        and "label" in task_input
        and "permitted" in task_input
        and context_of_recorded_request(proof) == {}
    )


def _same_did(system_uri: Any, other: Any) -> bool:
    try:
        return did_from_system_uri(str(system_uri)) == did_from_system_uri(str(other))
    except ValueError:
        return False


def check_recorded_context(proof: dict[str, Any]) -> tuple[bool, str]:
    """
    §9.2 step 13, as far as the Proof alone decides it: the context names the caller
    the recorded request identifies (``context_of_recorded_request``; for a signed
    request, a System URI is compared by the DID it names). For a Construct's Task for
    a call made with a token, the context names the Construct's own system; that the
    Construct's Task it names lists the challenged Task is checked against that Task's
    commitment (``token_call_invoker``, ``ATPClient.check_token_call_listing``). A
    context that names a Task not yet committed passes.
    """
    meta = proof.get("atp_metadata")
    context = meta.get("context") if isinstance(meta, dict) else None
    if not isinstance(context, dict):
        return False, "The Proof carries no context (spec §5.1)"
    if is_token_call_record(proof):
        invoked_by = context.get("invoked_by")
        if not isinstance(invoked_by, dict) or not _same_did(
            invoked_by.get("system_uri"), meta.get("system_uri")
        ):
            return False, (
                "The context of a call made with a token names the Construct's own Task "
                "(spec §5.1, §8.5)"
            )
        return True, "The context names the Construct's own Task"
    expected = context_of_recorded_request(proof)
    if not expected:
        if context:
            return False, "The context names an invoker the recorded request does not identify"
        return True, "The context is empty, and the recorded request identifies no caller"
    invoked_by = context.get("invoked_by")
    if not isinstance(invoked_by, dict) or set(context) != {"invoked_by"}:
        return False, "The context does not name the caller the recorded request identifies"
    want = expected["invoked_by"]
    if invoked_by.get("task_id") != want["task_id"]:
        return False, "The context names another Task than the recorded request (spec §9.2)"
    signed = _recorded_signed_request(proof) is not None
    same = (
        _same_did(invoked_by.get("system_uri"), want["system_uri"])
        if signed
        else invoked_by.get("system_uri") == want["system_uri"]
    )
    if not same:
        return False, "The context names another system than the recorded request (spec §9.2)"
    return True, "The context names the caller the recorded request identifies"


def token_call_invoker(proof: dict[str, Any]) -> dict[str, str] | None:
    """
    For a Construct's Task for a call made with a token, the ``invoked_by`` whose
    commitment must list the Task (§9.2 step 13); ``None`` for any other Proof.
    """
    if not is_token_call_record(proof):
        return None
    meta = proof.get("atp_metadata") or {}
    invoked_by = (meta.get("context") or {}).get("invoked_by")
    return dict(invoked_by) if isinstance(invoked_by, dict) else None


def compare_with_sketch(proof: dict[str, Any], sketch: ProofSketch) -> tuple[bool, str]:
    """
    Compare the hashes of a received Proof's objects, computed as received, with
    the committed Proof Sketch (§9.2).

    Steps 1–6 compare ``invocation``, ``outcome``, and ``dependencies``. For a v0.3
    sketch, steps 7–8 compare the Proof's classification, as received, with the
    committed ``classification_hash``, and step 9 checks that the classification
    the sketch itself carries (as the Exchange served it) hashes to that value; steps
    10–12 do the same for the context and ``context_hash``, and step 13 checks the
    context against the request the Proof records (``check_recorded_context``). The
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
        if committed.context_hash is not None or sketch.atp_metadata.context is not None:
            return False, "A v0.2.1 Proof Sketch carries no context or context_hash (spec §5.5)"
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
    if not committed.context_hash:
        return False, "The committed v0.3 Proof Sketch carries no context_hash"
    if proof["cryptography"].get("context_hash") != committed.context_hash:
        return False, "Context hash doesn't match ATP Exchange"
    ok, message = _check_context(proof, committed.context_hash, "Proof")
    if not ok:
        return False, message.replace("mismatch", "doesn't match ATP Exchange")
    if sketch.atp_metadata.context is None:
        return False, "The committed v0.3 Proof Sketch carries no context"
    served_context = {"atp_metadata": {"context": sketch.atp_metadata.context}}
    ok, message = _check_context(served_context, committed.context_hash, "Proof Sketch")
    if not ok:
        return False, "The context in the committed Proof Sketch doesn't match its context_hash"
    ok, message = check_recorded_context(proof)
    if not ok:
        return False, message
    return True, "Proof matches the committed Proof Sketch"


def check_sketch(sketch: ProofSketch) -> tuple[bool, str]:
    """
    Check a Proof Sketch read from the Exchange against §5.5, without the full Proof:
    its ``spec_version`` selects a ``proof_hash`` formula; a v0.3 sketch carries a
    ``classification_hash`` to which the classification it carries hashes; a v0.2.1
    sketch carries none. A v0.3 sketch also carries a context of the closed form of
    §5.1 that hashes to its ``context_hash``; a v0.2.1 sketch carries neither. The
    classification must be valid (``check_classification``:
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
        if sketch.cryptography.context_hash is not None or sketch.atp_metadata.context is not None:
            return False, "A v0.2.1 Proof Sketch carries no context or context_hash (spec §5.5)"
        return True, "v0.2.1 Proof Sketch: the classification is not bound"
    served = {"atp_metadata": {"classification": record}}
    ok, message = _check_classification(served, declared, "Proof Sketch")
    if not ok:
        return False, message
    served_context: dict[str, Any] = {"atp_metadata": {}}
    if sketch.atp_metadata.context is not None:
        served_context["atp_metadata"]["context"] = sketch.atp_metadata.context
    ok, message = _check_context(served_context, sketch.cryptography.context_hash, "Proof Sketch")
    if not ok:
        return False, message
    return True, "The classification and the context match their hashes"


def verify_proof(proof: Any, sketch: ProofSketch) -> tuple[bool, str]:
    """Full §9.2 integrity check of a received Proof against its committed sketch."""
    ok, message = check_proof_hashes(proof)
    if not ok:
        return ok, message
    return compare_with_sketch(proof, sketch)


def check_answer_context(
    sketch: ProofSketch,
    *,
    caller_system_uri: str | None = None,
    caller_task_id: str | None = None,
) -> tuple[bool, str]:
    """
    The caller's part of the inline check of §8.2 step 4 on a v0.3 Proof Sketch: its
    ``context_hash`` is the hash of the sketch's ``atp_metadata.context`` and, when the
    caller's request identified its Task and system (``caller_system_uri`` and
    ``caller_task_id``), ``context.invoked_by`` names them (System URIs compared by the
    DID they name). A v0.2.1 sketch has no context and passes.
    """
    if proof_hash_formula(sketch.atp_metadata.spec_version) != PROOF_HASH_V0_3:
        return True, "No context to check (not a v0.3 Proof Sketch)"
    served: dict[str, Any] = {"atp_metadata": {}}
    if sketch.atp_metadata.context is not None:
        served["atp_metadata"]["context"] = sketch.atp_metadata.context
    ok, message = _check_context(served, sketch.cryptography.context_hash, "Proof Sketch")
    if not ok:
        return False, message
    if caller_system_uri and caller_task_id:
        invoked_by = (sketch.atp_metadata.context or {}).get("invoked_by")
        if (
            not isinstance(invoked_by, dict)
            or invoked_by.get("task_id") != caller_task_id
            or not _same_did(invoked_by.get("system_uri"), caller_system_uri)
        ):
            return False, "The answer's commitment does not name the caller's Task as its invoker"
    return True, "The context names the caller's Task"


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
    "check_answer_context",
    "check_proof_hashes",
    "check_recorded_context",
    "context_of_recorded_request",
    "is_token_call_record",
    "token_call_invoker",
    "check_sketch",
    "compare_with_sketch",
    "verify_outcome",
    "verify_proof",
]
