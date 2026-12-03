"""
ATP Hashing Utilities

SHA-256 helpers for computing content hashes (invocation, outcome, dependencies)
and the ephemeral proof hash used by the Exchange for signing and blockchain anchoring.

Public API
----------
- ``canonical_json(data)``            → RFC 8785 (JCS) canonical serialization (spec §5.3)
- ``canonical_timestamp(value)``      → canonical timestamp form (spec §5.3)
- ``hash_with_prefix(data)``          → ``"sha256:<hex>"``  — use for invocation / outcome hashes
- ``compute_data_hash(data)``         → ``"<hex>"``         — plain hex, kept for internal use
- ``compute_dependencies_hash(deps)`` → ``"sha256:<hex>"``  — canonical hash of dependencies list
- ``dependency_to_proof_entry(dep)``  → dependency entry as carried in a Proof (spec §8.4)
- ``compute_proof_hash(...)``         → ``"<hex>"``         — ephemeral proof hash (spec §5.5)
"""

import hashlib
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, overload

import rfc8785

if TYPE_CHECKING:
    from atp.core.models import Dependency, DependencyEvaluation, ProofSketch


def compute_sha256(data: str) -> str:
    """
    Compute SHA-256 of a UTF-8 string.

    Returns:
        64-char lowercase hex digest (no prefix).
    """
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def canonical_json(data: Any) -> str:
    """
    Serialize ``data`` with the JSON Canonicalization Scheme (RFC 8785), per ATP §5.3.

    Object members are sorted by the UTF-16 code units of their names at every
    nesting level, there is no insignificant whitespace, strings carry only the
    escapes JSON requires (non-ASCII characters and ``<``, ``>``, ``&`` appear
    unescaped), and numbers take the ECMAScript shortest round-trip form
    (``1.0`` serializes as ``1``).

    Returns:
        The canonical serialization as a ``str``; hash its UTF-8 encoding.

    Raises:
        rfc8785.CanonicalizationError: If ``data`` holds a value JSON cannot
            represent (e.g. NaN, an integer beyond the IEEE 754 safe range,
            or a non-JSON type).
    """
    return rfc8785.dumps(data).decode("utf-8")


_TIMESTAMP_RE = re.compile(r"^(?P<head>.*?)(?:\.(?P<frac>\d+))?(?P<zone>[Zz]|[+-]\d{2}:\d{2})$")


def canonical_timestamp(value: "datetime | str") -> str:
    """
    Render a timestamp in the ATP canonical timestamp form (spec §5.3).

    RFC 3339 in UTC with the ``Z`` suffix, at most microsecond precision
    (finer precision is truncated), trailing fractional-second zeros stripped,
    and no decimal point when no fractional digits remain::

        2026-02-07T10:30:00.12Z
        2026-02-07T10:30:00Z

    Args:
        value: A ``datetime`` (naive values are taken to be UTC) or an RFC 3339
            string with a ``Z`` or numeric offset.

    Returns:
        The canonical timestamp string.
    """
    if isinstance(value, str):
        m = _TIMESTAMP_RE.match(value.strip())
        if m is None:
            raise ValueError(f"Not an RFC 3339 timestamp with a zone: {value!r}")
        frac = (m.group("frac") or "")[:6]
        zone = m.group("zone")
        zone = "+00:00" if zone in ("Z", "z") else zone
        text = m.group("head") + ("." + frac.ljust(6, "0") if frac else "") + zone
        dt = datetime.fromisoformat(text)
    else:
        dt = value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    dt = dt.astimezone(UTC)
    out = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        out += "." + f"{dt.microsecond:06d}".rstrip("0")
    return out + "Z"


def compute_data_hash(data: Any) -> str:
    """
    Compute SHA-256 of arbitrary data using canonical JSON serialization.

    Strings are hashed as their raw UTF-8 bytes. JSON values (objects, arrays,
    numbers, booleans, null) are hashed over their RFC 8785 canonical form
    (ATP §5.3), so key order and number spelling never affect the result.

    Returns:
        64-char lowercase hex digest (no prefix).

    Examples::

        hash1 = compute_data_hash({"a": 1, "b": 2})
        hash2 = compute_data_hash({"b": 2, "a": 1.0})
        assert hash1 == hash2
    """
    if isinstance(data, str):
        return compute_sha256(data)
    elif data is None or isinstance(data, (dict, list, tuple, bool, int, float)):
        return compute_sha256(canonical_json(data))
    else:
        return compute_sha256(str(data))


def hash_with_prefix(data: Any) -> str:
    """
    Compute SHA-256 of data and return with the ``sha256:`` algorithm prefix.

    ATP requires all hashes exchanged between agents and the Exchange to include
    an explicit algorithm prefix so that the hash format is self-describing and
    forward-compatible with future algorithms.

    Use this function for **all** content hashes in a proof sketch:
    invocation hashes, outcome hashes, dependency hashes, etc.::

        proof_sketch = ProofSketch(
            ...
            cryptography=Cryptography(
                invocation_hash=hash_with_prefix(invocation_dict),
                outcome_hash=hash_with_prefix(outcome_dict),
                dependencies_hash=compute_dependencies_hash(dependencies),
            ),
        )

    Args:
        data: String, dict, list, or anything serializable to canonical JSON.

    Returns:
        ``"sha256:" + 64-char lowercase hex digest``
    """
    return "sha256:" + compute_data_hash(data)


# ---------------------------------------------------------------------------
# Dependencies hash
#
# ATP §8.4 fixes the members of a dependency entry in a Proof: ``system_uri``,
# ``task_id``, and (when non-empty) ``evaluations``; each evaluation carries
# ``evaluation_type``, ``evaluation_result``, ``evaluated_at``, and (when set)
# ``evaluation_policy``.  Request-context members such as ``challenge_url`` and
# ``reason`` (§7.2) are never carried into the Proof.
#
# Omit-empty rules (§5.3):
#   - "evaluations" omitted when the list is empty
#   - "evaluation_policy" omitted when None/empty
# ---------------------------------------------------------------------------


def _get(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


def _dep_eval_to_canonical(ev: "DependencyEvaluation | dict[str, Any]") -> dict[str, Any]:
    """Serialize one evaluation to its Proof form (spec §8.4, omit-empty per §5.3)."""
    d: dict[str, Any] = {
        "evaluation_type": _get(ev, "evaluation_type"),
        "evaluation_result": _get(ev, "evaluation_result"),
        "evaluated_at": canonical_timestamp(_get(ev, "evaluated_at")),
    }
    policy = _get(ev, "evaluation_policy")
    if policy:
        d["evaluation_policy"] = policy
    return d


def dependency_to_proof_entry(dep: "Dependency | dict[str, Any]") -> dict[str, Any]:
    """
    Serialize a dependency to the entry carried in a Proof (spec §8.4).

    Emits exactly ``system_uri``, ``task_id``, and ``evaluations`` (omitted when
    empty); request-context members such as ``challenge_url`` and ``reason``
    are dropped.

    Raises:
        ValueError: If ``system_uri`` or ``task_id`` is missing — both are
            required in a Proof, even though ``system_uri`` is optional in
            request context.
    """
    system_uri = _get(dep, "system_uri")
    task_id = _get(dep, "task_id")
    if not system_uri or not task_id:
        raise ValueError(
            "A dependency entry in a Proof requires system_uri and task_id "
            f"(got system_uri={system_uri!r}, task_id={task_id!r})"
        )
    d: dict[str, Any] = {"system_uri": system_uri, "task_id": task_id}
    evals = _get(dep, "evaluations") or []
    if evals:
        d["evaluations"] = [_dep_eval_to_canonical(ev) for ev in evals]
    return d


def compute_dependencies_hash(
    dependencies: "list[Dependency] | list[dict[str, Any]] | None" = None,
) -> str:
    """
    Compute the canonical SHA-256 hash of the dependencies list (ATP §5.3).

    Each entry is reduced to its §8.4 Proof form (``dependency_to_proof_entry``)
    and the list is serialized with RFC 8785, producing output that is
    byte-for-byte reproducible across all ATP-compliant implementations.

    An empty or ``None`` dependencies list always hashes the literal ``"[]"``
    string:

    * ``compute_dependencies_hash(None)`` == ``compute_dependencies_hash([])``
      == ``sha256:`` + SHA-256(``"[]"``)

    This means every new commit carries a non-``None`` ``dependencies_hash``
    regardless of whether it has actual dependencies.  A ``None``
    ``Cryptography.dependencies_hash`` only appears on *legacy* commits that were
    created before this field was introduced.

    Args:
        dependencies: List of ``Dependency`` objects or dicts, or ``None``.

    Returns:
        ``"sha256:" + 64-char lowercase hex digest``
    """
    entries = [dependency_to_proof_entry(d) for d in (dependencies or [])]
    return "sha256:" + compute_sha256(canonical_json(entries))


# ---------------------------------------------------------------------------
# Proof hash — ephemeral; never stored; always recomputed on demand.
# ---------------------------------------------------------------------------


@overload
def compute_proof_hash(sketch: "ProofSketch") -> str: ...


@overload
def compute_proof_hash(
    system_uri: str,
    task_id: str,
    invocation_hash: str,
    outcome_hash: str,
    dependencies_hash: "str | None",
    timestamp: "datetime | str",
) -> str: ...


def compute_proof_hash(  # type: ignore[misc]
    system_uri_or_sketch: "str | ProofSketch",
    task_id: str | None = None,
    invocation_hash: str | None = None,
    outcome_hash: str | None = None,
    dependencies_hash: str | None = None,
    timestamp: "datetime | str | None" = None,
) -> str:
    """
    Compute the ephemeral proof hash (spec §5.5).

    Accepts either a ``ProofSketch`` object (convenience form) or individual
    string/datetime arguments::

        # From a ProofSketch (dependencies_hash taken from cryptography field)
        h = compute_proof_hash(proof_sketch)

        # From individual parts
        h = compute_proof_hash(system_uri, task_id, inv_hash, out_hash, deps_hash, ts)

    **Formula (new commits with dependencies_hash set):**::

        SHA256(system_uri | task_id | inv_hash | out_hash | deps_hash | timestamp)

    **Legacy formula (old commits where dependencies_hash is None or empty):**::

        SHA256(system_uri | task_id | inv_hash | out_hash | timestamp)

    The legacy formula is used automatically when ``dependencies_hash`` is
    ``None`` or empty — this ensures ``verify_signature()`` continues to work
    for commits created before ``dependencies_hash`` was introduced.
    """
    if hasattr(system_uri_or_sketch, "atp_metadata"):
        sketch = system_uri_or_sketch
        return _compute_proof_hash_parts(
            sketch.atp_metadata.system_uri,  # type: ignore[union-attr]
            sketch.atp_metadata.task_id,  # type: ignore[union-attr]
            sketch.cryptography.invocation_hash,  # type: ignore[union-attr]
            sketch.cryptography.outcome_hash,  # type: ignore[union-attr]
            sketch.cryptography.dependencies_hash,  # type: ignore[union-attr]
            sketch.timestamp,  # type: ignore[union-attr]
        )
    if task_id is None or invocation_hash is None or outcome_hash is None or timestamp is None:
        raise ValueError(
            "compute_proof_hash requires task_id, invocation_hash, outcome_hash, "
            "and timestamp when not called with a ProofSketch"
        )
    return _compute_proof_hash_parts(
        str(system_uri_or_sketch),
        task_id,
        invocation_hash,
        outcome_hash,
        dependencies_hash,
        timestamp,
    )


def _compute_proof_hash_parts(
    system_uri: str,
    task_id: str,
    invocation_hash: str,
    outcome_hash: str,
    dependencies_hash: str | None,
    timestamp: "datetime | str",
) -> str:
    """
    Core proof hash computation (ATP §5.5).

    When ``dependencies_hash`` is non-empty, uses the 5-field formula::

        SHA256(system_uri | task_id | inv_hash | out_hash | deps_hash | timestamp)

    When ``dependencies_hash`` is ``None`` or ``""`` (legacy commits), falls back
    to the original 4-field formula::

        SHA256(system_uri | task_id | inv_hash | out_hash | timestamp)

    This ensures ``verify_signature()`` works for both old and new commits.

    Args:
        system_uri: Full system URI.
        task_id: UUID string of the task.
        invocation_hash: ``"sha256:..."`` prefixed hash of the invocation.
        outcome_hash: ``"sha256:..."`` prefixed hash of the outcome.
        dependencies_hash: ``"sha256:..."`` prefixed hash of the dependencies list,
            or ``None`` / ``""`` for legacy commits.
        timestamp: Task completion time — a ``datetime`` or RFC 3339 string; it
            enters the message in canonical timestamp form (§5.3).

    Returns:
        64-char lowercase hex digest (**no** ``sha256:`` prefix).
    """
    # The timestamp enters the message in canonical timestamp form (§5.3).
    ts_str = canonical_timestamp(timestamp)

    if dependencies_hash:
        # New formula — binds identity + AI-BOM + both content hashes + timestamp
        message = (
            f"{system_uri}|{task_id}|{invocation_hash}|{outcome_hash}|{dependencies_hash}|{ts_str}"
        )
    else:
        # Legacy formula — used for commits created before dependencies_hash was introduced
        message = f"{system_uri}|{task_id}|{invocation_hash}|{outcome_hash}|{ts_str}"

    return hashlib.sha256(message.encode("utf-8")).hexdigest()
