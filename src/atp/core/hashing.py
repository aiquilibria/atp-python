"""
ATP Hashing Utilities

SHA-256 helpers for computing content hashes (invocation, outcome, dependencies)
and the ephemeral proof hash used by the Exchange for signing and blockchain anchoring.

Public API
----------
- ``canonical_json(data)``            → RFC 8785 (JCS) canonical serialization (spec §5.3)
- ``canonical_timestamp(value)``      → canonical timestamp form (spec §5.3)
- ``hash_with_prefix(data)``          → ``"sha256:<hex>"``  — hash of the canonical JSON of a value
- ``compute_data_hash(data)``         → ``"<hex>"``         — the same digest without the prefix
- ``compute_dependencies_hash(deps)`` → ``"sha256:<hex>"``  — canonical hash of dependencies list
- ``compute_classification_hash(c)``  → ``"sha256:<hex>"``  — hash of a classification (spec §5.3)
- ``compute_context_hash(c)``         → ``"sha256:<hex>"``  — hash of a Proof's context (spec §5.1, §5.3)
- ``dependency_to_proof_entry(dep)``  → dependency entry as carried in a Proof (spec §8.4)
- ``proof_hash_formula(spec_version)``→ the formula a Proof's ``spec_version`` selects (spec §5.5)
- ``compute_proof_hash(...)``         → ``"<hex>"``         — ephemeral proof hash (spec §5.5)
- ``parse_json(text)``                → parse a JSON text, refusing what canonical JSON refuses
- ``parse_timestamp(value)``          → parse an RFC 3339 timestamp, and only that
"""

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime, timedelta, timezone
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
            a string with an unpaired surrogate, or a non-JSON type).
    """
    return rfc8785.dumps(data).decode("utf-8")


class JSONTextError(ValueError):
    """A JSON text that canonical JSON refuses (spec §5.3), or that is not JSON."""


_MAX_SAFE_INTEGER = 2**53 - 1


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    members: dict[str, Any] = {}
    for name, value in pairs:
        if name in members:
            raise JSONTextError(f"duplicate member name {name!r} (spec §5.3)")
        _no_lone_surrogate(name)
        _check_strings(value)
        members[name] = value
    return members


def _no_lone_surrogate(text: str) -> None:
    # Python keeps an unpaired \uD800–\uDFFF escape as a lone surrogate code point
    # (a pair is combined into one character), so any left in a parsed string is unpaired.
    for ch in text:
        if "\ud800" <= ch <= "\udfff":
            raise JSONTextError("string with an unpaired surrogate (spec §5.3)")


def _safe_integer(literal: str) -> int:
    value = int(literal)
    if abs(value) > _MAX_SAFE_INTEGER:
        raise JSONTextError(f"integer {literal} is beyond 2^53 - 1 (spec §5.3)")
    return value


def _no_constant(name: str) -> Any:
    raise JSONTextError(f"{name} is not JSON")


def _check_strings(value: Any) -> None:
    """Refuse lone surrogates in a string, or in the strings of an array (objects check theirs)."""
    if isinstance(value, str):
        _no_lone_surrogate(value)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (str, list)):
                _check_strings(item)


def parse_json(text: str | bytes | bytearray) -> Any:
    """
    Parse a JSON text that will be hashed, signed, or verified in canonical form.

    Canonical JSON takes I-JSON input (spec §5.3, RFC 7493): parsers differ in what
    they make of anything else, so no hash of it reproduces. This parser refuses,
    where ``json.loads`` silently accepts:

    * an object with two members of the same name (``json.loads`` keeps the last);
    * a string or member name with an unpaired surrogate;
    * a number written as an integer (no fraction or exponent) beyond 2^53 − 1;
    * ``NaN``, ``Infinity``, and ``-Infinity``, which are not JSON.

    Raises:
        JSONTextError: (a ``ValueError``) for those and for any text that is not JSON
            or, when given as bytes, not UTF-8.
    """
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as e:
            raise JSONTextError(f"not UTF-8: {e}") from e
    try:
        value = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_int=_safe_integer,
            parse_constant=_no_constant,
        )
    except JSONTextError:
        raise
    except (ValueError, RecursionError) as e:
        raise JSONTextError(f"not JSON: {e}") from e
    _check_strings(value)
    return value


# RFC 3339 §5.6 date-time: full-date "T" full-time, with a zone. Nothing else that
# ``datetime.fromisoformat`` takes (dates alone, week dates, a space for "T", basic
# format, a missing zone, "+0000") is a timestamp in ATP (spec §5.3).
_TIMESTAMP_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})[Tt]"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})(?:\.(?P<frac>\d+))?"
    r"(?P<zone>[Zz]|[+-]\d{2}:\d{2})\Z"
)


def parse_timestamp(value: str) -> datetime:
    """
    Parse an RFC 3339 timestamp (spec §5.3) into an aware ``datetime`` in UTC.

    Accepts exactly the RFC 3339 ``date-time`` form: ``YYYY-MM-DDThh:mm:ss``, an
    optional fraction, and ``Z`` or a ``±hh:mm`` offset. Fractional digits beyond
    microseconds are truncated. A leap second (``:60``) is not representable and is
    refused.

    Raises:
        ValueError: If ``value`` is not such a string, or names no real instant.
    """
    if not isinstance(value, str):
        raise ValueError(f"Not an RFC 3339 timestamp: {value!r}")
    m = _TIMESTAMP_RE.match(value)
    if m is None:
        raise ValueError(f"Not an RFC 3339 timestamp: {value!r}")
    zone = m.group("zone")
    if zone in ("Z", "z"):
        tz: timezone = UTC
    else:
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        if hours > 23 or minutes > 59:
            raise ValueError(f"Not an RFC 3339 timestamp: {value!r}")
        offset = timedelta(hours=hours, minutes=minutes)
        tz = timezone(-offset if zone[0] == "-" else offset)
    try:
        dt = datetime(
            int(m.group("year")),
            int(m.group("month")),
            int(m.group("day")),
            int(m.group("hour")),
            int(m.group("minute")),
            int(m.group("second")),
            int((m.group("frac") or "")[:6].ljust(6, "0")),
            tzinfo=tz,
        )
        return dt.astimezone(UTC)
    except (ValueError, OverflowError) as e:
        raise ValueError(f"Not an RFC 3339 timestamp: {value!r} ({e})") from e


def canonical_timestamp(value: datetime | str) -> str:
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
        dt = parse_timestamp(value)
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
    Compute SHA-256 of a JSON value over its canonical JSON serialization.

    Every JSON value — object, array, string, number, boolean, null — is hashed
    over its RFC 8785 canonical form (ATP §5.3), so key order and number spelling
    never affect the result. A string is a JSON value like any other: it is hashed
    in its canonical JSON form, with its quotes and escapes, not as its bare
    characters (use ``compute_sha256`` for the digest of raw text).

    Returns:
        64-char lowercase hex digest (no prefix).

    Raises:
        rfc8785.CanonicalizationError: If ``data`` is not a JSON value canonical
            JSON can represent (see ``canonical_json``).

    Examples::

        hash1 = compute_data_hash({"a": 1, "b": 2})
        hash2 = compute_data_hash({"b": 2, "a": 1.0})
        assert hash1 == hash2
    """
    return compute_sha256(canonical_json(data))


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
        data: A JSON value. A string is hashed as canonical JSON (with its quotes),
            as the spec defines every hash of a record (§5.3, §9.3).

    Returns:
        ``"sha256:" + 64-char lowercase hex digest``
    """
    return "sha256:" + compute_data_hash(data)


def compute_classification_hash(classification: Any) -> str:
    """
    ``classification_hash`` of a v0.3 Proof (spec §5.3, §5.5): ``sha256:`` of the
    canonical JSON of ``atp_metadata.classification`` exactly as recorded.

    Args:
        classification: The classification as it appears in the Proof — a ``dict``
            as received or stored, hashed with every member it has, or a
            ``Capability``, hashed in the form the SDK records it.
    """
    if classification is None:
        raise ValueError("A Proof carries a classification (spec §6.1); none to hash")
    if not isinstance(classification, dict):
        from atp.core.models import classification_record

        classification = classification_record(classification)
    return hash_with_prefix(classification)


# The members of a v0.3 Proof's ``atp_metadata.context`` (spec §5.1): a closed set.
CONTEXT_MEMBERS = frozenset({"invoked_by"})
INVOKED_BY_MEMBERS = frozenset({"system_uri", "task_id"})


def check_context(context: Any) -> tuple[bool, str]:
    """
    Whether ``atp_metadata.context`` is of the closed form of spec §5.1: the empty
    object, or ``{"invoked_by": {"system_uri": <string>, "task_id": <UUID>}}`` and
    no other member, ``task_id`` a lowercase, hyphenated version 4 UUID (§5.1, §10).
    """
    if not isinstance(context, dict):
        return False, "A context is an object (spec §5.1)"
    extra = set(context) - CONTEXT_MEMBERS
    if extra:
        return False, f"A context carries only invoked_by (spec §5.1), not {sorted(extra)}"
    if "invoked_by" not in context:
        return True, "The context is valid"
    invoked_by = context["invoked_by"]
    if not isinstance(invoked_by, dict):
        return False, "invoked_by is an object (spec §5.1)"
    if set(invoked_by) != INVOKED_BY_MEMBERS:
        return False, "invoked_by carries exactly system_uri and task_id (spec §5.1)"
    if not all(isinstance(invoked_by[m], str) and invoked_by[m] for m in INVOKED_BY_MEMBERS):
        return False, "invoked_by's system_uri and task_id are non-empty strings (spec §5.1)"
    if not _is_task_id(invoked_by["task_id"]):
        return False, (
            "invoked_by.task_id is the id of the caller's Task, a lowercase, hyphenated "
            "version 4 UUID (spec §5.1, §10)"
        )
    return True, "The context is valid"


def _is_task_id(task_id: str) -> bool:
    """A lowercase, hyphenated version 4 UUID (spec §10), as ``proof.is_valid_task_id``."""
    try:
        parsed = uuid.UUID(task_id)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == task_id


def compute_context_hash(context: Any) -> str:
    """
    ``context_hash`` of a v0.3 Proof (spec §5.1, §5.3): ``sha256:`` of the canonical
    JSON of ``atp_metadata.context`` exactly as recorded; the empty object (nothing
    invoked the Task) hashes as ``"{}"``.
    """
    if context is None:
        raise ValueError("A v0.3 Proof carries a context (spec §5.1); none to hash")
    return hash_with_prefix(context)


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


def _dep_eval_to_canonical(ev: DependencyEvaluation | dict[str, Any]) -> dict[str, Any]:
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


def dependency_to_proof_entry(dep: Dependency | dict[str, Any]) -> dict[str, Any]:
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
    dependencies: list[Dependency] | list[dict[str, Any]] | None = None,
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


PROOF_HASH_V0_3 = "v0.3"
PROOF_HASH_V0_2_1 = "v0.2.1"
_HASH_RE = re.compile(r"sha256:[0-9a-f]{64}")


def proof_hash_formula(spec_version: Any) -> str | None:
    """
    The ``proof_hash`` formula a Proof Sketch's ``atp_metadata.spec_version`` selects
    (spec §5.5), and nothing else selects:

    * a string beginning ``"0.3."`` → ``PROOF_HASH_V0_3``: the message ends with
      ``classification_hash`` and ``context_hash``, which the sketch MUST carry;
    * a string beginning ``"0.2."`` → ``PROOF_HASH_V0_2_1``: the message ends with
      the timestamp, and the sketch MUST NOT carry ``classification_hash``,
      ``context_hash``, or a context;
    * anything else → ``None``: no formula; the sketch fails verification.
    """
    if isinstance(spec_version, str):
        if spec_version.startswith("0.3."):
            return PROOF_HASH_V0_3
        if spec_version.startswith("0.2."):
            return PROOF_HASH_V0_2_1
    return None


@overload
def compute_proof_hash(sketch: ProofSketch) -> str: ...


@overload
def compute_proof_hash(
    system_uri: str,
    task_id: str,
    invocation_hash: str,
    outcome_hash: str,
    dependencies_hash: str | None,
    timestamp: datetime | str,
    classification_hash: str | None = None,
    context_hash: str | None = None,
    *,
    spec_version: str = ...,
) -> str: ...


def compute_proof_hash(  # type: ignore[misc]
    system_uri_or_sketch: str | ProofSketch,
    task_id: str | None = None,
    invocation_hash: str | None = None,
    outcome_hash: str | None = None,
    dependencies_hash: str | None = None,
    timestamp: datetime | str | None = None,
    classification_hash: str | None = None,
    context_hash: str | None = None,
    *,
    spec_version: str = "0.3.0",
) -> str:
    """
    Compute the proof hash (spec §5.5). For a v0.3 Proof::

        SHA256(system_uri | task_id | inv_hash | out_hash | deps_hash | timestamp
               | classification_hash | context_hash)

    and for a v0.2.1 Proof the same message ending at ``timestamp``, with
    ``timestamp`` in canonical timestamp form (§5.3). ``spec_version`` selects the
    formula (``proof_hash_formula``) and nothing else does: a v0.3 Proof without
    ``classification_hash`` or ``context_hash``, a v0.2.1 Proof with either, and a
    ``spec_version`` that selects no formula are errors, never a reason to try another
    formula. The formula of earlier drafts of v0.3, whose message ends at
    ``classification_hash``, is retired and never computed.

    Accepts either a ``ProofSketch``, whose ``atp_metadata.spec_version`` selects
    the formula, or the individual parts::

        h = compute_proof_hash(proof_sketch)
        h = compute_proof_hash(system_uri, task_id, inv, out, deps, ts, cls_hash, ctx_hash)
        h = compute_proof_hash(system_uri, task_id, inv, out, deps, ts, spec_version="0.2.1")

    Returns:
        64-char lowercase hex digest (**no** ``sha256:`` prefix).

    Raises:
        ValueError: If a part is missing, ``spec_version`` selects no formula, or
            ``classification_hash`` or ``context_hash`` is missing, malformed, or
            present against the formula selected.
    """
    if hasattr(system_uri_or_sketch, "atp_metadata"):
        sketch = system_uri_or_sketch
        system_uri = sketch.atp_metadata.system_uri  # type: ignore[union-attr]
        task_id = sketch.atp_metadata.task_id  # type: ignore[union-attr]
        spec_version = sketch.atp_metadata.spec_version  # type: ignore[union-attr]
        invocation_hash = sketch.cryptography.invocation_hash  # type: ignore[union-attr]
        outcome_hash = sketch.cryptography.outcome_hash  # type: ignore[union-attr]
        dependencies_hash = sketch.cryptography.dependencies_hash  # type: ignore[union-attr]
        classification_hash = sketch.cryptography.classification_hash  # type: ignore[union-attr]
        context_hash = sketch.cryptography.context_hash  # type: ignore[union-attr]
        timestamp = sketch.timestamp  # type: ignore[union-attr]
    else:
        system_uri = str(system_uri_or_sketch)
    formula = proof_hash_formula(spec_version)
    if formula is None:
        raise ValueError(
            f"compute_proof_hash: spec_version {spec_version!r} selects no proof_hash "
            "formula (spec §5.5)"
        )
    parts = {
        "system_uri": system_uri,
        "task_id": task_id,
        "invocation_hash": invocation_hash,
        "outcome_hash": outcome_hash,
        "dependencies_hash": dependencies_hash,
        "timestamp": timestamp,
    }
    missing = [name for name, value in parts.items() if not value]
    if missing:
        raise ValueError(f"compute_proof_hash: missing {', '.join(missing)} (spec §5.5)")
    terms = [
        system_uri,
        str(task_id),
        str(invocation_hash),
        str(outcome_hash),
        str(dependencies_hash),
        canonical_timestamp(timestamp),  # type: ignore[arg-type]
    ]
    if formula == PROOF_HASH_V0_3:
        for name, value in (
            ("classification_hash", classification_hash),
            ("context_hash", context_hash),
        ):
            if not value:
                raise ValueError(f"compute_proof_hash: a v0.3 Proof carries {name} (spec §5.5)")
            if not isinstance(value, str) or not _HASH_RE.fullmatch(value):
                raise ValueError(
                    f"compute_proof_hash: {name} is 'sha256:' and 64 lowercase "
                    "hex digits (spec §5.3)"
                )
            terms.append(value)
    else:
        for name, value in (
            ("classification_hash", classification_hash),
            ("context_hash", context_hash),
        ):
            if value is not None:
                raise ValueError(
                    f"compute_proof_hash: a v0.2.1 Proof carries no {name} (spec §5.5)"
                )
    return compute_sha256("|".join(terms))
