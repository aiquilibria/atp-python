"""
ATP Data Models

Data structures for ATP proofs and commits — ATP spec v0.3 (v0.3.0).
"""

import copy
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any
from uuid import UUID

from pydantic import (
    BaseModel,
    BeforeValidator,
    Field,
    PlainSerializer,
    PrivateAttr,
    SerializerFunctionWrapHandler,
    ValidatorFunctionWrapHandler,
    field_serializer,
    model_serializer,
    model_validator,
)

from atp.core.hashing import canonical_timestamp, dependency_to_proof_entry, parse_timestamp

# ---------------------------------------------------------------------------
# Protocol versions
# ---------------------------------------------------------------------------

SPEC_VERSION = "0.3.0"
SPEC_URI = "https://agenttrustprotocol.org/spec/v0.3"
ONTOLOGY_VERSION = "0.2.1"
ONTOLOGY_URI = "https://agenttrustprotocol.org/ontology/v0.2.1"

# Capability identifier recording that a Task was not classified (ontology v0.2.1).
UNCLASSIFIED = "unclassified"


def _rfc3339(value: Any) -> Any:
    """Timestamps arrive as RFC 3339 strings (spec §5.3) or as ``datetime`` objects."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        return parse_timestamp(value)
    raise ValueError(f"Not an RFC 3339 timestamp: {value!r}")


# A datetime that serializes to JSON in the canonical timestamp form (spec §5.3):
# UTC, ``Z`` suffix, at most microseconds, trailing fractional zeros stripped. From
# JSON it takes an RFC 3339 string and nothing else: not a date alone, a time without
# a zone, a space for the "T", or a number, which ``datetime`` parsing would accept.
CanonicalDatetime = Annotated[
    datetime,
    BeforeValidator(_rfc3339),
    PlainSerializer(canonical_timestamp, return_type=str, when_used="json"),
]


class CommitStatus(StrEnum):
    """Commit status values.

    All commits are immediately ``CONFIRMED`` via the Exchange countersignature.
    Blockchain anchoring is asynchronous (~1-2 min) and is tracked via the
    ``blockchain_signature`` field on ``Commit``, not via a separate status.
    """

    CONFIRMED = "confirmed"
    FAILED = "failed"


# ---------------------------------------------------------------------------
# ATP v0.2.0 Proof Sketch Types (committed to Exchange)
# ---------------------------------------------------------------------------


class Ontology(BaseModel):
    """
    ATP task classification ontology (spec v0.2 §6).

    Attributes:
        ontology_version: Ontology version (e.g. "0.2.0"; see ``ONTOLOGY_VERSION``)
        ontology_uri: URI identifying the ontology (required when classification present)
        occupation: O*NET SOC code (format: XX-XXXX.XX, e.g. "29-1141.00")
        work_activities: O*NET work activity element identifiers (e.g. "4.A.4.a.5")
        capabilities: Capability identifiers from the ATP registry (spec §6.2)
    """

    ontology_version: str | None = None
    ontology_uri: str
    occupation: str | None = None
    work_activities: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unclassified_stands_alone(self) -> "Ontology":
        """``unclassified`` is the only capability, with no occupation or work activities."""
        if UNCLASSIFIED in self.capabilities and (
            len(self.capabilities) > 1 or self.occupation or self.work_activities
        ):
            raise ValueError(
                f"'{UNCLASSIFIED}' must be the only capability, with no occupation "
                "or work_activities (ontology v0.2.1)"
            )
        return self


class Capability(BaseModel):
    """
    ATP task capability declaration.

    Used both in system registration (capabilities list) and as the
    classification field inside ATPMetadata for a proof sketch.

    Attributes:
        description: Free-form description of the capability
        ontology: Structured ontology classification
    """

    description: str | None = None
    ontology: Ontology


# ---------------------------------------------------------------------------
# Default classification — used when callers do not supply one.
#
# Every commit carries a classification (spec §6.1). When the caller supplies
# none, the SDK records the honest absence: ``unclassified`` (ontology v0.2.1),
# which the Exchange keeps in a class of its own and never matches in discovery.
# Agents should supply their real classification to build per-class reputation.
# ---------------------------------------------------------------------------
DEFAULT_CLASSIFICATION = Capability(
    description="Task not classified (SDK default)",
    ontology=Ontology(
        ontology_version=ONTOLOGY_VERSION,
        ontology_uri=ONTOLOGY_URI,
        capabilities=[UNCLASSIFIED],
    ),
)


def classification_record(classification: Capability) -> dict[str, Any]:
    """
    A classification as the SDK records it in a Proof (spec §5.3 omit-empty, §6.1):
    ``description`` and ``ontology``, and in ``ontology`` the members
    ``ontology_version``, ``ontology_uri``, ``occupation``, ``work_activities``, and
    ``capabilities``, each omitted when null or empty. ``classification_hash``
    covers exactly this object (§5.5).
    """
    ontology = classification.ontology
    out: dict[str, Any] = {}
    if classification.description:
        out["description"] = classification.description
    recorded: dict[str, Any] = {}
    if ontology.ontology_version:
        recorded["ontology_version"] = ontology.ontology_version
    recorded["ontology_uri"] = ontology.ontology_uri
    if ontology.occupation:
        recorded["occupation"] = ontology.occupation
    if ontology.work_activities:
        recorded["work_activities"] = list(ontology.work_activities)
    if ontology.capabilities:
        recorded["capabilities"] = list(ontology.capabilities)
    out["ontology"] = recorded
    return out


class ATPMetadata(BaseModel):
    """
    ATP protocol metadata for a proof sketch (spec v0.2 §5.1).

    Attributes:
        spec_version: ATP spec version (defaults to ``SPEC_VERSION``, "0.3.0")
        spec_uri: URI of the spec document
        system_uri: Full URI of the system: {exchange_base_url}/systems/{system_id}
        system_type: "agent", "toolbox", or "construct"
        task_id: Unique task identifier
        classification: Task classification (REQUIRED by Exchange v0.2.0+).
            When ``None``, ``ATPClient.create_commit()`` substitutes
            ``DEFAULT_CLASSIFICATION`` (``unclassified``) automatically.
    """

    spec_version: str = SPEC_VERSION
    spec_uri: str | None = SPEC_URI
    system_uri: str
    system_type: str
    task_id: str
    # Classification is REQUIRED for all commits as of ATP v0.2.0 Exchange enforcement.
    # ATPClient.create_commit() substitutes DEFAULT_CLASSIFICATION when this is None.
    classification: Capability | None = None

    # The classification exactly as received, when this object was parsed from JSON
    # (a commit read from the Exchange, a stored Proof), with the parsed value it
    # belongs to. classification_hash covers the classification as recorded (§5.5),
    # so what was received is what is hashed and what is serialized again.
    _received: tuple[Capability, dict[str, Any]] | None = PrivateAttr(default=None)

    @model_validator(mode="wrap")
    @classmethod
    def _keep_received(cls, data: Any, handler: ValidatorFunctionWrapHandler) -> "ATPMetadata":
        obj: ATPMetadata = handler(data)
        raw = data.get("classification") if isinstance(data, dict) else None
        if isinstance(raw, dict) and obj.classification is not None:
            obj._received = (obj.classification, copy.deepcopy(raw))
        return obj

    def classification_record(self) -> dict[str, Any] | None:
        """
        The classification as recorded (spec §5.1): as received when this metadata
        was parsed from JSON and the classification is unchanged since, otherwise in
        the form the SDK records (``classification_record``). ``None`` without one.
        """
        if self.classification is None:
            return None
        if self._received is not None and self._received[0] is self.classification:
            return copy.deepcopy(self._received[1])
        return classification_record(self.classification)

    @field_serializer("classification")
    def _classification(self, _value: Capability | None) -> dict[str, Any] | None:
        return self.classification_record()


class DependencyEvaluation(BaseModel):
    """Assessment performed on a dependency's proof."""

    evaluation_type: str
    evaluation_policy: str | None = None
    evaluation_result: str
    evaluated_at: CanonicalDatetime


class Dependency(BaseModel):
    """
    Declared dependency on another agent's task (flat, non-recursive).

    Dual purpose — same model used in both contexts:

    1. **ProofSketch.dependencies** (committed to Exchange):
       Records which upstream tasks this proof depended on. Serialized with
       exactly the spec §8.4 members (``system_uri``, ``task_id``, and
       ``evaluations`` when non-empty); request-context members
       (``challenge_url``, ``reason``) are dropped.

    2. **ATPRequestMeta.dependencies** (carried in requests):
       Tells the *receiving* agent which upstream proofs it should challenge
       before its domain logic runs.  ``challenge_url`` is the HTTP base URL
       of the upstream agent's challenge-response endpoint.

    Attributes:
        system_uri: Full URI of the dependency system.
            Optional in request context — recipient learns it from the proof.
        task_id: Task ID of the dependency
        challenge_url: HTTP base URL of the upstream agent for JSON-RPC
            challenge-response.  Request context only; never carried into a Proof.
        reason: Why the dependency is declared.  Request context only (spec §7.2).
        evaluations: Optional assessments of this dependency (proof context)
    """

    system_uri: str | None = None  # optional in request context; required in proof context
    task_id: str
    challenge_url: str | None = None  # request context only (spec §7.2)
    reason: str | None = None  # request context only (spec §7.2)
    evaluations: list[DependencyEvaluation] = Field(default_factory=list)

    def to_proof_entry(self) -> dict[str, Any]:
        """Return this dependency as carried in a Proof (spec §8.4, omit-empty)."""
        return dependency_to_proof_entry(self)


def _serialize_proof_dependencies(deps: list[Dependency]) -> list[dict[str, Any]]:
    return [dependency_to_proof_entry(d) for d in deps]


class Cryptography(BaseModel):
    """
    Cryptographic hashes of a Proof (spec §5.1, §5.3).

    ``proof_hash`` is not stored here — it is computed from these hashes when a
    sketch is committed (spec §5.5).

    Attributes:
        algorithm: Hash algorithm (always "SHA-256")
        invocation_hash: sha256: prefixed hash of the recorded invocation
        outcome_hash: sha256: prefixed hash of the recorded outcome
        dependencies_hash: sha256: prefixed hash of the dependencies array
            (``compute_dependencies_hash``). Always set on Proofs this SDK
            creates; absent only in local records written by SDK 0.2.0, which are
            returned as recorded. ``compute_proof_hash`` rejects a missing value —
            the formula without it is retired (spec §5.5).
        classification_hash: sha256: prefixed hash of ``atp_metadata.classification``
            as recorded (``compute_classification_hash``). REQUIRED in a v0.3 Proof,
            where it is the last term of ``proof_hash``; absent from a v0.2.1 Proof.
            Omitted from JSON when ``None``.
    """

    algorithm: str = "SHA-256"
    invocation_hash: str  # "sha256:" + 64 lowercase hex chars
    outcome_hash: str  # "sha256:" + 64 lowercase hex chars
    dependencies_hash: str | None = None  # "sha256:" + 64 lowercase hex chars
    classification_hash: str | None = None  # "sha256:" + 64 lowercase hex chars (v0.3)

    @model_serializer(mode="wrap")
    def _omit_absent_classification_hash(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if data.get("classification_hash") is None:
            data.pop("classification_hash", None)
        return data


class ProofSketch(BaseModel):
    """
    Privacy-preserving proof committed to the ATP Exchange (spec v0.2 §5.2).

    Contains all proof metadata and cryptographic hashes but excludes the actual
    invocation input and outcome response, which remain locally with the agent
    for challenge-response.

    Attributes:
        atp_metadata: Identity and classification metadata
        dependencies: Flat list of dependency task references (non-recursive)
        cryptography: Invocation and outcome hashes
        timestamp: When the task was completed (serialized in canonical timestamp form)
    """

    atp_metadata: ATPMetadata
    dependencies: list[Dependency] = Field(default_factory=list)
    cryptography: Cryptography
    timestamp: CanonicalDatetime

    @field_serializer("dependencies")
    def _dependencies(self, deps: list[Dependency]) -> list[dict[str, Any]]:
        return _serialize_proof_dependencies(deps)


def sketch_from_record(data: dict[str, Any]) -> ProofSketch:
    """
    Parse a Proof Sketch received as JSON (a commit read from the Exchange).

    Differs from ``ProofSketch.model_validate`` in one respect: a sketch whose
    ``atp_metadata`` carries no ``spec_version`` is given the empty string, not this
    SDK's version. ``spec_version`` selects the ``proof_hash`` formula (spec §5.5),
    and a sketch without one selects none; it must not be read as a v0.3 sketch.
    """
    sketch = ProofSketch.model_validate(data)
    meta = data.get("atp_metadata") if isinstance(data, dict) else None
    if isinstance(meta, dict) and "spec_version" not in meta:
        sketch.atp_metadata.spec_version = ""
    return sketch


# ---------------------------------------------------------------------------
# Exchange API response models
# ---------------------------------------------------------------------------


class SystemRegistration(BaseModel):
    """
    System registration response (ATP v0.2.0).

    Attributes:
        system_uri: Full URI of the registered system
        system_id: Unique system identifier hash
        did: The system's did:web DID (spec §4.6)
        registered_at: Registration timestamp
        status: Registration status (always "active" for new registrations)
        capabilities_registered: Count of capabilities declared
        url: Publicly accessible URL of the agent/system (e.g. challenge endpoint).
            The Exchange performs a HEAD check and reflects the result in url_verified.
        url_verified: True when the Exchange could successfully HEAD the declared url.
        proof_ttl_seconds: How long the system stores full proofs for challenge-response.
            None means the backend default applies.
    """

    system_uri: str
    system_id: str
    did: str | None = None
    registered_at: CanonicalDatetime
    status: str
    capabilities_registered: int
    url: str | None = None
    url_verified: bool = False
    proof_ttl_seconds: int | None = None


class CommitResponse(BaseModel):
    """
    Commit creation response.

    ``status`` is always ``"confirmed"`` — the Exchange countersigns
    synchronously (spec §11.4). The ``extensions.catalog`` field that previously
    indicated "exchange" vs "blockchain" is no longer present; blockchain
    anchoring is now automatic and unconditional for every commit.

    Attributes:
        commit_id: Unique commit identifier
        system_id: System that created the commit
        task_id: Task identifier
        status: Always "confirmed" on success
        signature: Exchange countersignature ``{alg, kid, sig}`` (spec §11.4)
        cataloged_at: Exchange signature timestamp
        cataloged_at_raw: ``cataloged_at`` exactly as the Exchange returned it; the
            countersignature covers this string (spec §11.4)
        created_at: Commit creation timestamp
        message: Status message
        proof_hash: The ``proof_hash`` sent with the commit (spec §5.5), kept so
            the countersignature can be verified from this receipt alone
        extensions: Reserved for future use (catalog field removed)
    """

    commit_id: str
    system_id: str
    task_id: str
    status: str
    signature: dict[str, Any] | str | None = None
    cataloged_at: CanonicalDatetime | None = None
    cataloged_at_raw: str | None = None
    proof_hash: str | None = None
    created_at: CanonicalDatetime
    message: str
    extensions: dict[str, Any] = Field(default_factory=dict)  # catalog field removed


class Commit(BaseModel):
    """
    Full commit details returned by Exchange query endpoints (ATP v0.2.0+).

    Every commit is immediately confirmed with the Exchange countersignature.
    Blockchain anchoring happens asynchronously (~1-2 minutes) and is reflected
    in the four flat ``blockchain_*`` fields once the batch worker has run.

    Attributes:
        id: Commit UUID
        system_id: System that created the commit
        organization_id: Organization UUID
        task_id: Task UUID
        proof_sketch: Embedded proof sketch object (not a string)
        status: "confirmed" or "failed" (never "pending" — exchange sig is synchronous)
        signature: Exchange countersignature ``{alg, kid, sig}`` (spec §11.4); a v0.2
            commit carries its Ed25519 signature as a string, which does not verify
            under v0.3
        cataloged_at: Exchange signature timestamp
        cataloged_at_raw: ``cataloged_at`` exactly as the Exchange returned it; the
            countersignature covers this string (spec §11.4)
        created_at: Commit creation timestamp
        blockchain_signature: Solana tx signature; ``None`` until batch anchored (~1-2 min)
        blockchain_confirmed_at: Block time of the Solana anchor; ``None`` until anchored
        blockchain_provider: "solana" or "mock"; ``None`` until anchored
        blockchain_catalog_url: Block explorer URL for the anchor tx; ``None`` until anchored
    """

    id: UUID
    system_id: str
    organization_id: UUID | None = None
    task_id: UUID
    proof_sketch: ProofSketch
    status: CommitStatus
    signature: dict[str, Any] | str | None = None
    cataloged_at: CanonicalDatetime | None = None
    cataloged_at_raw: str | None = None
    created_at: CanonicalDatetime

    # Flat blockchain anchor fields — null until the batch worker runs (~1-2 min after creation)
    blockchain_signature: str | None = None
    blockchain_confirmed_at: CanonicalDatetime | None = None
    blockchain_provider: str | None = None
    blockchain_catalog_url: str | None = None

    # Denormalized classification fields — extracted from proof_sketch at query time.
    # Null for legacy commits created before classification was required.
    classification_occupation: str | None = None
    classification_capabilities: list[str] | None = None
    classification_work_activities: list[str] | None = None
    classification_description: str | None = None

    @classmethod
    def from_api_response(cls, data: dict[str, Any]) -> "Commit":
        """
        Create Commit from API response.

        In v0.2.0+ the Exchange returns proof_sketch as an embedded JSON object
        (not a string), so no json.loads() is needed.

        The ``catalog``, ``catalog_error``, ``retry_count``, and ``last_retry_at``
        fields are no longer present in API responses and are silently ignored if
        sent by an old server version.
        """
        # proof_sketch is already a dict (embedded JSON object in response)
        proof_sketch_data = data["proof_sketch"]
        if isinstance(proof_sketch_data, str):
            # Defensive: handle if server returns string for any reason
            from atp.core.hashing import parse_json

            proof_sketch_data = parse_json(proof_sketch_data)

        return cls(
            id=UUID(data["id"]) if isinstance(data["id"], str) else data["id"],
            system_id=data["system_id"],
            organization_id=(
                UUID(data["organization_id"]) if data.get("organization_id") else None
            ),
            task_id=UUID(data["task_id"]) if isinstance(data["task_id"], str) else data["task_id"],
            proof_sketch=sketch_from_record(proof_sketch_data),
            status=CommitStatus(data["status"]),
            signature=data.get("signature"),
            cataloged_at=(
                parse_timestamp(data["cataloged_at"]) if data.get("cataloged_at") else None
            ),
            cataloged_at_raw=data.get("cataloged_at"),
            created_at=parse_timestamp(data["created_at"]),
            # Flat blockchain anchor fields (null until the batch worker anchors the commit)
            blockchain_signature=data.get("blockchain_signature"),
            blockchain_confirmed_at=(
                parse_timestamp(data["blockchain_confirmed_at"])
                if data.get("blockchain_confirmed_at")
                else None
            ),
            blockchain_provider=data.get("blockchain_provider"),
            blockchain_catalog_url=data.get("blockchain_catalog_url"),
            # Denormalized classification fields (present from Exchange v0.2.0+)
            classification_occupation=data.get("classification_occupation"),
            classification_capabilities=data.get("classification_capabilities"),
            classification_work_activities=data.get("classification_work_activities"),
            classification_description=data.get("classification_description"),
        )


class System(BaseModel):
    """
    System details from Exchange query.

    Attributes:
        system_id: System identifier hash
        type: System type ("agent", "construct", or "toolbox")
        name: System name
        capabilities: Declared capabilities (ATP v0.2.0)
        extensions: Protocol extensions (e.g., Sigstore credentials)
        created_at: Registration timestamp (``created_at``, or ``registered_at`` as the
            public record of ``GET /systems/{id}`` names it)
        url: Registered challenge endpoint, if any
        proof_ttl_seconds: Registered proof retention window, if declared
    """

    system_id: str
    type: str
    name: str
    capabilities: list[Capability] = Field(default_factory=list)
    extensions: dict[str, Any] = Field(default_factory=dict)
    created_at: CanonicalDatetime | None = None
    url: str | None = None
    proof_ttl_seconds: int | None = None

    @classmethod
    def from_api_response(cls, data: dict[str, Any]) -> "System":
        """Create System from API response."""
        system_id = data.get("system_id") or data.get("id")
        if not system_id:
            raise ValueError("Response missing system_id/id field")
        registered = data.get("created_at") or data.get("registered_at")

        return cls(
            system_id=system_id,
            type=data["type"],
            name=data["name"],
            capabilities=[Capability.model_validate(c) for c in data.get("capabilities", [])],
            extensions=data.get("extensions") or data.get("identity_ext") or {},
            created_at=parse_timestamp(registered) if registered else None,
            url=data.get("url"),
            proof_ttl_seconds=data.get("proof_ttl_seconds"),
        )


# ---------------------------------------------------------------------------
# Challenge-Response Models (agent-to-agent, full proof with content)
# ---------------------------------------------------------------------------


class ATPIdentity(BaseModel):
    """
    Legacy ATP system identity — kept for challenge-response challenger identification.

    In v0.2.0 the proof sketch uses system_uri (not ATPIdentity). This struct
    is still used in the challenge request to identify the challenging agent.
    """

    atp_exchange_url: str
    system_id: str
    system_type: str = "agent"
    system_name: str = ""
    extensions: dict[str, Any] = Field(default_factory=dict)


# Alias for backwards compatibility in challenge code
ATPSystemIdentity = ATPIdentity


class ProofStorage(BaseModel):
    """
    Local retention metadata of a full Proof (spec §5.1 ``storage``).

    ``expires_at`` governs retention; ``ttl_days`` is informational.
    """

    created_at: CanonicalDatetime
    ttl_days: int | None = None
    expires_at: CanonicalDatetime


class Proof(BaseModel):
    """
    Full Proof — the complete record of a Task execution (spec v0.2.1 §5.1).

    Kept locally by the executing system and returned, as is, as the result of an
    authorized ``atp.challenge`` (§12.2). Never sent to the Exchange, which
    receives only the Proof Sketch (``to_sketch()``).

    ``invocation`` and ``outcome`` are the records the system declares; the
    hashes in ``cryptography`` cover them exactly as recorded, every member
    included (§5.1). ``dependencies`` serialize with the closed §8.4 members.

    Attributes:
        atp_metadata: Identity, task_id, and classification
        invocation: Recorded invocation (``method``, ``trigger.source``, ``input``, …)
        outcome: Recorded outcome (``result``, ``status``, ``error``, …)
        dependencies: Declared dependencies
        cryptography: The hashes, ``classification_hash`` among them in a v0.3 Proof
        timestamp: When the task completed
        storage: Local retention window
    """

    atp_metadata: ATPMetadata
    invocation: dict[str, Any]
    outcome: dict[str, Any]
    dependencies: list[Dependency] = Field(default_factory=list)
    cryptography: Cryptography
    timestamp: CanonicalDatetime
    storage: ProofStorage

    @field_serializer("dependencies")
    def _dependencies(self, deps: list[Dependency]) -> list[dict[str, Any]]:
        return _serialize_proof_dependencies(deps)

    @property
    def task_id(self) -> str:
        return self.atp_metadata.task_id

    @property
    def expires_at(self) -> datetime:
        return self.storage.expires_at

    def to_sketch(self) -> ProofSketch:
        """Return the Proof Sketch committed to the Exchange (spec §5.2)."""
        return ProofSketch(
            atp_metadata=self.atp_metadata.model_copy(deep=True),
            dependencies=[d.model_copy(deep=True) for d in self.dependencies],
            cryptography=self.cryptography.model_copy(),
            timestamp=self.timestamp,
        )


# ---------------------------------------------------------------------------
# Assessment Models (spec v0.2 §9)
# ---------------------------------------------------------------------------


class AssessmentDimension(StrEnum):
    """The three independent trust assessment axes."""

    INTEGRITY = "integrity"
    QUALITY = "quality"
    COMPLIANCE = "compliance"


class IntegrityAssessment(StrEnum):
    """Terminal verdicts for the integrity dimension."""

    VERIFIED = "verified"
    COMPROMISED = "compromised"


class QualityAssessment(StrEnum):
    """Terminal verdicts for the quality dimension (third-party evaluators only)."""

    PASSED = "passed"
    FAILED = "failed"


class ComplianceAssessment(StrEnum):
    """Terminal verdicts for the compliance dimension (third-party auditors only)."""

    COMPLIANT = "compliant"
    NON_COMPLIANT = "non-compliant"


# Neutral (absent) states — never stored, returned only for UI rendering.
NEUTRAL_BY_DIMENSION: dict[AssessmentDimension, str] = {
    AssessmentDimension.INTEGRITY: "unverified",
    AssessmentDimension.QUALITY: "unevaluated",
    AssessmentDimension.COMPLIANCE: "unassessed",
}


class AssessmentRecord(BaseModel):
    """
    A single trust assessment record returned from the Exchange.

    Attributes:
        assessment_id: Unique assessment UUID
        assessor_system_id: System that submitted this assessment
        assessor_task_id: Optional: the assessor's own ATP task_id (future: required)
        assessed_system_id: System whose task was assessed
        assessed_task_id: The assessed task UUID
        dimension: Which trust axis (integrity / quality / compliance)
        assessment: The verdict (e.g. 'verified', 'passed', 'compliant')
        assessed_at: When the assessment was performed
        created_at: When the record was stored in the Exchange
        evidence_hash: Optional ``sha256:`` hash of the record the assessor examined
            (spec §9.3)
        assessor_signature: The assessor's ``{kid, alg, sig}`` over
            ``signed_request`` (spec §9.3); verify with ``ATPClient.verify_assessment``
        signed_request: The submitted request exactly as signed, returned verbatim
        recorded_at: When the Exchange received it (keys are judged at this time)
    """

    assessment_id: str
    assessor_system_id: str
    assessor_task_id: str | None = None
    assessed_system_id: str
    assessed_task_id: str
    dimension: AssessmentDimension
    assessment: str  # one of the per-dimension verdict strings
    assessed_at: CanonicalDatetime
    created_at: CanonicalDatetime
    evidence_hash: str | None = None
    assessor_signature: dict[str, str] | None = None
    signed_request: dict[str, Any] | None = None
    recorded_at: CanonicalDatetime | None = None

    @classmethod
    def from_api_response(cls, data: dict[str, Any]) -> "AssessmentRecord":
        """Create AssessmentRecord from raw API response dict."""
        signature = data.get("assessor_signature")
        signed = data.get("signed_request")
        recorded = data.get("recorded_at")
        created: str = data.get("created_at") or data["recorded_at"]
        return cls(
            assessment_id=data["assessment_id"],
            assessor_system_id=data["assessor_system_id"],
            assessor_task_id=data.get("assessor_task_id"),
            assessed_system_id=data["assessed_system_id"],
            assessed_task_id=str(data["assessed_task_id"]),
            dimension=AssessmentDimension(data["dimension"]),
            assessment=data["assessment"],
            assessed_at=parse_timestamp(data["assessed_at"]),
            created_at=parse_timestamp(created),
            evidence_hash=data.get("evidence_hash"),
            assessor_signature=signature if isinstance(signature, dict) else None,
            signed_request=signed if isinstance(signed, dict) else None,
            recorded_at=parse_timestamp(recorded) if recorded else None,
        )


class AssessmentsResponse(BaseModel):
    """
    Response from GET /api/v1/systems/:id/tasks/:task_id/assessments.

    Attributes:
        system_id: Assessed system identifier
        task_id: Assessed task identifier
        assessments: All assessment records for this task (may be empty)
    """

    system_id: str
    task_id: str
    assessments: list[AssessmentRecord] = Field(default_factory=list)

    @classmethod
    def from_api_response(cls, data: dict[str, Any]) -> "AssessmentsResponse":
        """Create AssessmentsResponse from raw API response dict."""
        return cls(
            system_id=data["system_id"],
            task_id=data["task_id"],
            assessments=[
                AssessmentRecord.from_api_response(a) for a in data.get("assessments", [])
            ],
        )


# ─── ATP Request Metadata (v0.2.0+) ────────────────────────────────────────


class ATPRequestMeta(BaseModel):
    """
    ATP metadata carried in every request from an ATP-compliant caller.

    Mirrors ``ATPMetadata`` in ProofSketch for protocol consistency:

      ProofSketch.atp_metadata → who committed this proof + task identity
      Request.atp_metadata     → who is making this request + which upstream
                                  proofs the recipient should challenge

    The ``dependencies`` field reuses the existing ``Dependency`` model —
    the same model that appears in ``ProofSketch.dependencies``.  In request
    context, ``Dependency.challenge_url`` is set so the recipient knows where
    to send the JSON-RPC challenge; ``system_uri`` is optional (the recipient
    learns it from the challenged proof).  In proof context, ``challenge_url``
    is ``None`` (it is not needed after the fact).

    Protocol usage::

        # Caller (Construct) builds request:
        {
          "report": "...",
          "atp_metadata": {
            "caller_task_id": "C-1",
            "dependencies": [
              { "task_id": "A-w-1", "challenge_url": "http://worker:8202" }
            ]
          }
        }

        # Recipient (@atp_agent pre-processing hook):
        #   1. Parses atp_metadata.dependencies from inbound request/message
        #   2. For each dep with challenge_url set: challenges + verifies proof
        #   3. Appends a Dependency with the integrity evaluation to self._atp_dependencies
        #   4. Calls execute()/ainvoke() — domain logic sees no ATP calls
    """

    # The caller's in-flight Task (version 4 UUID); REQUIRED on every request made
    # within a Task (spec v0.3 §7.2). ``build_request_context`` sets it.
    caller_task_id: str | None = None
    dependencies: list[Dependency] = []
