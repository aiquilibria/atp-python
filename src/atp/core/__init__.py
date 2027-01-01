"""
ATP Core Module — ATP spec v0.3 (v0.3.0, draft)

Framework-agnostic implementation of the Agent Trust Protocol.
"""

from atp.core.challenge import ChallengeHandler, ChallengePolicy, challenge_result
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.exceptions import (
    ATPAuthError,
    ATPChallengeError,
    ATPCommitError,
    ATPCredentialRequiredError,
    ATPError,
    ATPForeignExchangeError,
    ATPNetworkError,
    ATPNotFoundError,
    ATPQueryError,
    ATPRegistrationError,
    ATPVerificationError,
)
from atp.core.hashing import (
    JSONTextError,
    canonical_json,
    canonical_timestamp,
    compute_classification_hash,
    compute_data_hash,
    compute_dependencies_hash,
    compute_proof_hash,
    dependency_to_proof_entry,
    hash_with_prefix,
    parse_json,
    parse_timestamp,
    proof_hash_formula,
)
from atp.core.identity import (
    ExchangeResolver,
    KeyResolver,
    RegisteredKey,
    StaticResolver,
    did_from_system_uri,
)
from atp.core.keys import ML_DSA_65, ML_DSA_87, Signer, SigningKey, VerifyingKey
from atp.core.models import (
    ACCEPTED_ONTOLOGY_URIS,
    CAPABILITY_REGISTRY,
    DEFAULT_CLASSIFICATION,
    NEUTRAL_BY_DIMENSION,
    ONTOLOGY_URI,
    ONTOLOGY_URI_0_2_0,
    ONTOLOGY_URI_0_2_1,
    ONTOLOGY_URI_0_3_0,
    ONTOLOGY_URIS,
    ONTOLOGY_VERSION,
    SPEC_URI,
    SPEC_VERSION,
    TOOL_USE,
    TOOL_USE_CLASSIFICATION,
    UNCLASSIFIED,
    AssessmentDimension,
    AssessmentRecord,
    AssessmentsResponse,
    ATPIdentity,
    ATPMetadata,
    ATPSystemIdentity,
    Capability,
    Commit,
    CommitResponse,
    CommitStatus,
    ComplianceAssessment,
    Cryptography,
    Dependency,
    DependencyEvaluation,
    IntegrityAssessment,
    Ontology,
    Proof,
    ProofSketch,
    ProofStorage,
    QualityAssessment,
    System,
    SystemRegistration,
    check_classification,
    classification_of,
    ontology_for,
)
from atp.core.proof import (
    TRIGGER_SOURCES,
    build_error_outcome,
    build_invocation,
    build_outcome,
    build_proof,
    build_request_context,
    build_response_context,
    is_valid_task_id,
    new_task_id,
)
from atp.core.signed_requests import (
    DelegationChainError,
    RequestVerifier,
    SignedEnvelopes,
    SignedRequestError,
    VerifiedRequest,
    challenge_invocation,
    delegate,
    invoke,
    verify_chain,
)
from atp.core.silence import Silence
from atp.core.storage import InMemoryProofStore, ProofStore, SQLiteProofStore
from atp.core.transport import TransportSecurityError, pq_ssl_context
from atp.core.ucan import Delegation, Invocation, decode_token
from atp.core.utils import ATPResponseWrapper, ATPTaskContext, atp_response, atp_task
from atp.core.verification import check_sketch, verify_outcome, verify_proof

__all__ = [
    # Client
    "ATPClient",
    # Challenge (target side)
    "ChallengeHandler",
    "ChallengePolicy",
    # Silence on a Challenge (challenger side, §12.2)
    "Silence",
    "challenge_result",
    # Config
    "ATPConfig",
    # Exceptions
    "ATPError",
    "ATPAuthError",
    "ATPChallengeError",
    "ATPNotFoundError",
    "ATPCommitError",
    "ATPCredentialRequiredError",
    "ATPForeignExchangeError",
    "ATPNetworkError",
    "ATPQueryError",
    "ATPRegistrationError",
    "ATPVerificationError",
    # Protocol versions
    "SPEC_VERSION",
    "SPEC_URI",
    "ONTOLOGY_VERSION",
    "ONTOLOGY_URI",
    "UNCLASSIFIED",
    "TOOL_USE",
    "ONTOLOGY_URI_0_2_0",
    "ONTOLOGY_URI_0_2_1",
    "ONTOLOGY_URI_0_3_0",
    "ONTOLOGY_URIS",
    "ACCEPTED_ONTOLOGY_URIS",
    "CAPABILITY_REGISTRY",
    # Hashing
    "canonical_json",
    "canonical_timestamp",
    "compute_data_hash",
    "compute_dependencies_hash",
    "compute_proof_hash",
    "dependency_to_proof_entry",
    "hash_with_prefix",
    "compute_classification_hash",
    "proof_hash_formula",
    "parse_json",
    "parse_timestamp",
    "JSONTextError",
    # Models — proof sketch (committed to Exchange)
    "ATPMetadata",
    "Capability",
    "Cryptography",
    "DEFAULT_CLASSIFICATION",
    "TOOL_USE_CLASSIFICATION",
    "check_classification",
    "classification_of",
    "ontology_for",
    "Dependency",
    "DependencyEvaluation",
    "Ontology",
    "ProofSketch",
    # Models — full proof (stored locally for challenge-response)
    "ATPIdentity",
    "ATPSystemIdentity",
    "Proof",
    "ProofStorage",
    # Models — assessments
    "AssessmentDimension",
    "AssessmentRecord",
    "AssessmentsResponse",
    "ComplianceAssessment",
    "IntegrityAssessment",
    "NEUTRAL_BY_DIMENSION",
    "QualityAssessment",
    # Models — exchange API
    "Commit",
    "CommitResponse",
    "CommitStatus",
    "System",
    "SystemRegistration",
    # Storage
    "ProofStore",
    "InMemoryProofStore",
    "SQLiteProofStore",
    # Proof content
    "TRIGGER_SOURCES",
    "build_error_outcome",
    "build_invocation",
    "build_outcome",
    "build_proof",
    "build_request_context",
    "build_response_context",
    # Verification
    "verify_outcome",
    "verify_proof",
    "check_sketch",
    "is_valid_task_id",
    "new_task_id",
    # Keys and identity (v0.3 §4.6, §13.3)
    "ML_DSA_65",
    "ML_DSA_87",
    "Signer",
    "SigningKey",
    "VerifyingKey",
    "RegisteredKey",
    "KeyResolver",
    "ExchangeResolver",
    "StaticResolver",
    "did_from_system_uri",
    # Delegation and signed requests (v0.3 §7.5, §7.6, §9.4)
    "Delegation",
    "Invocation",
    "decode_token",
    "delegate",
    "invoke",
    "challenge_invocation",
    "verify_chain",
    "RequestVerifier",
    "SignedEnvelopes",
    "SignedRequestError",
    "DelegationChainError",
    "VerifiedRequest",
    # Transport (v0.3 §7.7)
    "pq_ssl_context",
    "TransportSecurityError",
    # Utilities
    "atp_task",
    "atp_response",
    "ATPTaskContext",
    "ATPResponseWrapper",
]
