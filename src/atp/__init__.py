"""
Agent Trust Protocol (ATP) Python SDK

Framework-agnostic core implementing ATP spec v0.2 (v0.2.1), with the
``FrameworkAdapter`` extension point for framework integrations.
"""

# ---------------------------------------------------------------------------
# Core — always available
# ---------------------------------------------------------------------------
from atp.adapters import FrameworkAdapter, MinimalAdapter
from atp.core import (
    DEFAULT_CLASSIFICATION,
    ATPAuthError,
    ATPClient,
    ATPCommitError,
    ATPConfig,
    ATPError,
    ATPMetadata,
    ATPNetworkError,
    ATPQueryError,
    ATPRegistrationError,
    ATPResponseWrapper,
    ATPTaskContext,
    ATPTrustLevel,
    ATPVerificationError,
    Capability,
    ChallengeHandler,
    Commit,
    CommitResponse,
    CommitStatus,
    Cryptography,
    Dependency,
    InMemoryProofStore,
    Ontology,
    ProofData,
    ProofDataTask,
    ProofSketch,
    ProofStore,
    SQLiteProofStore,
    StoredProof,
    System,
    SystemRegistration,
    atp_response,
    atp_task,
    build_invocation,
    build_outcome,
    canonical_json,
    canonical_timestamp,
    compute_data_hash,
    compute_proof_hash,
    hash_with_prefix,
    new_task_id,
)
from atp.core.models import SPEC_VERSION

__version__ = "0.2.1"

__all__ = [
    # Core Client
    "ATPClient",
    # Config
    "ATPConfig",
    # Exceptions
    "ATPError",
    "ATPAuthError",
    "ATPCommitError",
    "ATPNetworkError",
    "ATPQueryError",
    "ATPRegistrationError",
    "ATPVerificationError",
    # Models — classification
    "Capability",
    "DEFAULT_CLASSIFICATION",
    "Ontology",
    # Models
    "ATPTrustLevel",
    "ATPMetadata",
    "Commit",
    "CommitResponse",
    "CommitStatus",
    "Cryptography",
    "Dependency",
    "ProofData",
    "ProofDataTask",
    "ProofSketch",
    "StoredProof",
    "System",
    "SystemRegistration",
    # Storage
    "ProofStore",
    "InMemoryProofStore",
    "SQLiteProofStore",
    # Protocol
    "SPEC_VERSION",
    # Proof content
    "build_invocation",
    "build_outcome",
    "new_task_id",
    # Hashing
    "canonical_json",
    "canonical_timestamp",
    "compute_data_hash",
    "hash_with_prefix",
    "compute_proof_hash",
    # Utilities
    "atp_task",
    "atp_response",
    "ATPTaskContext",
    "ATPResponseWrapper",
    # Challenge (target side)
    "ChallengeHandler",
    # Adapter Base
    "FrameworkAdapter",
    "MinimalAdapter",
]
