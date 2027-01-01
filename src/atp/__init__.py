"""
Agent Trust Protocol (ATP) Python SDK

Framework-agnostic core implementing ATP spec v0.3 (v0.3.0, draft), with the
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
    Proof,
    ProofSketch,
    ProofStore,
    RequestVerifier,
    SigningKey,
    SQLiteProofStore,
    System,
    SystemRegistration,
    atp_response,
    atp_task,
    build_invocation,
    build_outcome,
    build_proof,
    canonical_json,
    canonical_timestamp,
    compute_data_hash,
    compute_proof_hash,
    hash_with_prefix,
    new_task_id,
)
from atp.core.models import SPEC_VERSION

__version__ = "0.3.0.dev0"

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
    "ATPMetadata",
    "Commit",
    "CommitResponse",
    "CommitStatus",
    "Cryptography",
    "Dependency",
    "Proof",
    "ProofSketch",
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
    "build_proof",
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
    # Keys and signed requests (v0.3)
    "SigningKey",
    "RequestVerifier",
    # Adapter Base
    "FrameworkAdapter",
    "MinimalAdapter",
]
