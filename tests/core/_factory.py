"""Test helpers: build full Proofs (spec v0.2.1 §5.1) without the task-id checks of build_proof."""

from datetime import UTC, datetime, timedelta

from atp.core.hashing import compute_dependencies_hash, hash_with_prefix
from atp.core.models import ATPMetadata, Cryptography, Dependency, Proof, ProofStorage
from atp.core.proof import build_invocation, build_outcome


def make_proof(
    task_id: str = "task-123",
    query: str = "What is 2+2?",
    response: str = "4",
    system_uri: str = "http://localhost:8080/systems/test-system-123",
    expires_in: timedelta = timedelta(seconds=60),
    dependencies: list[Dependency] | None = None,
    now: datetime | None = None,
) -> Proof:
    now = now or datetime.now(UTC)
    invocation = build_invocation(query)
    outcome = build_outcome(response)
    deps = dependencies or []
    return Proof(
        atp_metadata=ATPMetadata(system_uri=system_uri, system_type="agent", task_id=task_id),
        invocation=invocation,
        outcome=outcome,
        dependencies=deps,
        cryptography=Cryptography(
            invocation_hash=hash_with_prefix(invocation),
            outcome_hash=hash_with_prefix(outcome),
            dependencies_hash=compute_dependencies_hash(deps),
        ),
        timestamp=now,
        storage=ProofStorage(
            created_at=now,
            ttl_days=max(int(expires_in.total_seconds()) // 86400, 0),
            expires_at=now + expires_in,
        ),
    )
