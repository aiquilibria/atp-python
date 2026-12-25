"""Test helpers: build full Proofs (spec v0.2.1 §5.1) without the task-id checks of build_proof."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

from atp.core.hashing import (
    compute_classification_hash,
    compute_dependencies_hash,
    hash_with_prefix,
)
from atp.core.identity import RegisteredKey
from atp.core.keys import SigningKey
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    ATPMetadata,
    Cryptography,
    Dependency,
    Proof,
    ProofSketch,
    ProofStorage,
)
from atp.core.proof import build_invocation, build_outcome
from atp.core.signed_requests import SignedEnvelopes, challenge_invocation, with_jsonrpc_params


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
        atp_metadata=ATPMetadata(
            system_uri=system_uri,
            system_type="agent",
            task_id=task_id,
            classification=DEFAULT_CLASSIFICATION,
            context={},
        ),
        invocation=invocation,
        outcome=outcome,
        dependencies=deps,
        cryptography=Cryptography(
            invocation_hash=hash_with_prefix(invocation),
            outcome_hash=hash_with_prefix(outcome),
            dependencies_hash=compute_dependencies_hash(deps),
            classification_hash=compute_classification_hash(DEFAULT_CLASSIFICATION),
            context_hash=hash_with_prefix({}),
        ),
        timestamp=now,
        storage=ProofStorage(
            created_at=now,
            ttl_days=max(int(expires_in.total_seconds()) // 86400, 0),
            expires_at=now + expires_in,
        ),
    )


def sketch_of(proof: dict, **hash_overrides) -> ProofSketch:
    """The Proof Sketch committed for a Proof given as raw JSON, as the Exchange serves it."""
    return ProofSketch.model_validate(
        {
            "atp_metadata": proof["atp_metadata"],
            "dependencies": proof["dependencies"],
            "cryptography": {**proof["cryptography"], **hash_overrides},
            "timestamp": proof["timestamp"],
        }
    )


# ---------------------------------------------------------------------------
# Signed Challenges (spec v0.3 §7.5, §10, §12.2)
# ---------------------------------------------------------------------------

EXCHANGE = "https://exchange.example.com"
CHALLENGER_ID = "c9d8e7"
CHALLENGER_DID = "did:web:exchange.example.com:systems:c9d8e7"
CHALLENGER_KEY = SigningKey(bytes([42]) * 32)


def as_challenge_target(client, system_id: str = "a1b2b3"):
    """Make ``client`` a registered target that resolves the challenger's key history."""
    client._registered_systems = {"target": system_id}
    client._system_uris = {system_id: f"{EXCHANGE}/systems/{system_id}"}
    client.get_key_history = AsyncMock(
        return_value=[RegisteredKey("k1", CHALLENGER_KEY.public_key)]
    )
    return client


def signed_challenge(
    task_id: str,
    *,
    target: str = "a1b2b3",
    key: SigningKey = CHALLENGER_KEY,
    iss: str = CHALLENGER_DID,
    signed_task_id: str | None = None,
    now: int | None = None,
    challenger: dict | None = None,
    request_id=1,
) -> dict:
    """A signed ``atp.challenge`` JSON-RPC request for ``task_id``."""
    invocation = challenge_invocation(
        key,
        iss=iss,
        target=f"did:web:exchange.example.com:systems:{target}",
        task_id=signed_task_id or task_id,
        now=now,
    )
    params: dict = {"task_id": task_id}
    if challenger is not None:
        params["challenger"] = challenger
    return {
        "jsonrpc": "2.0",
        "method": "atp.challenge",
        "params": with_jsonrpc_params(params, SignedEnvelopes.of(invocation)),
        "id": request_id,
    }
