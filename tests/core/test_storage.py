"""
Tests for ATP storage layer — full Proofs (spec v0.2.1 §5.1)
"""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio

from atp.core.config import ATPConfig
from atp.core.exceptions import ATPProofExpiredError
from atp.core.models import Dependency
from atp.core.storage import InMemoryProofStore
from tests.core._factory import make_proof


@pytest.fixture
def config():
    return ATPConfig(api_key="test-key", exchange_url="http://localhost:8080", proof_ttl_seconds=60)


@pytest_asyncio.fixture
async def proof_store(config):
    store = InMemoryProofStore(config)
    yield store
    await store.stop()


@pytest.mark.asyncio
async def test_save_and_get_proof(proof_store):
    proof = make_proof()
    await proof_store.save(proof)
    retrieved = await proof_store.get(proof.task_id)
    assert retrieved is not None
    assert retrieved.task_id == proof.task_id
    assert retrieved.invocation["input"]["query"] == "What is 2+2?"
    assert retrieved.outcome["result"]["response"] == "4"


@pytest.mark.asyncio
async def test_get_nonexistent_proof(proof_store):
    assert await proof_store.get("nonexistent-task-id") is None
    assert await proof_store.expired_at("nonexistent-task-id") is None


@pytest.mark.asyncio
async def test_delete_proof(proof_store):
    proof = make_proof()
    await proof_store.save(proof)
    assert await proof_store.get(proof.task_id) is not None
    await proof_store.delete(proof.task_id)
    assert await proof_store.get(proof.task_id) is None
    # An explicit delete is not an expiry: no tombstone.
    assert await proof_store.expired_at(proof.task_id) is None


@pytest.mark.asyncio
async def test_list_proofs(proof_store):
    for i in range(3):
        await proof_store.save(make_proof(task_id=f"task-{i}"))
    assert set(await proof_store.list()) == {"task-0", "task-1", "task-2"}


@pytest.mark.asyncio
async def test_expired_proof_not_returned_and_tombstoned(proof_store):
    expired = make_proof(expires_in=timedelta(seconds=-60))
    proof_store.proofs[expired.task_id] = expired
    with pytest.raises(ATPProofExpiredError):
        await proof_store.get(expired.task_id)
    # Deleted, but remembered as expired (spec §12.2: -32002, not -32001).
    assert expired.task_id not in await proof_store.list()
    assert await proof_store.expired_at(expired.task_id) == expired.expires_at
    assert await proof_store.get(expired.task_id) is None


@pytest.mark.asyncio
async def test_saving_again_clears_tombstone(proof_store):
    expired = make_proof(expires_in=timedelta(seconds=-60))
    proof_store.proofs[expired.task_id] = expired
    with pytest.raises(ATPProofExpiredError):
        await proof_store.get(expired.task_id)
    await proof_store.save(make_proof(task_id=expired.task_id))
    assert await proof_store.expired_at(expired.task_id) is None


@pytest.mark.asyncio
async def test_garbage_collection(proof_store):
    proof_store.proofs["valid"] = make_proof(task_id="valid")
    proof_store.proofs["expired"] = make_proof(task_id="expired", expires_in=timedelta(seconds=-60))
    assert await proof_store.get("valid") is not None
    with pytest.raises(ATPProofExpiredError):
        await proof_store.get("expired")


@pytest.mark.asyncio
async def test_proof_with_dependencies(proof_store):
    dep = Dependency(system_uri="http://localhost:8080/systems/dep-system", task_id="dep-task")
    proof = make_proof(dependencies=[dep])
    await proof_store.save(proof)
    retrieved = await proof_store.get(proof.task_id)
    assert retrieved is not None
    assert len(retrieved.dependencies) == 1
    assert retrieved.dependencies[0].task_id == "dep-task"
    assert retrieved.dependencies[0].system_uri == "http://localhost:8080/systems/dep-system"


@pytest.mark.asyncio
async def test_concurrent_access(proof_store):
    await asyncio.gather(*(proof_store.save(make_proof(task_id=f"task-{i}")) for i in range(10)))
    assert len(await proof_store.list()) == 10


@pytest.mark.asyncio
async def test_ttl_configuration():
    config = ATPConfig(api_key="test-key", exchange_url="http://localhost:8080", proof_ttl_seconds=3600)
    store = InMemoryProofStore(config)
    now = datetime.now(UTC)
    proof = make_proof(expires_in=timedelta(seconds=3600), now=now)
    await store.save(proof)
    retrieved = await store.get(proof.task_id)
    assert retrieved is not None
    assert 3595 < (retrieved.expires_at - now).total_seconds() < 3605


@pytest.mark.asyncio
async def test_proof_overwrite(proof_store):
    await proof_store.save(make_proof(task_id="t", response="first"))
    await proof_store.save(make_proof(task_id="t", response="second"))
    retrieved = await proof_store.get("t")
    assert retrieved is not None
    assert retrieved.outcome["result"]["response"] == "second"
