"""
Tests for SQLiteProofStore — full Proofs (spec v0.2.1 §5.1)

Mirrors test_storage.py but targets the persistent SQLite backend, and adds
tests only the SQLite store can satisfy (persistence, tombstones across
instances, reading records written by SDK 0.2.0).
"""

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta

import aiosqlite
import pytest
import pytest_asyncio

from atp.core.config import ATPConfig
from atp.core.exceptions import ATPProofExpiredError
from atp.core.models import Dependency
from atp.core.storage import SQLiteProofStore
from tests.core._factory import make_proof


@pytest.fixture
def config():
    return ATPConfig(api_key="test-key", exchange_url="http://localhost:8080", proof_ttl_seconds=60)


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test_proofs.db")


@pytest_asyncio.fixture
async def proof_store(config, db_path):
    store = SQLiteProofStore(config, db_path=db_path)
    yield store
    await store.stop()


# ---------------------------------------------------------------------------
# Core interface tests (mirror test_storage.py)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_save_and_get_proof(proof_store):
    proof = make_proof()
    await proof_store.save(proof)
    retrieved = await proof_store.get(proof.task_id)
    assert retrieved is not None
    assert retrieved.model_dump(mode="json") == proof.model_dump(mode="json")


@pytest.mark.asyncio
async def test_get_nonexistent_proof(proof_store):
    assert await proof_store.get("nonexistent-task-id") is None
    assert await proof_store.expired_at("nonexistent-task-id") is None


@pytest.mark.asyncio
async def test_delete_proof(proof_store):
    proof = make_proof()
    await proof_store.save(proof)
    await proof_store.delete(proof.task_id)
    assert await proof_store.get(proof.task_id) is None
    assert await proof_store.expired_at(proof.task_id) is None


@pytest.mark.asyncio
async def test_list_proofs(proof_store):
    for i in range(3):
        await proof_store.save(make_proof(task_id=f"task-{i}"))
    assert set(await proof_store.list()) == {"task-0", "task-1", "task-2"}


@pytest.mark.asyncio
async def test_expired_proof_not_returned_and_tombstoned(proof_store):
    expired = make_proof(expires_in=timedelta(seconds=-60))
    await proof_store.save(expired)
    with pytest.raises(ATPProofExpiredError):
        await proof_store.get(expired.task_id)
    assert await proof_store.get(expired.task_id) is None
    assert await proof_store.expired_at(expired.task_id) == expired.expires_at


@pytest.mark.asyncio
async def test_gc_loop_tombstones_expired_rows(config, db_path):
    gc_config = ATPConfig(
        api_key="k", exchange_url="http://localhost:8080", proof_cleanup_interval=1
    )
    store = SQLiteProofStore(gc_config, db_path=db_path)
    try:
        expired = make_proof(task_id="gone", expires_in=timedelta(seconds=-60))
        await store.save(expired)
        await store.save(make_proof(task_id="live"))
        store._gc_task.cancel()  # replace the long-sleep loop with one quick pass
        store.config.proof_cleanup_interval = 0
        store._gc_task = asyncio.create_task(store._gc_loop())
        await asyncio.sleep(0.2)
        assert await store.expired_at("gone") == expired.expires_at
        assert await store.get("live") is not None
    finally:
        await store.stop()


@pytest.mark.asyncio
async def test_proof_with_dependencies(proof_store):
    dep = Dependency(system_uri="http://localhost:8080/systems/dep-system", task_id="dep-task")
    proof = make_proof(dependencies=[dep])
    await proof_store.save(proof)
    retrieved = await proof_store.get(proof.task_id)
    assert retrieved is not None
    assert retrieved.dependencies[0].task_id == "dep-task"


@pytest.mark.asyncio
async def test_concurrent_access(proof_store):
    await asyncio.gather(*(proof_store.save(make_proof(task_id=f"task-{i}")) for i in range(10)))
    assert len(await proof_store.list()) == 10


@pytest.mark.asyncio
async def test_proof_overwrite(proof_store):
    await proof_store.save(make_proof(task_id="t", response="first"))
    await proof_store.save(make_proof(task_id="t", response="second"))
    retrieved = await proof_store.get("t")
    assert retrieved is not None
    assert retrieved.outcome["result"]["response"] == "second"


# ---------------------------------------------------------------------------
# SQLite-specific tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_persistence_across_instances(config, tmp_path):
    db_path = str(tmp_path / "persist.db")
    store1 = SQLiteProofStore(config, db_path=db_path)
    await store1.save(
        make_proof(task_id="persist", response="hello", expires_in=timedelta(hours=1))
    )
    await store1.stop()

    store2 = SQLiteProofStore(config, db_path=db_path)
    retrieved = await store2.get("persist")
    await store2.stop()
    assert retrieved is not None
    assert retrieved.outcome["result"]["response"] == "hello"


@pytest.mark.asyncio
async def test_list_excludes_expired_rows(proof_store):
    await proof_store.save(make_proof(task_id="live", expires_in=timedelta(seconds=300)))
    await proof_store.save(make_proof(task_id="stale", expires_in=timedelta(seconds=-60)))
    ids = await proof_store.list()
    assert "live" in ids
    assert "stale" not in ids


@pytest.mark.asyncio
async def test_db_directory_created_automatically(config, tmp_path):
    store = SQLiteProofStore(config, db_path=str(tmp_path / "deep" / "nested" / "proofs.db"))
    try:
        await store.save(make_proof(task_id="dir-test"))
        assert await store.get("dir-test") is not None
    finally:
        await store.stop()


def _sdk_0_2_0_hash(data) -> str:
    """The canonicalization SDK 0.2.0 used (sorted keys, compact, ASCII-escaped)."""
    text = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _legacy_record(now: datetime, expires: datetime) -> dict:
    inv = {"method": "query", "trigger": {"type": "user_message"}, "input": {"query": "q"}}
    out = {"response": {"text": "a"}, "status": "success", "actions": [], "error": None}
    return {
        "proof_data": {
            "task": {
                "system_uri": "https://exchange.example.com/systems/old",
                "system_type": "agent",
                "task_id": LEGACY_TASK,
                "invocation": inv,
                "invocation_hash": _sdk_0_2_0_hash(inv),
                "outcome": out,
                "outcome_hash": _sdk_0_2_0_hash(out),
                "timestamp": now.isoformat(),
                "trust_level": "Unverified",
            },
            "dependencies": [LEGACY_DEP],
        },
        "created_at": now.isoformat(),
        "expires_at": expires.isoformat(),
    }


LEGACY_TASK = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
LEGACY_DEP = {
    "system_uri": "https://exchange.example.com/systems/lab",
    "task_id": "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44",
    "evaluations": [
        {
            "evaluation_type": "integrity",
            "evaluation_result": "verified",
            "evaluated_at": "2026-02-07T10:30:01.234Z",
        }
    ],
}


async def _insert_raw(db_path: str, task_id: str, record: dict, expires: datetime) -> None:
    async with aiosqlite.connect(db_path) as conn:
        await conn.execute(
            "INSERT INTO atp_proofs (task_id, proof_json, expires_at) VALUES (?, ?, ?)",
            (task_id, json.dumps(record), expires.isoformat()),
        )
        await conn.commit()


@pytest.mark.asyncio
async def test_sdk_0_2_0_record_is_returned_as_recorded(proof_store, db_path):
    """Only the container is mapped to §5.1; recorded objects and hashes pass through."""
    await proof_store.list()  # create the schema
    now = datetime.now(UTC)
    expires = now + timedelta(hours=1)
    legacy = _legacy_record(now, expires)
    await _insert_raw(db_path, LEGACY_TASK, legacy, expires)

    record = await proof_store.get_record(LEGACY_TASK)
    task = legacy["proof_data"]["task"]
    assert record["invocation"] == task["invocation"]
    assert record["outcome"] == task["outcome"]
    assert record["dependencies"] == [LEGACY_DEP]
    # Recorded hash values only: nothing recomputed, nothing added.
    assert record["cryptography"] == {
        "invocation_hash": task["invocation_hash"],
        "outcome_hash": task["outcome_hash"],
    }
    assert "classification" not in record["atp_metadata"]
    assert record["timestamp"] == task["timestamp"]
    assert record["storage"] == {
        "created_at": legacy["created_at"],
        "expires_at": legacy["expires_at"],
    }

    # The parsed view loads too.
    proof = await proof_store.get(LEGACY_TASK)
    assert proof is not None and proof.cryptography.dependencies_hash is None


@pytest.mark.asyncio
async def test_sdk_0_2_0_record_verifies_against_its_original_hashes(config, proof_store, db_path):
    """A Challenge for a legacy record passes §9.2 against the sketch SDK 0.2.0 committed."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from atp.core import ATPClient, ChallengeHandler
    from atp.core.models import ProofSketch, System

    await proof_store.list()
    now = datetime.now(UTC)
    expires = now + timedelta(hours=1)
    legacy = _legacy_record(now, expires)
    await _insert_raw(db_path, LEGACY_TASK, legacy, expires)
    task = legacy["proof_data"]["task"]

    # The sketch SDK 0.2.0 committed, with its own canonicalization.
    sketch = ProofSketch.model_validate(
        {
            "atp_metadata": {
                "spec_version": "0.2.0",
                "system_uri": task["system_uri"],
                "system_type": "agent",
                "task_id": LEGACY_TASK,
            },
            "dependencies": [LEGACY_DEP],
            "cryptography": {
                "invocation_hash": task["invocation_hash"],
                "outcome_hash": task["outcome_hash"],
                "dependencies_hash": _sdk_0_2_0_hash([LEGACY_DEP]),
            },
            "timestamp": task["timestamp"],
        }
    )

    target = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    target.get_system = AsyncMock(
        return_value=System(system_id="c9", type="agent", name="c", created_at=now)
    )
    response = await ChallengeHandler(proof_store, target).handle(
        {
            "jsonrpc": "2.0",
            "method": "atp.challenge",
            "params": {
                "task_id": LEGACY_TASK,
                "challenger": {
                    "system_id": "c9",
                    "atp_exchange_url": "https://exchange.example.com",
                },
            },
            "id": 1,
        }
    )
    received = json.loads(json.dumps(response["result"]))  # over the wire

    challenger = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    challenger.get_commit_by_system_and_task = AsyncMock(
        return_value=SimpleNamespace(proof_sketch=sketch, status=SimpleNamespace(value="confirmed"))
    )
    verified, message, definite = await challenger._verify_raw(received)
    assert verified, message
    assert definite
