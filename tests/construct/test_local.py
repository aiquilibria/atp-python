"""Local backend of the Construct runtime: conditional writes, retention, nonce claims,
the proof store, secrets, and the scheduler."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from atp.construct.local import (
    EnvSecrets,
    FileObjectStore,
    LocalScheduler,
    SQLiteKeyValueStore,
    StaticSecrets,
)
from atp.construct.ports import ConditionFailedError
from atp.construct.stores import KVReplayCache, ObjectProofStore
from atp.core.exceptions import ATPProofExpiredError, ATPStorageError
from atp.core.proof import build_invocation, build_outcome, build_proof, new_task_id
from atp.core.signed_requests import InvalidSignedRequestError


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize("where", ["memory", "file"])
def test_kv_conditional_writes(tmp_path, where):
    clock = Clock()
    kv = SQLiteKeyValueStore(":memory:" if where == "memory" else tmp_path / "kv.db", clock=clock)
    assert kv.get("a") is None
    assert kv.put("a", {"n": 1}, expect=None) == 1
    with pytest.raises(ConditionFailedError):
        kv.put("a", {"n": 2}, expect=None)  # create-only
    assert kv.put("a", {"n": 2}, expect=1) == 2
    with pytest.raises(ConditionFailedError):
        kv.put("a", {"n": 3}, expect=1)  # stale version
    with pytest.raises(ConditionFailedError):
        kv.put("missing", {}, expect=1)
    item = kv.get("a")
    assert item is not None and item.value == {"n": 2} and item.version == 2


def test_kv_expiry(tmp_path):
    clock = Clock()
    kv = SQLiteKeyValueStore(tmp_path / "kv.db", clock=clock)
    kv.put("n", {"x": 1}, expect=None, expires_at=clock.now + 10)
    with pytest.raises(ConditionFailedError):
        kv.put("n", {"x": 2}, expect=None)
    clock.now += 11
    assert kv.get("n") is None  # expired items read as absent
    assert kv.put("n", {"x": 3}, expect=None) == 2  # and can be created again


def test_kv_is_shared_between_connections(tmp_path):
    first = SQLiteKeyValueStore(tmp_path / "kv.db")
    second = SQLiteKeyValueStore(tmp_path / "kv.db")
    first.put("k", {"v": 1}, expect=None)
    with pytest.raises(ConditionFailedError):
        second.put("k", {"v": 2}, expect=None)
    assert second.put("k", {"v": 2}, expect=1) == 2
    assert first.get("k").value == {"v": 2}


def test_file_object_store_is_create_only_and_retained(tmp_path):
    clock = Clock()
    store = FileObjectStore(tmp_path / "objects", clock=clock)
    until = datetime.fromtimestamp(clock.now + 100, tz=UTC)
    store.put("proofs/a.json", b"one", retain_until=until)
    assert store.get("proofs/a.json") == b"one"
    assert store.get("proofs/b.json") is None
    with pytest.raises(ConditionFailedError):
        store.put("proofs/a.json", b"two", retain_until=until)
    with pytest.raises(PermissionError):
        store.delete("proofs/a.json")
    assert store.retain_until("proofs/a.json") == until
    # Kept longer (spec v0.3 §5.1), never shorter; the bytes stay.
    store.extend_retention("proofs/a.json", until + timedelta(seconds=100))
    store.extend_retention("proofs/a.json", until - timedelta(seconds=50))
    assert store.retain_until("proofs/a.json") == until + timedelta(seconds=100)
    clock.now += 101
    with pytest.raises(PermissionError):
        store.delete("proofs/a.json")
    assert store.get("proofs/a.json") == b"one"
    clock.now += 100
    store.delete("proofs/a.json")
    assert store.get("proofs/a.json") is None
    with pytest.raises(ValueError):
        store.get("../escape")


def test_replay_cache_claims_each_nonce_once():
    clock = Clock()
    cache = KVReplayCache(SQLiteKeyValueStore(clock=clock))
    did = "did:web:exchange.test:systems:a1"
    assert not cache.seen(did, b"n1", clock.now)
    cache.record(did + "#k1", b"n1", clock.now + 60, clock.now)
    assert cache.seen(did, b"n1", clock.now)
    with pytest.raises(InvalidSignedRequestError):
        cache.record(did, b"n1", clock.now + 60, clock.now)  # a concurrent claim loses
    clock.now += 61
    assert not cache.seen(did, b"n1", clock.now)


async def test_object_proof_store_returns_the_record_as_stored(tmp_path):
    store = ObjectProofStore(FileObjectStore(tmp_path))
    task_id = new_task_id()
    proof = build_proof(
        system_uri="https://exchange.test/systems/c0ffee",
        task_id=task_id,
        invocation=build_invocation("q"),
        outcome=build_outcome("r"),
        ttl_seconds=60,
        system_type="construct",
    )
    await store.save(proof)
    assert await store.get_record(task_id) == json.loads(proof.model_dump_json())
    assert (await store.get(task_id)).cryptography == proof.cryptography
    assert await store.get_record(new_task_id()) is None
    with pytest.raises(ATPStorageError):
        await store.save(proof)
    with pytest.raises(ATPStorageError):
        await store.delete(task_id)

    old = build_proof(
        system_uri="https://exchange.test/systems/c0ffee",
        task_id=new_task_id(),
        invocation=build_invocation("q"),
        outcome=build_outcome("r"),
        ttl_seconds=60,
        timestamp=datetime.now(UTC) - timedelta(hours=1),
    )
    await store.save(old)
    with pytest.raises(ATPProofExpiredError):
        await store.get_record(old.task_id)


def test_secrets(monkeypatch):
    assert StaticSecrets({"crm": "t"}).get("crm") == "t"
    monkeypatch.setenv("ATP_SECRET_CRM_API", "token")
    assert EnvSecrets().get("crm-api") == "token"
    with pytest.raises(KeyError):
        EnvSecrets().get("absent")


async def test_local_scheduler_fires_due_events():
    clock = Clock()
    fired = []

    async def callback(event):
        fired.append(event["n"])

    scheduler = LocalScheduler(auto=False, clock=clock)
    scheduler.bind(callback)
    scheduler.schedule("a", datetime.fromtimestamp(clock.now + 10, tz=UTC), {"n": 1})
    scheduler.schedule("b", datetime.fromtimestamp(clock.now + 5, tz=UTC), {"n": 2})
    scheduler.schedule("c", datetime.fromtimestamp(clock.now + 1, tz=UTC), {"n": 3})
    scheduler.cancel("c")
    assert await scheduler.run_due() == 0
    clock.now += 20
    assert await scheduler.run_due() == 2
    assert fired == [2, 1]


async def test_local_scheduler_auto_mode():
    fired = []

    async def callback(event):
        fired.append(event)

    scheduler = LocalScheduler()
    scheduler.bind(callback)
    scheduler.schedule("now", datetime.now(UTC), {"n": 1})
    import asyncio

    await asyncio.sleep(0.05)
    await scheduler.drain()
    assert fired == [{"n": 1}]


async def test_a_scheduler_subclass_notes_each_firing():
    """``fire`` is where a scheduler that keeps its pending events elsewhere notes that
    one fired, whether it came due on a timer or in ``run_due``."""
    now = [1000.0]
    fired: list[str] = []
    noted: list[tuple[str, bool]] = []

    class Noting(LocalScheduler):
        async def fire(self, name: str) -> None:
            await super().fire(name)
            noted.append((name, name in self.pending))

    scheduler = Noting(auto=False, clock=lambda: now[0])

    async def callback(event):
        fired.append(event["n"])

    scheduler.bind(callback)
    scheduler.schedule("a", datetime.fromtimestamp(1001, tz=UTC), {"n": "a"})
    now[0] = 1002
    assert await scheduler.run_due() == 1
    await scheduler.fire("absent")
    assert fired == ["a"] and noted == [("a", False), ("absent", False)]
