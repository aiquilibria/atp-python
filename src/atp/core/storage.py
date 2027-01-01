"""
ATP Proof Storage

Local storage of full Proofs (spec v0.2.1 §5.1) for challenge-response.
Follows A2A's TaskStore pattern with abstract base class and implementations.

Stores keep each Proof as the JSON record written when the Task executed and
return that record unchanged (``get_record``): a target answers a Challenge with
the Proof exactly as recorded and never rewrites it (§12.2). ``get`` parses the
record into a ``Proof`` for local use.

When a Proof is deleted because its retention window ended, the store keeps a
tombstone (task_id, end of retention) so that a later Challenge can be answered with
``-32002`` (expired) rather than ``-32001`` (never existed), as §12.2 requires.

**Evidence restarts retention** (spec v0.3 §5.1). A system that files an assessment
whose ``assessor_task_id`` names one of its Tasks and which carries an
``evidence_hash`` keeps that Task's Proof at least ``proof_ttl_seconds`` from the
assessment's ``recorded_at``: ``retain(task_id, until)`` keeps that later end of
retention *beside* the Proof. The stored record is never rewritten, so
``storage.expires_at`` keeps its value and the ``evidence_hash`` of the Proof as stored
stays valid. A Proof is served, and kept, until the later of ``storage.expires_at``
and the end ``retain`` recorded; its tombstone records that later end. ``retain`` may
come before the Proof is saved (a Task that files a finding and then commits): the
end is kept and applies once it is.
"""

import asyncio
import copy
import json
import logging
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from atp.core.config import ATPConfig
from atp.core.exceptions import ATPProofExpiredError, ATPStorageError
from atp.core.models import Proof

logger = logging.getLogger(__name__)


class ProofStore(ABC):
    """
    Abstract Proof Store interface.

    Defines the methods for persisting and retrieving full ``Proof`` objects.
    Follows A2A's TaskStore pattern for consistency.
    """

    @abstractmethod
    async def save(self, proof: Proof) -> None:
        """Save or update a proof."""

    @abstractmethod
    async def get(self, task_id: str) -> Proof | None:
        """Retrieve a proof by task_id (raises ``ATPProofExpiredError`` once expired)."""

    @abstractmethod
    async def delete(self, task_id: str) -> None:
        """Delete a stored proof by task_id."""

    @abstractmethod
    async def list(self) -> list[str]:
        """List all stored proof task_ids."""

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        """
        Return the Proof exactly as recorded (JSON), for a Challenge response.

        Raises ``ATPProofExpiredError`` once expired. The built-in stores return
        the stored record unchanged; this default serializes ``get()``.
        """
        proof = await self.get(task_id)
        return proof.model_dump(mode="json") if proof is not None else None

    async def expired_at(self, task_id: str) -> datetime | None:
        """
        Return the expiry of a Proof deleted when its retention window ended,
        or ``None`` if the store holds no record of such a Proof (spec §12.2).

        The default keeps no tombstones; override it in custom stores.
        """
        return None

    async def retain(self, task_id: str, until: datetime) -> None:
        """
        Keep the Proof of ``task_id`` at least until ``until`` (spec v0.3 §5.1,
        "Evidence restarts retention"), without rewriting it: the later end is kept
        beside the Proof, never an earlier one. It may be called before the Proof is
        saved. The built-in stores implement it; this default, for custom stores,
        logs that it cannot.
        """
        logger.warning(
            f"{type(self).__name__} keeps no later end of retention: the Proof of "
            f"{task_id} must be kept until {until.isoformat()} (spec §5.1)"
        )

    async def retained_until(self, task_id: str) -> datetime | None:
        """The later end of retention ``retain`` recorded for ``task_id``, if any."""
        return None


def record_layout(data: dict[str, Any]) -> dict[str, Any]:
    """
    Map a stored record onto the §5.1 Proof layout without changing what was recorded.

    A §5.1 record is returned as is. A record written by SDK 0.2.0
    (``{proof_data: {task, dependencies}, created_at, expires_at}``) has its
    container rearranged only: ``invocation``, ``outcome``, ``dependencies``, the
    recorded hashes, and every recorded value pass through untouched. Nothing is
    recomputed and nothing is added — in particular no classification and no
    ``dependencies_hash``, which such records never stored (§12.2).
    """
    if "proof_data" not in data:
        return data
    task = data["proof_data"]["task"]
    meta = {k: task[k] for k in ("system_uri", "system_type", "task_id") if k in task}
    crypto = {k: task[k] for k in ("invocation_hash", "outcome_hash") if k in task}
    storage = {k: data[k] for k in ("created_at", "expires_at") if k in data}
    return {
        "atp_metadata": meta,
        "invocation": task["invocation"],
        "outcome": task["outcome"],
        "dependencies": data["proof_data"].get("dependencies", []),
        "cryptography": crypto,
        "timestamp": task["timestamp"],
        "storage": storage,
    }


def proof_from_record(data: dict[str, Any]) -> Proof:
    """Parse a stored record (§5.1, or SDK 0.2.0 via ``record_layout``) into a ``Proof``."""
    return Proof.model_validate(record_layout(data))


def _record_expires_at(record: dict[str, Any]) -> datetime:
    expires_at = datetime.fromisoformat(record["storage"]["expires_at"].replace("Z", "+00:00"))
    return expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)


def _aware(at: datetime) -> datetime:
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def _iso_after(a: str, b: str) -> bool:
    """Whether the timestamp ``a`` is later than ``b`` (ISO 8601)."""
    return _aware(datetime.fromisoformat(a)) > _aware(datetime.fromisoformat(b))


class InMemoryProofStore(ProofStore):
    """
    In-memory implementation of ProofStore.

    Stores proofs in a dict with automatic TTL-based garbage collection.
    Similar to A2A's InMemoryTaskStore but with ATP-specific TTL management.

    Core methods (ProofStore interface):
    - save(stored_proof, context=None) - Store proof with TTL
    - get(task_id, context=None) - Retrieve proof (checks expiration)
    - delete(task_id, context=None) - Remove proof
    - list() - List all stored proof task_ids
    - garbage_collect() - Background task for cleaning expired proofs
    - stop() - Stop garbage collection task
    """

    def __init__(self, config: ATPConfig):
        """
        Initialize in-memory proof store.

        Args:
            config: ATP configuration with TTL settings
        """
        # task_id -> the Proof as recorded (JSON), returned unchanged
        self.proofs: dict[str, dict[str, Any]] = {}
        self.tombstones: dict[str, datetime] = {}  # task_id -> end of retention
        # task_id -> a later end of retention (§5.1, evidence), beside the record
        self.retention: dict[str, datetime] = {}
        self.config = config
        self.lock = asyncio.Lock()
        self._gc_task: asyncio.Task | None = None

        logger.info(
            f"InMemoryProofStore initialized (TTL: {config.proof_ttl_seconds}s, "
            f"GC interval: {config.proof_cleanup_interval}s)"
        )

    def _ensure_gc_task(self) -> None:
        """Ensure garbage collection task is running."""
        if self._gc_task is None or self._gc_task.done():
            try:
                self._gc_task = asyncio.create_task(self.garbage_collect())
                logger.debug("Started garbage collection task")
            except RuntimeError:
                logger.debug("Cannot start GC task - no event loop")

    async def save(self, proof: Proof) -> None:
        """
        Save or update a proof.

        Args:
            proof: Proof to save

        Raises:
            ATPStorageError: If storage operation fails
        """
        try:
            # Ensure GC task is running
            self._ensure_gc_task()

            task_id = proof.task_id

            record = proof.model_dump(mode="json")
            async with self.lock:
                self.proofs[task_id] = record
                self.tombstones.pop(task_id, None)

            logger.debug(f"Saved proof for task {task_id} (expires: {proof.expires_at})")

        except Exception as e:
            logger.error(f"Failed to save proof: {e}")
            raise ATPStorageError(f"Failed to save proof: {e}") from e

    async def get(self, task_id: str) -> Proof | None:
        """
        Retrieve a proof by task_id.

        Checks TTL and automatically deletes expired proofs (keeping a tombstone).

        Raises:
            ATPProofExpiredError: If proof is found but expired
            ATPStorageError: If storage operation fails
        """
        record = await self.get_record(task_id)
        return proof_from_record(record) if record is not None else None

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        """Return the Proof exactly as recorded; raises ``ATPProofExpiredError`` once expired."""
        try:
            async with self.lock:
                record = self.proofs.get(task_id)

            if record is None:
                return None

            expires_at = _record_expires_at(record)
            async with self.lock:
                later = self.retention.get(task_id)
            if later is not None and later > expires_at:
                expires_at = later
            if expires_at < datetime.now(UTC):
                logger.warning(f"Proof for task {task_id} has expired")
                # Delete expired proof, keeping a tombstone
                await self.delete(task_id)
                async with self.lock:
                    self.tombstones[task_id] = expires_at
                raise ATPProofExpiredError(f"Proof for task {task_id} expired at {expires_at}")

            return copy.deepcopy(record)

        except ATPProofExpiredError:
            raise
        except Exception as e:
            logger.error(f"Failed to retrieve proof for task {task_id}: {e}")
            raise ATPStorageError(f"Failed to retrieve proof: {e}") from e

    async def delete(self, task_id: str) -> None:
        """
        Delete a stored proof by task_id.

        Args:
            task_id: Task identifier
            context: Optional server call context (unused)

        Raises:
            ATPStorageError: If storage operation fails
        """
        try:
            async with self.lock:
                self.proofs.pop(task_id, None)

            logger.debug(f"Deleted proof for task {task_id}")

        except Exception as e:
            logger.error(f"Failed to delete proof for task {task_id}: {e}")
            raise ATPStorageError(f"Failed to delete proof: {e}") from e

    async def list(self) -> list[str]:
        """
        List all stored proof task_ids.

        Returns:
            List of task_ids
        """
        async with self.lock:
            return list(self.proofs.keys())

    async def expired_at(self, task_id: str) -> datetime | None:
        """Return the expiry of a Proof deleted at the end of its retention window."""
        async with self.lock:
            return self.tombstones.get(task_id)

    async def retain(self, task_id: str, until: datetime) -> None:
        """Keep the Proof of ``task_id`` at least until ``until`` (§5.1), unchanged."""
        until = _aware(until)
        async with self.lock:
            current = self.retention.get(task_id)
            if current is None or until > current:
                self.retention[task_id] = until

    async def retained_until(self, task_id: str) -> datetime | None:
        async with self.lock:
            return self.retention.get(task_id)

    async def garbage_collect(self) -> None:
        """
        Background task for periodic cleanup of expired proofs.

        Runs continuously in the background, sleeping between cleanup cycles.
        """
        logger.info("Proof garbage collection task started")

        while True:
            try:
                await asyncio.sleep(self.config.proof_cleanup_interval)

                # Get all task_ids
                task_ids = await self.list()
                deleted_count = 0

                # Check each proof for expiration
                for task_id in task_ids:
                    try:
                        # Attempt to get proof (will raise if expired)
                        await self.get(task_id)
                    except ATPProofExpiredError:
                        # Already deleted by get()
                        deleted_count += 1
                    except Exception as e:
                        logger.warning(f"Error checking proof {task_id} during GC: {e}")

                if deleted_count > 0:
                    logger.info(f"GC: Deleted {deleted_count} expired proof(s)")

            except asyncio.CancelledError:
                logger.info("Proof garbage collection task stopped")
                break
            except Exception as e:
                logger.error(f"Error in garbage collection loop: {e}")
                # Continue running despite errors

    async def stop(self) -> None:
        """Stop the background garbage collection task."""
        if self._gc_task and not self._gc_task.done():
            self._gc_task.cancel()
            try:
                await self._gc_task
            except asyncio.CancelledError:
                pass
            logger.info("Proof garbage collection task stopped")


class SQLiteProofStore(ProofStore):
    """
    Persistent SQLite implementation of ProofStore.

    Survives process restarts — a second process (or the same process after
    restart) pointing at the same ``db_path`` will find all proofs that were
    saved before shutdown.  This is the key property that ``InMemoryProofStore``
    cannot provide.

    Storage layout
    --------------
    Table ``atp_proofs``:

    .. code-block:: sql

        task_id    TEXT PRIMARY KEY
        proof_json TEXT NOT NULL        -- Proof.model_dump_json() (spec §5.1)
        expires_at TEXT NOT NULL        -- ISO-8601 UTC, used for TTL queries

    and ``atp_proof_tombstones (task_id, expires_at)`` recording Proofs deleted
    at the end of their retention window, and ``atp_proof_retention (task_id,
    retain_until)`` the later ends of retention ``retain`` recorded (§5.1). The
    ``expires_at`` column is the end of retention, the later of the Proof's
    ``storage.expires_at`` and its ``retain_until``; ``proof_json`` is never rewritten. Rows written by SDK 0.2.0 (the
    earlier ``proof_data`` record) are still read (``proof_from_record``).

    Concurrency
    -----------
    ``aiosqlite`` runs the connection in a dedicated background thread and
    serializes all operations through it, so multiple coroutines calling
    ``save`` / ``get`` concurrently are safe without an extra asyncio lock.
    WAL mode is enabled on first open for better read/write concurrency.

    Args:
        config: ATP configuration (``proof_ttl_seconds``, ``proof_cleanup_interval``,
                ``proof_db_path`` used as default ``db_path``).
        db_path: Filesystem path to the SQLite database file.  Overrides
                 ``config.proof_db_path`` when supplied.  Parent directories
                 are created automatically.  ``~`` is expanded.
    """

    _CREATE_TABLE = """
        CREATE TABLE IF NOT EXISTS atp_proofs (
            task_id    TEXT PRIMARY KEY,
            proof_json TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
    """
    _CREATE_INDEX = """
        CREATE INDEX IF NOT EXISTS idx_atp_proofs_expires_at
        ON atp_proofs (expires_at)
    """
    _CREATE_TOMBSTONES = """
        CREATE TABLE IF NOT EXISTS atp_proof_tombstones (
            task_id    TEXT PRIMARY KEY,
            expires_at TEXT NOT NULL
        )
    """
    _CREATE_RETENTION = """
        CREATE TABLE IF NOT EXISTS atp_proof_retention (
            task_id      TEXT PRIMARY KEY,
            retain_until TEXT NOT NULL
        )
    """
    _TOMBSTONE_EXPIRED = (
        "INSERT OR REPLACE INTO atp_proof_tombstones (task_id, expires_at) "
        "SELECT task_id, expires_at FROM atp_proofs WHERE expires_at < ?"
    )

    def __init__(self, config: ATPConfig, db_path: str | None = None):
        self.config = config
        # Expand ~ and resolve to absolute path
        raw_path = db_path or config.proof_db_path
        self._db_path = Path(raw_path).expanduser().resolve()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._gc_task: asyncio.Task | None = None

        # Schema initialisation is done exactly once via _ensure_schema().
        # Protecting it with an asyncio Lock prevents all 10 concurrent callers
        # from trying to run PRAGMA + CREATE TABLE at the same time (which
        # causes "database is locked" even in WAL mode).
        self._schema_lock: asyncio.Lock = asyncio.Lock()
        self._schema_ready: bool = False

        logger.info(
            f"SQLiteProofStore initialised (db: {self._db_path}, "
            f"TTL: {config.proof_ttl_seconds}s, "
            f"GC interval: {config.proof_cleanup_interval}s)"
        )
        # GC task is started lazily on the first save() call via _ensure_gc().
        # Eager startup in __init__ risks creating a task in a different event loop
        # than the one the tests (or the application) actually use.

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _ensure_schema(self) -> None:
        """
        Create the table and index exactly once, serialized by an asyncio Lock.

        Running PRAGMA + CREATE TABLE concurrently from multiple coroutines
        triggers "database is locked" even in WAL mode because all of them try
        to acquire an exclusive write-lock at the same instant.  Serializing
        through this coroutine means only the first caller does real work; all
        subsequent callers return immediately once _schema_ready is True.
        """
        if self._schema_ready:
            return
        async with self._schema_lock:
            if self._schema_ready:  # double-checked after acquiring the lock
                return
            conn = await aiosqlite.connect(str(self._db_path), timeout=30)
            try:
                conn.row_factory = aiosqlite.Row
                await conn.execute("PRAGMA journal_mode=WAL")
                await conn.execute(self._CREATE_TABLE)
                await conn.execute(self._CREATE_INDEX)
                await conn.execute(self._CREATE_TOMBSTONES)
                await conn.execute(self._CREATE_RETENTION)
                await conn.commit()
            finally:
                await conn.close()
            self._schema_ready = True

    async def _open(self) -> aiosqlite.Connection:
        """Open a connection (schema initialisation is handled separately)."""
        await self._ensure_schema()
        conn = await aiosqlite.connect(str(self._db_path), timeout=30)
        conn.row_factory = aiosqlite.Row
        return conn

    def _ensure_gc(self) -> None:
        """Start the background GC task if it isn't running."""
        if self._gc_task is None or self._gc_task.done():
            try:
                self._gc_task = asyncio.create_task(self._gc_loop())
            except RuntimeError:
                pass

    # ------------------------------------------------------------------
    # ProofStore interface
    # ------------------------------------------------------------------

    async def save(self, proof: Proof) -> None:
        """
        Persist a proof (INSERT OR REPLACE).

        Args:
            proof: The ``Proof`` to store.

        Raises:
            ATPStorageError: On any database error.
        """
        self._ensure_gc()
        task_id = proof.task_id
        proof_json = proof.model_dump_json()
        expires_at = proof.expires_at.astimezone(UTC).isoformat()
        conn = await self._open()
        try:
            async with conn.execute(
                "SELECT retain_until FROM atp_proof_retention WHERE task_id = ?", (task_id,)
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None and _iso_after(row["retain_until"], expires_at):
                expires_at = row["retain_until"]
            await conn.execute(
                "INSERT OR REPLACE INTO atp_proofs (task_id, proof_json, expires_at) "
                "VALUES (?, ?, ?)",
                (task_id, proof_json, expires_at),
            )
            await conn.execute("DELETE FROM atp_proof_tombstones WHERE task_id = ?", (task_id,))
            await conn.commit()
            logger.debug(f"SQLiteProofStore: saved proof for task {task_id}")
        except Exception as exc:
            logger.error(f"SQLiteProofStore: failed to save proof for task {task_id}: {exc}")
            raise ATPStorageError(f"Failed to save proof: {exc}") from exc
        finally:
            await conn.close()

    async def get(self, task_id: str) -> Proof | None:
        """Retrieve a proof by task_id (parsed from the stored record)."""
        record = await self.get_record(task_id)
        return proof_from_record(record) if record is not None else None

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        """
        Return the Proof exactly as recorded, mapped to the §5.1 layout for
        records written by SDK 0.2.0 (``record_layout``).

        Expired proofs are deleted and ``ATPProofExpiredError`` is raised.

        Returns:
            The record if found and not expired; ``None`` if not found.

        Raises:
            ATPProofExpiredError: If the proof exists but has passed its TTL.
            ATPStorageError: On any database error.
        """
        conn = await self._open()
        try:
            async with conn.execute(
                "SELECT proof_json, expires_at FROM atp_proofs WHERE task_id = ?",
                (task_id,),
            ) as cursor:
                row = await cursor.fetchone()

            if row is None:
                return None

            expires_at = datetime.fromisoformat(row["expires_at"])
            now = datetime.now(UTC)
            # Ensure both are timezone-aware for comparison
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)

            if expires_at < now:
                logger.warning(f"SQLiteProofStore: proof for task {task_id} has expired")
                await conn.execute(
                    "INSERT OR REPLACE INTO atp_proof_tombstones (task_id, expires_at) "
                    "VALUES (?, ?)",
                    (task_id, row["expires_at"]),
                )
                await conn.commit()
                await self.delete(task_id)
                raise ATPProofExpiredError(f"Proof for task {task_id} expired at {expires_at}")

            record = record_layout(json.loads(row["proof_json"]))
            logger.debug(f"SQLiteProofStore: retrieved proof for task {task_id}")
            return record

        except ATPProofExpiredError, ATPStorageError:
            raise
        except Exception as exc:
            logger.error(f"SQLiteProofStore: failed to get proof for task {task_id}: {exc}")
            raise ATPStorageError(f"Failed to retrieve proof: {exc}") from exc
        finally:
            await conn.close()

    async def delete(self, task_id: str) -> None:
        """
        Delete a proof by task_id (no-op if not found).

        Raises:
            ATPStorageError: On any database error.
        """
        conn = await self._open()
        try:
            await conn.execute("DELETE FROM atp_proofs WHERE task_id = ?", (task_id,))
            await conn.commit()
            logger.debug(f"SQLiteProofStore: deleted proof for task {task_id}")
        except Exception as exc:
            logger.error(f"SQLiteProofStore: failed to delete proof for task {task_id}: {exc}")
            raise ATPStorageError(f"Failed to delete proof: {exc}") from exc
        finally:
            await conn.close()

    async def list(self) -> list[str]:
        """
        Return task_ids for all non-expired proofs.

        Expired rows are NOT deleted here (that is the GC loop's job); they are
        simply excluded from the result so callers never see stale ids.
        """
        now = datetime.now(UTC).isoformat()
        conn = await self._open()
        try:
            async with conn.execute(
                "SELECT task_id FROM atp_proofs WHERE expires_at > ?", (now,)
            ) as cursor:
                rows = await cursor.fetchall()
            return [row["task_id"] for row in rows]
        except Exception as exc:
            logger.error(f"SQLiteProofStore: failed to list proofs: {exc}")
            raise ATPStorageError(f"Failed to list proofs: {exc}") from exc
        finally:
            await conn.close()

    async def retain(self, task_id: str, until: datetime) -> None:
        """
        Keep the Proof of ``task_id`` at least until ``until`` (§5.1): recorded in
        ``atp_proof_retention`` and as the row's ``expires_at`` when later; the
        stored ``proof_json`` is unchanged.
        """
        at = _aware(until).astimezone(UTC).isoformat()
        conn = await self._open()
        try:
            async with conn.execute(
                "SELECT retain_until FROM atp_proof_retention WHERE task_id = ?", (task_id,)
            ) as cursor:
                row = await cursor.fetchone()
            if row is None or _iso_after(at, row["retain_until"]):
                await conn.execute(
                    "INSERT OR REPLACE INTO atp_proof_retention (task_id, retain_until) "
                    "VALUES (?, ?)",
                    (task_id, at),
                )
            async with conn.execute(
                "SELECT expires_at FROM atp_proofs WHERE task_id = ?", (task_id,)
            ) as cursor:
                stored = await cursor.fetchone()
            if stored is not None and _iso_after(at, stored["expires_at"]):
                await conn.execute(
                    "UPDATE atp_proofs SET expires_at = ? WHERE task_id = ?", (at, task_id)
                )
            await conn.commit()
        except Exception as exc:
            raise ATPStorageError(f"Failed to record retention: {exc}") from exc
        finally:
            await conn.close()

    async def retained_until(self, task_id: str) -> datetime | None:
        conn = await self._open()
        try:
            async with conn.execute(
                "SELECT retain_until FROM atp_proof_retention WHERE task_id = ?", (task_id,)
            ) as cursor:
                row = await cursor.fetchone()
        finally:
            await conn.close()
        return _aware(datetime.fromisoformat(row["retain_until"])) if row is not None else None

    async def expired_at(self, task_id: str) -> datetime | None:
        """Return the expiry of a Proof deleted at the end of its retention window."""
        conn = await self._open()
        try:
            async with conn.execute(
                "SELECT expires_at FROM atp_proof_tombstones WHERE task_id = ?", (task_id,)
            ) as cursor:
                row = await cursor.fetchone()
        except Exception as exc:
            raise ATPStorageError(f"Failed to read tombstone: {exc}") from exc
        finally:
            await conn.close()
        if row is None:
            return None
        expires_at = datetime.fromisoformat(row["expires_at"])
        return expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)

    # ------------------------------------------------------------------
    # Garbage collection
    # ------------------------------------------------------------------

    async def _gc_loop(self) -> None:
        """Background loop: periodically DELETE expired rows from the DB."""
        logger.info("SQLiteProofStore: GC task started")
        while True:
            try:
                await asyncio.sleep(self.config.proof_cleanup_interval)
                now = datetime.now(UTC).isoformat()
                conn = await self._open()
                try:
                    await conn.execute(self._TOMBSTONE_EXPIRED, (now,))
                    cursor = await conn.execute(
                        "DELETE FROM atp_proofs WHERE expires_at < ?", (now,)
                    )
                    deleted = cursor.rowcount
                    await conn.commit()
                finally:
                    await conn.close()
                if deleted:
                    logger.info(f"SQLiteProofStore GC: deleted {deleted} expired proof(s)")
            except asyncio.CancelledError:
                logger.info("SQLiteProofStore: GC task stopped")
                break
            except Exception as exc:
                logger.error(f"SQLiteProofStore: GC error (continuing): {exc}")

    async def stop(self) -> None:
        """Cancel the background GC task."""
        if self._gc_task and not self._gc_task.done():
            self._gc_task.cancel()
            try:
                await self._gc_task
            except asyncio.CancelledError:
                pass
            logger.info("SQLiteProofStore: GC task stopped")
