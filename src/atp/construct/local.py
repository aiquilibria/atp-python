"""
Local backend of the Construct runtime: for development, tests, and single-host use.

======================  ===============================================================
``SQLiteKeyValueStore``  SQLite from the standard library. Each conditional write is one
                         ``INSERT … ON CONFLICT`` or ``UPDATE … WHERE version = ?``
                         statement, which SQLite executes atomically across threads and
                         processes sharing the database file.
``FileObjectStore``      files created exclusively (``O_EXCL``), made read-only, with the
                         retention time beside each; ``delete`` refuses before it.
``StaticSecrets``,       a mapping, or environment variables ``ATP_SECRET_<NAME>``.
``EnvSecrets``
``LocalScheduler``       in-process timers; ``run_due`` fires due events on demand.
======================  ===============================================================

The signer is an ``atp.core.keys.SigningKey``. Nothing here needs a server or a
package beyond the SDK's dependencies; the retention lock of ``FileObjectStore``
guards against mistakes, not against the host's administrator.
"""

import asyncio
import json
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from atp.construct.ports import ConditionFailedError, Item, StoredObject

# ---------------------------------------------------------------------------
# Key-value store
# ---------------------------------------------------------------------------


class SQLiteKeyValueStore:
    """
    A ``KeyValueStore`` in SQLite (``:memory:`` or a file shared by processes).

    Table ``atp_construct_kv (key PRIMARY KEY, value, version, expires_at)``.
    """

    def __init__(self, path: str | Path = ":memory:", *, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        target = str(path)
        if target != ":memory:":
            Path(target).expanduser().parent.mkdir(parents=True, exist_ok=True)
            target = str(Path(target).expanduser())
        self._conn = sqlite3.connect(
            target, isolation_level=None, check_same_thread=False, timeout=30
        )
        with self._lock:
            if target != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS atp_construct_kv ("
                " key TEXT PRIMARY KEY, value TEXT NOT NULL,"
                " version INTEGER NOT NULL, expires_at REAL)"
            )

    def get(self, key: str) -> Item | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value, version, expires_at FROM atp_construct_kv WHERE key = ?", (key,)
            ).fetchone()
        if row is None or (row[2] is not None and row[2] <= self._clock()):
            return None
        return Item(json.loads(row[0]), int(row[1]))

    def put(
        self,
        key: str,
        value: dict[str, Any],
        *,
        expect: int | None,
        expires_at: float | None = None,
    ) -> int:
        data = json.dumps(value, separators=(",", ":"), sort_keys=True)
        with self._lock:
            if expect is None:
                row = self._conn.execute(
                    "INSERT INTO atp_construct_kv (key, value, version, expires_at)"
                    " VALUES (?, ?, 1, ?)"
                    " ON CONFLICT (key) DO UPDATE SET value = excluded.value,"
                    "  version = atp_construct_kv.version + 1, expires_at = excluded.expires_at"
                    " WHERE atp_construct_kv.expires_at IS NOT NULL"
                    "  AND atp_construct_kv.expires_at <= ?"
                    " RETURNING version",
                    (key, data, expires_at, self._clock()),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "UPDATE atp_construct_kv SET value = ?, version = version + 1, expires_at = ?"
                    " WHERE key = ? AND version = ? RETURNING version",
                    (data, expires_at, key, expect),
                ).fetchone()
        if row is None:
            raise ConditionFailedError(f"conditional write of {key} failed (expected {expect})")
        return int(row[0])

    def purge_expired(self) -> int:
        """Delete the items whose ``expires_at`` has passed; returns how many."""
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM atp_construct_kv WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (self._clock(),),
            )
            return int(cursor.rowcount)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# Object store
# ---------------------------------------------------------------------------

_RETENTION_SUFFIX = ".retain-until"


class FileObjectStore:
    """An ``ObjectStore`` on the filesystem, one read-only file per object."""

    def __init__(self, root: str | Path, *, clock: Callable[[], float] = time.time):
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)
        self._clock = clock

    def _path(self, key: str) -> Path:
        path = (self.root / key).resolve()
        if self.root.resolve() not in path.parents:
            raise ValueError(f"object key escapes the store: {key!r}")
        return path

    def put(self, key: str, data: bytes, *, retain_until: datetime) -> None:
        """Create the file; there are no versions (``None``)."""
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise ConditionFailedError(f"object {key} exists") from None
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        until = retain_until if retain_until.tzinfo else retain_until.replace(tzinfo=UTC)
        Path(str(path) + _RETENTION_SUFFIX).write_text(str(until.timestamp()))
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP)

    def get(self, key: str, *, version: str | None = None) -> bytes | None:
        path = self._path(key)
        try:
            return path.read_bytes()
        except FileNotFoundError:
            return None

    def read(self, key: str, *, version: str | None = None) -> StoredObject | None:
        data = self.get(key)
        return StoredObject(data) if data is not None else None

    def retain_until(self, key: str) -> datetime | None:
        """When the retention lock of ``key`` ends, or ``None`` if absent."""
        try:
            seconds = float(Path(str(self._path(key)) + _RETENTION_SUFFIX).read_text())
        except FileNotFoundError:
            return None
        return datetime.fromtimestamp(seconds, tz=UTC)

    def extend_retention(self, key: str, until: datetime, *, version: str | None = None) -> None:
        """Move the retention lock of ``key`` to ``until`` when later; the bytes stay."""
        path = self._path(key)
        if not path.exists():
            raise KeyError(key)
        until = until if until.tzinfo else until.replace(tzinfo=UTC)
        current = self.retain_until(key)
        if current is not None and current >= until:
            return
        lock = Path(str(path) + _RETENTION_SUFFIX)
        tmp = lock.with_name(lock.name + ".tmp")
        tmp.write_text(str(until.timestamp()))
        os.replace(tmp, lock)

    def delete(self, key: str) -> None:
        """Delete ``key``; refused (``PermissionError``) while its retention lock holds."""
        until = self.retain_until(key)
        if until is not None and until.timestamp() > self._clock():
            raise PermissionError(f"object {key} is retained until {until.isoformat()}")
        path = self._path(key)
        path.unlink(missing_ok=True)
        Path(str(path) + _RETENTION_SUFFIX).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


class StaticSecrets:
    """A ``SecretStore`` over a mapping (for tests and local runs)."""

    def __init__(self, secrets: Mapping[str, str]):
        self._secrets = dict(secrets)

    def get(self, name: str) -> str:
        return self._secrets[name]


class EnvSecrets:
    """A ``SecretStore`` reading ``ATP_SECRET_<NAME>`` (upper case, ``-`` as ``_``)."""

    def __init__(self, prefix: str = "ATP_SECRET_"):
        self.prefix = prefix

    def get(self, name: str) -> str:
        value = os.environ.get(self.prefix + name.upper().replace("-", "_"))
        if value is None:
            raise KeyError(name)
        return value


# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------

EventCallback = Callable[[dict[str, Any]], Awaitable[Any]]


class LocalScheduler:
    """
    A ``Scheduler`` in process. Events go to the callback ``bind`` sets (normally
    ``Construct.handle_event``). With ``auto=True`` each event fires on the running
    event loop when due; ``run_due`` fires due events on demand (tests use a clock).
    """

    def __init__(self, *, auto: bool = True, clock: Callable[[], float] = time.time):
        self.auto = auto
        self._clock = clock
        self._callback: EventCallback | None = None
        self.pending: dict[str, tuple[float, dict[str, Any]]] = {}
        self._handles: dict[str, asyncio.TimerHandle] = {}
        self._tasks: set[asyncio.Task[Any]] = set()

    def bind(self, callback: EventCallback) -> None:
        self._callback = callback

    def schedule(self, name: str, at: datetime, event: dict[str, Any]) -> None:
        self.cancel(name)
        self.pending[name] = (at.timestamp(), dict(event))
        if not self.auto:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        delay = max(0.0, at.timestamp() - self._clock())
        self._handles[name] = loop.call_later(delay, self._fire_soon, name)

    def cancel(self, name: str) -> None:
        self.pending.pop(name, None)
        handle = self._handles.pop(name, None)
        if handle is not None:
            handle.cancel()

    def _fire_soon(self, name: str) -> None:
        self._handles.pop(name, None)
        task = asyncio.get_running_loop().create_task(self.fire(name))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def fire(self, name: str) -> None:
        """Deliver the pending event ``name`` now, once (nothing when none is pending).
        A subclass that keeps pending events elsewhere overrides it to note the firing."""
        entry = self.pending.pop(name, None)
        if entry is not None and self._callback is not None:
            await self._callback(entry[1])

    async def run_due(self, now: float | None = None) -> int:
        """Fire every event due at ``now`` (default: the clock); returns how many fired."""
        now = self._clock() if now is None else now
        due = sorted((at, name) for name, (at, _) in self.pending.items() if at <= now)
        for _, name in due:
            handle = self._handles.pop(name, None)
            if handle is not None:
                handle.cancel()
            await self.fire(name)
        return len(due)

    async def drain(self) -> None:
        """Wait for events already firing."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)


__all__ = [
    "EnvSecrets",
    "FileObjectStore",
    "LocalScheduler",
    "SQLiteKeyValueStore",
    "StaticSecrets",
]
