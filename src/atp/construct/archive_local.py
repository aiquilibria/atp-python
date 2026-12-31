"""
The Proof archive on one computer, without a cloud: ``ArchiveService`` for every
organization of a local Exchange, with Proofs in a directory and records in SQLite
(``atp-archive serve``, or ``python -m atp.construct.archive_local serve``).

A hosted deployment gives each organization an account with its own archive
(``deploy/aws/HOSTED.md``, ``atp.construct.archive_aws``). For development the same
archive, with the same client contract, runs as one process that serves every
organization of the Exchange on this computer, each as a **tenant** under its own
path::

    {public_url}/{tenant}/archive                 the tenant's archive (archive_url)
    did:web:{host}%3A{port}:{tenant}:archive      its DID (archive_did)

``public_url`` is where clients on this computer reach the process, for example
``http://localhost:8090``. Plain http is accepted on a loopback address only; any
other ``public_url`` must be https. A tenant is a directory::

    {data_dir}/tenants/{tenant}/tenant.json       its name, retention, and release
    {data_dir}/tenants/{tenant}/exchange-api-key  its Exchange credential (0600)
    {data_dir}/tenants/{tenant}/objects/          the Proofs (DirectoryObjectStore)
    {data_dir}/tenants/{tenant}/archive.db        records and nonces (SQLite)

Tenants share nothing but the process: each has its own ``ArchiveService`` with its
own address, DID, retention, object store, database, and Exchange credential. As in
the cloud, a tenant accepts a Proof from a system whose record at the Exchange is
active with the tenant's ``archive_url`` as its ``url``; the Exchange guarantees that
only the tenant's organization registers that address.

**The Exchange credential.** An Exchange may serve key histories and system records
only with its credential (an Exchange MAY require one, spec §4.6; the AIquilibria
Exchange does), and the archive reads both to verify every upload
and Challenge. Each tenant reads with its own organization's key, the
``exchange_api_key`` its creator gave (admin API, or ``tenant add
--exchange-api-key-file``), kept in ``exchange-api-key`` (mode 0600) beside
``tenant.json``, never in it, and never reported or logged: one organization's key
is never used for another's archive. A tenant without one refuses every upload and
Challenge (503, ``-32005``) until it is given one.

**One process, not one per organization.** A local Exchange usually runs in a
container and cannot start or supervise processes on the computer, and a process (and
a port) per organization would have to be allocated, recorded, and restarted. One
process on one port needs none of that: creating a tenant is one request, a tenant is
data on disk, and a restart serves every tenant again.

**The admin API** creates and reads tenants; the Exchange's local hosting provider is
its client. It is served only when ``ATP_ARCHIVE_ADMIN_TOKEN`` is set, to requests
that carry ``Authorization: Bearer <token>``:

==================================  ================================================
``GET /_admin/health``              ``{"ok": true, "public_url": …}``
``GET /_admin/tenants``             every tenant
``GET /_admin/tenants/{tenant}``    one tenant, or 404
``PUT /_admin/tenants/{tenant}``    create it (201) with ``{"retention_days": n,
                                    "release": "…", "exchange_api_key": "…"}``; the
                                    same retention again is accepted (200,
                                    ``release`` updated, and the key replaced when
                                    given); another retention is refused (409): a
                                    tenant keeps the retention it was created with
==================================  ================================================

A tenant is ``{"name", "archive_url", "archive_did", "upstream_host",
"retention_days", "release", "created_at", "exchange_credential"}``, the last
whether it holds an Exchange API key (never the key). ``GET /healthz`` needs no
token.

**What a directory does not give** (and S3 Object Lock in COMPLIANCE mode does):

- *Write once* holds against the archive itself and against concurrent writers: an
  object is created with an exclusive hard link of a complete, synced file, so a
  second write of a key fails and no partial object is ever visible. It does not hold
  against the computer's user or administrator, who can change or delete the files.
- *Retention* is a date beside each object that ``delete`` and ``sweep`` honor.
  Nothing stops someone with access to the directory from deleting a Proof early.
  ``immutable=True`` (``--immutable``) also sets the file system's user-immutable
  flag where the platform has one (macOS, BSD); the file's owner can clear it.
- *Detection in place of prevention*: each object's SHA-256 is recorded when it is
  written and checked when it is read, so a changed file is not returned as a Proof.
  A challenger verifies every Proof against the committed Proof Sketch in any case.
- There are no versions, no encryption at rest, no replication, and no audit trail of
  access. Expired objects are removed by ``sweep`` (hourly while serving) rather
  than by a bucket lifecycle.

Use it for development and tests. It is not a place to keep Proofs that matter.
"""

import argparse
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import ssl
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from atp.construct.archive_service import (
    ArchiveService,
    ArchiveSettings,
    ExchangeReader,
)
from atp.construct.local import SQLiteKeyValueStore
from atp.construct.ports import ConditionFailedError, HttpRequest, HttpResponse, StoredObject
from atp.core.exceptions import ATPStorageError
from atp.core.tls_server import uvicorn_server
from atp.core.transport import TransportSecurityError, is_loopback

logger = logging.getLogger(__name__)

PROG = "atp-archive"
ARCHIVE_SEGMENT = "archive"
ADMIN_PREFIX = "/_admin"
HEALTH_PATH = "/healthz"
ADMIN_TOKEN_ENV = "ATP_ARCHIVE_ADMIN_TOKEN"
DAY_SECONDS = 86400
DEFAULT_RETENTION_DAYS = 31
MIN_RETENTION_DAYS, MAX_RETENTION_DAYS = 1, 3650
DEFAULT_SWEEP_SECONDS = 3600.0
# A tenant's name is one path segment and one did:web segment.
TENANT_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RESERVED_NAMES = frozenset({"healthz"})

_LOCK_SUFFIX = ".retention"
_TMP_PREFIX = ".tmp-"
_STALE_TMP_SECONDS = 3600.0
_READ_ONLY = stat.S_IRUSR | stat.S_IRGRP


# ---------------------------------------------------------------------------
# Object store
# ---------------------------------------------------------------------------


def _file_flags(path: Path) -> int:
    """The file's BSD flags (``st_flags``): on macOS and the BSDs only, else 0."""
    return int(getattr(os.stat(path), "st_flags", 0))


def _set_file_flags(path: Path, flags: int) -> None:
    """Set the file's BSD flags (``os.chflags``): callers check ``_flags`` first.

    Looked up by name because the function exists on macOS and the BSDs only.
    """
    chflags = getattr(os, "chflags", None)
    if chflags is None:
        raise OSError("this system has no file flags")
    chflags(path, flags)


class DirectoryObjectStore:
    """
    An ``ObjectStore`` in a directory: one read-only file per object, created once,
    with its retention date and SHA-256 beside it (``<key>.retention``).

    ``put`` writes the bytes to a temporary file, syncs it, and links it to the key
    exclusively: the key then holds the whole object or nothing, and a second ``put``
    raises ``ConditionFailedError``. ``get`` checks the recorded SHA-256 and raises
    ``ATPStorageError`` for a file that no longer matches. ``delete`` and ``sweep``
    remove an object only once its retention date has passed; an object without a
    recorded date (its writer stopped in between) is kept.

    These are the semantics of S3 Object Lock as far as a directory can hold them:
    they bind this class and its concurrent users, not whoever can write to the
    directory (see the module docstring). There are no versions (``put`` returns
    ``None``).
    """

    def __init__(
        self,
        root: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        immutable: bool = False,
    ):
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self._flags = hasattr(os, "chflags") and hasattr(stat, "UF_IMMUTABLE")
        self.immutable = immutable and self._flags

    def _path(self, key: str) -> Path:
        path = (self.root / key).resolve()
        if self.root.resolve() not in path.parents:
            raise ValueError(f"object key escapes the store: {key!r}")
        if path.name.endswith(_LOCK_SUFFIX) or path.name.startswith(_TMP_PREFIX):
            raise ValueError(f"not an object key: {key!r}")
        return path

    @staticmethod
    def _lock_path(path: Path) -> Path:
        return path.with_name(path.name + _LOCK_SUFFIX)

    @staticmethod
    def _write_synced(path: Path, data: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(path, _READ_ONLY)

    @staticmethod
    def _sync_dir(directory: Path) -> None:
        try:
            fd = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _create(self, path: Path, data: bytes) -> None:
        """Create ``path`` with ``data``, whole or not at all; ``FileExistsError`` if present."""
        tmp = path.with_name(f"{_TMP_PREFIX}{secrets.token_hex(8)}")
        self._write_synced(tmp, data)
        try:
            os.link(tmp, path)
        except FileExistsError:
            raise
        except OSError:
            # A file system without hard links: an exclusive create (a writer that
            # stops here leaves a partial object, which the digest check refuses).
            self._write_synced(path, data)
        finally:
            tmp.unlink(missing_ok=True)

    def put(self, key: str, data: bytes, *, retain_until: datetime) -> None:
        """Create the object; there are no versions (``None``)."""
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._create(path, data)
        except FileExistsError:
            raise ConditionFailedError(f"object {key} exists") from None
        until = retain_until if retain_until.tzinfo else retain_until.replace(tzinfo=UTC)
        lock = {
            "retain_until": until.timestamp(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        }
        try:
            self._create(self._lock_path(path), json.dumps(lock).encode("utf-8"))
        except FileExistsError:
            pass  # left by an earlier writer of this key that stopped: its date stands
        self._sync_dir(path.parent)
        if self.immutable:
            for p in (path, self._lock_path(path)):
                try:
                    _set_file_flags(p, _file_flags(p) | stat.UF_IMMUTABLE)
                except OSError as e:
                    logger.warning(f"could not set the immutable flag on {p}: {e}")

    def _lock(self, path: Path) -> dict[str, Any] | None:
        try:
            lock = json.loads(self._lock_path(path).read_text())
        except FileNotFoundError:
            return None
        except ValueError:
            return {}
        return lock if isinstance(lock, dict) else {}

    def get(self, key: str, *, version: str | None = None) -> bytes | None:
        path = self._path(key)
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            return None
        lock = self._lock(path)
        digest = lock.get("sha256") if lock else None
        if digest and hashlib.sha256(data).hexdigest() != digest:
            raise ATPStorageError(
                f"object {key} is not the bytes that were stored (its SHA-256 differs)"
            )
        return data

    def read(self, key: str, *, version: str | None = None) -> StoredObject | None:
        data = self.get(key)
        return StoredObject(data) if data is not None else None

    def retain_until(self, key: str) -> datetime | None:
        """When the retention of ``key`` ends; ``None`` if absent or not recorded."""
        return self._until(self._path(key))

    def extend_retention(self, key: str, until: datetime, *, version: str | None = None) -> None:
        """
        Move the retention date of ``key`` to ``until`` when later (what S3's
        ``PutObjectRetention`` does in ``COMPLIANCE`` mode): the record beside the
        object is replaced with the later date, its SHA-256 and size kept; the
        object's bytes are not touched. ``KeyError`` when the object is gone.
        """
        path = self._path(key)
        if not path.exists():
            raise KeyError(key)
        until = until if until.tzinfo else until.replace(tzinfo=UTC)
        current = self._until(path)
        if current is not None and current >= until:
            return
        lock = dict(self._lock(path) or {})
        if not lock.get("sha256"):
            lock["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            lock["size"] = path.stat().st_size
        lock["retain_until"] = until.timestamp()
        lock_path = self._lock_path(path)
        tmp = lock_path.with_name(f"{_TMP_PREFIX}{secrets.token_hex(8)}")
        self._write_synced(tmp, json.dumps(lock).encode("utf-8"))
        if self._flags and lock_path.exists():
            try:
                flags = _file_flags(lock_path)
                if flags & stat.UF_IMMUTABLE:
                    _set_file_flags(lock_path, flags & ~stat.UF_IMMUTABLE)
            except OSError:
                pass
        os.replace(tmp, lock_path)
        self._sync_dir(path.parent)
        if self.immutable:
            try:
                _set_file_flags(lock_path, _file_flags(lock_path) | stat.UF_IMMUTABLE)
            except OSError as e:
                logger.warning(f"could not set the immutable flag on {lock_path}: {e}")

    def _until(self, path: Path) -> datetime | None:
        lock = self._lock(path)
        try:
            return datetime.fromtimestamp(float((lock or {})["retain_until"]), tz=UTC)
        except KeyError, TypeError, ValueError:
            return None

    def _remove(self, path: Path) -> None:
        for p in (path, self._lock_path(path)):
            if self._flags:  # set by this or an earlier run with immutable=True
                try:
                    flags = _file_flags(p)
                    if flags & stat.UF_IMMUTABLE:
                        _set_file_flags(p, flags & ~stat.UF_IMMUTABLE)
                except OSError:
                    pass
            p.unlink(missing_ok=True)

    def delete(self, key: str) -> None:
        """Delete ``key``; refused (``PermissionError``) while its retention holds."""
        path = self._path(key)
        if not path.exists():
            return
        until = self._until(path)
        if until is None:
            raise PermissionError(f"object {key} has no recorded retention date and is kept")
        if until.timestamp() > self._clock():
            raise PermissionError(f"object {key} is retained until {until.isoformat()}")
        self._remove(path)

    def sweep(self) -> int:
        """
        Remove every object whose retention date has passed (what a bucket's
        lifecycle does), and temporary files a stopped writer left. Returns the
        number of objects removed.
        """
        now = self._clock()
        removed = 0
        for directory, _, names in os.walk(self.root):
            for name in names:
                path = Path(directory) / name
                if name.startswith(_TMP_PREFIX):
                    try:
                        if path.stat().st_mtime < time.time() - _STALE_TMP_SECONDS:
                            path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    continue
                if not name.endswith(_LOCK_SUFFIX):
                    continue
                target = path.with_name(name[: -len(_LOCK_SUFFIX)])
                until = self._until(target)
                if until is not None and until.timestamp() <= now:
                    self._remove(target)
                    removed += 1
        return removed


# ---------------------------------------------------------------------------
# Tenants
# ---------------------------------------------------------------------------


class TenantError(Exception):
    """A tenant request the archive refuses: the HTTP ``status`` and why."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Tenant:
    """A tenant as recorded in its ``tenant.json``."""

    name: str
    retention_days: int
    release: str = ""
    created_at: str = ""


def check_public_url(public_url: str) -> str:
    """
    The address clients reach the archive at, without a trailing ``/``: https, or
    plain http on a loopback address (development on this computer).

    Raises:
        ValueError: for anything else.
    """
    url = public_url.strip().rstrip("/")
    parts = urlsplit(url)
    if not parts.hostname or parts.path or parts.query or parts.fragment or parts.username:
        raise ValueError(f"the public url is scheme://host[:port], without a path: {public_url!r}")
    if parts.scheme == "https" or (parts.scheme == "http" and is_loopback(url)):
        return url
    raise ValueError(
        f"the public url {public_url!r} must be https; plain http is accepted on a loopback "
        "address only (http://localhost:<port>)"
    )


def check_tenant_name(name: str) -> str:
    if not TENANT_NAME.match(name) or name in RESERVED_NAMES:
        raise TenantError(400, f"not a tenant name: {name!r} (1-63 of a-z, 0-9, and inner hyphens)")
    return name


def _write_tenant(directory: Path, tenant: Tenant) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    tmp = directory / f"{_TMP_PREFIX}{secrets.token_hex(8)}"
    tmp.write_text(json.dumps(asdict(tenant), indent=1) + "\n")
    os.replace(tmp, directory / "tenant.json")


def _read_tenant(directory: Path) -> Tenant | None:
    try:
        raw = json.loads((directory / "tenant.json").read_text())
        return Tenant(
            name=str(raw["name"]),
            retention_days=int(raw["retention_days"]),
            release=str(raw.get("release", "")),
            created_at=str(raw.get("created_at", "")),
        )
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError) as e:
        raise ATPStorageError(f"{directory / 'tenant.json'} is not a tenant record: {e}") from e


def tenants_root(data_dir: str | Path) -> Path:
    return Path(data_dir).expanduser() / "tenants"


API_KEY_FILE = "exchange-api-key"
MAX_API_KEY_LENGTH = 1024


def check_api_key(value: Any) -> str:
    """An Exchange API key as a tenant keeps it: a non-empty printable string."""
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > MAX_API_KEY_LENGTH
        or not value.strip().isprintable()
    ):
        raise TenantError(400, "exchange_api_key is a non-empty string (an Exchange API key)")
    return value.strip()


def put_tenant_api_key(data_dir: str | Path, name: str, api_key: str) -> None:
    """Keep ``api_key`` as the Exchange credential of the tenant ``name`` (mode 0600)."""
    directory = tenants_root(data_dir) / check_tenant_name(name)
    directory.mkdir(parents=True, exist_ok=True)
    tmp = directory / f"{_TMP_PREFIX}{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(check_api_key(api_key))
    os.replace(tmp, directory / API_KEY_FILE)


def tenant_api_key(data_dir: str | Path, name: str) -> str | None:
    """The Exchange credential of the tenant ``name``; ``None`` when it has none."""
    try:
        value = (tenants_root(data_dir) / name / API_KEY_FILE).read_text().strip()
    except FileNotFoundError:
        return None
    return value or None


def put_tenant(
    data_dir: str | Path,
    name: str,
    retention_days: int,
    release: str = "",
    *,
    api_key: str | None = None,
    clock: Callable[[], float] = time.time,
) -> tuple[Tenant, bool]:
    """
    Create the tenant ``name`` under ``data_dir``, or confirm it; returns the tenant
    and whether it was created. An existing tenant keeps its retention: the same
    value is accepted (and ``release`` recorded when given), another is refused.
    ``api_key``, when given, becomes the tenant's Exchange credential (replacing the
    one it held).

    Raises:
        TenantError: 400 for a bad name or retention, 409 for another retention.
    """
    check_tenant_name(name)
    if isinstance(retention_days, bool) or not isinstance(retention_days, int):
        raise TenantError(400, "retention_days is a whole number of days")
    if not MIN_RETENTION_DAYS <= retention_days <= MAX_RETENTION_DAYS:
        raise TenantError(
            400, f"retention_days is between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS}"
        )
    if api_key is not None:
        api_key = check_api_key(api_key)
    directory = tenants_root(data_dir) / name
    existing = _read_tenant(directory)
    if existing is None:
        created = datetime.fromtimestamp(clock(), tz=UTC).isoformat(timespec="seconds")
        tenant = Tenant(name, retention_days, release, created)
        if api_key is not None:
            put_tenant_api_key(data_dir, name, api_key)
        _write_tenant(directory, tenant)
        return tenant, True
    if existing.retention_days != retention_days:
        raise TenantError(
            409,
            f"the tenant {name} keeps Proofs {existing.retention_days} days, as it was created; "
            f"a retention of {retention_days} days is refused",
        )
    if api_key is not None:
        put_tenant_api_key(data_dir, name, api_key)
    if release and release != existing.release:
        existing = Tenant(name, existing.retention_days, release, existing.created_at)
        _write_tenant(directory, existing)
    return existing, False


def list_tenants(data_dir: str | Path) -> list[Tenant]:
    root = tenants_root(data_dir)
    if not root.is_dir():
        return []
    found = []
    for directory in sorted(root.iterdir()):
        tenant = _read_tenant(directory) if directory.is_dir() else None
        if tenant is not None:
            found.append(tenant)
    return found


def _refusal(status: int, message: str) -> HttpResponse:
    return HttpResponse(status, json.dumps({"error": {"message": message}}).encode("utf-8"))


def _json(status: int, value: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode("utf-8"))


class LocalArchive:
    """
    The Proof archives of the organizations of one Exchange, on this computer (see
    the module docstring): an ``HttpApp`` for ``atp.construct.app.asgi``.

    Args:
        data_dir: Where the tenants are kept.
        public_url: Where clients reach this process (``check_public_url``).
        exchange: The Exchange (``ExchangeReader``); each tenant reads it with its
            own Exchange credential (``with_api_key``), never with another's.
        admin_token: The bearer token of the admin API; ``None`` turns it off.
        recognized_exchanges: Base URIs of further Exchanges whose systems may
            challenge.
        immutable: Also set the file system's user-immutable flag on stored Proofs.
        clock: Wall clock in seconds (for tests).
    """

    def __init__(
        self,
        data_dir: str | Path,
        public_url: str,
        exchange: ExchangeReader,
        *,
        admin_token: str | None = None,
        recognized_exchanges: Iterable[str] = (),
        immutable: bool = False,
        clock: Callable[[], float] = time.time,
    ):
        self.data_dir = Path(data_dir).expanduser()
        self.public_url = check_public_url(public_url)
        self.exchange = exchange
        self.admin_token = admin_token or None
        self.recognized_exchanges = list(recognized_exchanges)
        self.immutable = immutable
        self._clock = clock
        self._lock = threading.Lock()
        self._services: dict[str, tuple[Tenant, str | None, ArchiveService]] = {}
        tenants_root(self.data_dir).mkdir(parents=True, exist_ok=True)

    # -- tenants --------------------------------------------------------------------

    @property
    def upstream_host(self) -> str:
        """The ``host[:port]`` every tenant is served on."""
        return urlsplit(self.public_url).netloc.lower()

    def archive_url(self, name: str) -> str:
        return f"{self.public_url}/{name}/{ARCHIVE_SEGMENT}"

    def describe(self, tenant: Tenant) -> dict[str, Any]:
        """A tenant as the admin API reports it."""
        service = self.service(tenant.name)
        assert service is not None
        return {
            "name": tenant.name,
            "archive_url": service.settings.url,
            "archive_did": service.settings.did,
            "upstream_host": self.upstream_host,
            "retention_days": tenant.retention_days,
            "release": tenant.release,
            "created_at": tenant.created_at,
            "exchange_credential": service.exchange.has_credential
            if isinstance(service.exchange, ExchangeReader)
            else True,
        }

    def tenant(self, name: str) -> Tenant | None:
        """The tenant ``name`` as recorded on disk, or ``None``."""
        if not TENANT_NAME.match(name) or name in RESERVED_NAMES:
            return None
        return _read_tenant(tenants_root(self.data_dir) / name)

    def service(self, name: str) -> ArchiveService | None:
        """The archive of the tenant ``name``; ``None`` when there is no such tenant."""
        with self._lock:
            cached = self._services.get(name)
            tenant = self.tenant(name)
            if tenant is None:
                return None
            api_key = tenant_api_key(self.data_dir, name)
            if (
                cached is not None
                and cached[0].retention_days == tenant.retention_days
                and cached[1] == api_key
            ):
                return cached[2]
            directory = tenants_root(self.data_dir) / name
            exchange = (
                self.exchange.with_api_key(api_key)
                if isinstance(self.exchange, ExchangeReader)
                else self.exchange
            )
            service = ArchiveService(
                ArchiveSettings(
                    url=self.archive_url(name),
                    retention_seconds=float(tenant.retention_days) * DAY_SECONDS,
                ),
                exchange,
                DirectoryObjectStore(
                    directory / "objects", clock=self._clock, immutable=self.immutable
                ),
                SQLiteKeyValueStore(directory / "archive.db", clock=self._clock),
                recognized_exchanges=self.recognized_exchanges,
                clock=self._clock,
            )
            self._services[name] = (tenant, api_key, service)
            return service

    def create_tenant(
        self, name: str, retention_days: int, release: str = "", api_key: str | None = None
    ) -> tuple[Tenant, bool]:
        """``put_tenant`` in this archive's directory."""
        return put_tenant(
            self.data_dir, name, retention_days, release, api_key=api_key, clock=self._clock
        )

    def sweep(self) -> int:
        """Remove expired Proofs and expired records of every tenant."""
        removed = 0
        for tenant in list_tenants(self.data_dir):
            service = self.service(tenant.name)
            if service is None:
                continue
            if isinstance(service.objects, DirectoryObjectStore):
                removed += service.objects.sweep()
            if isinstance(service.kv, SQLiteKeyValueStore):
                service.kv.purge_expired()
        return removed

    # -- HTTP -----------------------------------------------------------------------

    async def handle(self, request: HttpRequest) -> HttpResponse:
        path = request.path
        if path == HEALTH_PATH:
            return _json(200, {"ok": True})
        if path == ADMIN_PREFIX or path.startswith(ADMIN_PREFIX + "/"):
            try:
                return self._admin(request, path[len(ADMIN_PREFIX) :])
            except TenantError as e:
                return _refusal(e.status, str(e))
        name = path.split("/", 2)[1] if path.startswith("/") else ""
        service = self.service(name) if name else None
        if service is None:
            return _refusal(404, "Not found")
        return await service.handle(request)

    def _authorized(self, request: HttpRequest) -> bool:
        if self.admin_token is None:
            return False
        scheme, _, token = (request.header("authorization") or "").partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(
            token.strip().encode("utf-8"), self.admin_token.encode("utf-8")
        )

    def _admin(self, request: HttpRequest, rest: str) -> HttpResponse:
        if self.admin_token is None:
            return _refusal(403, f"the admin API is off: {ADMIN_TOKEN_ENV} is not set")
        if not self._authorized(request):
            response = _refusal(401, "the admin API needs its bearer token")
            response.headers["www-authenticate"] = "Bearer"
            return response
        method = request.method.upper()
        if rest == "/health" and method == "GET":
            return _json(200, {"ok": True, "public_url": self.public_url})
        if rest == "/tenants" and method == "GET":
            return _json(200, {"tenants": [self.describe(t) for t in list_tenants(self.data_dir)]})
        if rest.startswith("/tenants/") and "/" not in rest[len("/tenants/") :]:
            name = check_tenant_name(rest[len("/tenants/") :])
            if method == "GET":
                tenant = self.tenant(name)
                if tenant is None:
                    return _refusal(404, f"no tenant {name}")
                return _json(200, self.describe(tenant))
            if method == "PUT":
                try:
                    body = json.loads(request.body or b"{}")
                except ValueError:
                    body = None
                if not isinstance(body, dict):
                    raise TenantError(400, "the body is a JSON object")
                release = body.get("release", "")
                if not isinstance(release, str) or len(release) > 200:
                    raise TenantError(400, "release is a string of at most 200 characters")
                api_key = body.get("exchange_api_key")
                if api_key is not None:
                    api_key = check_api_key(api_key)
                tenant, created = self.create_tenant(
                    name, body.get("retention_days", DEFAULT_RETENTION_DAYS), release, api_key
                )
                return _json(201 if created else 200, self.describe(tenant))
            response = _refusal(405, "Method not allowed; use GET or PUT")
            response.headers["allow"] = "GET, PUT"
            return response
        return _refusal(404, "Not found")


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


class CLIError(Exception):
    """A usage or configuration error (exit status 2)."""


def _setting(args: argparse.Namespace, name: str, env: str, required: bool = True) -> str:
    value = getattr(args, name, None) or os.environ.get(env, "")
    if required and not value:
        raise CLIError(f"--{name.replace('_', '-')} (or {env}) is required")
    return str(value)


def archive_from_args(args: argparse.Namespace) -> LocalArchive:
    """The archive ``serve`` runs, from its arguments and the environment."""
    exchange_url = _setting(args, "exchange_url", "ATP_EXCHANGE_URL")
    base = _setting(args, "system_uri_base", "ATP_ARCHIVE_SYSTEM_URI_BASE", required=False)
    recognized = list(args.recognized_exchange or []) + [
        e.strip()
        for e in os.environ.get("ATP_ARCHIVE_RECOGNIZED_EXCHANGES", "").split(",")
        if e.strip()
    ]
    try:
        return LocalArchive(
            _setting(args, "data_dir", "ATP_ARCHIVE_DATA_DIR"),
            _setting(args, "public_url", "ATP_ARCHIVE_PUBLIC_URL"),
            ExchangeReader(exchange_url, system_uri_base=base or None),
            admin_token=os.environ.get(ADMIN_TOKEN_ENV) or None,
            recognized_exchanges=recognized,
            immutable=bool(args.immutable),
        )
    except ValueError as e:
        raise CLIError(str(e)) from e


def _sweeper(archive: LocalArchive, interval: float, stop: threading.Event) -> None:
    while True:
        try:
            removed = archive.sweep()
            if removed:
                logger.info(f"removed {removed} expired Proofs")
        except Exception:
            logger.exception("sweeping expired Proofs failed")
        if stop.wait(interval):
            return


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn  # noqa: F401  (the serve extra)
    except ImportError:
        raise CLIError(
            "serve needs an ASGI server: pip install 'atp-python[serve]' (uvicorn), or mount "
            "atp.construct.asgi(LocalArchive(...)) on another"
        ) from None
    from atp.construct.app import asgi

    archive = archive_from_args(args)
    public = urlsplit(archive.public_url)
    port = args.port or public.port or (443 if public.scheme == "https" else 80)
    tls = bool(args.ssl_certfile)
    if public.scheme == "https" and not tls:
        print(
            f"{PROG}: the public url is https: this process serves plain HTTP, so terminate "
            "TLS 1.3 with X25519MLKEM768 (spec §7.7) in front of it, or pass --ssl-certfile",
            file=sys.stderr,
        )
    elif not tls and args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"{PROG}: warning: listening on {args.host} without TLS; publish the port on "
            "this computer's loopback address only",
            file=sys.stderr,
        )
    if archive.admin_token is None:
        print(
            f"{PROG}: the admin API is off ({ADMIN_TOKEN_ENV} is not set): create tenants "
            f"with `{PROG} tenant add`",
            file=sys.stderr,
        )
    stop = threading.Event()
    if args.sweep_interval > 0:
        threading.Thread(
            target=_sweeper, args=(archive, float(args.sweep_interval), stop), daemon=True
        ).start()
    tenants = list_tenants(archive.data_dir)
    print(
        f"Serving the Proof archives of {len(tenants)} tenant(s) at "
        f"{archive.public_url}/<tenant>/{ARCHIVE_SEGMENT} (listening on {args.host}:{port}; "
        f"data in {archive.data_dir})"
    )
    try:
        server = uvicorn_server(
            asgi(archive),
            host=args.host,
            port=port,
            certfile=args.ssl_certfile,
            keyfile=args.ssl_keyfile,
            log_level=args.log_level,
            lifespan="on",
        )
    except (TransportSecurityError, OSError, ssl.SSLError) as e:
        stop.set()
        raise CLIError(f"cannot serve TLS: {e}") from e
    try:
        server.run()
    finally:
        stop.set()
    return 0 if getattr(server, "started", True) else 1


def _print_tenant(tenant: Tenant, public_url: str) -> None:
    where = f"{public_url}/{tenant.name}/{ARCHIVE_SEGMENT}" if public_url else tenant.name
    print(f"{where}  retention {tenant.retention_days} days  created {tenant.created_at}")


def cmd_tenant_add(args: argparse.Namespace) -> int:
    public_url = _setting(args, "public_url", "ATP_ARCHIVE_PUBLIC_URL", required=False)
    try:
        if public_url:
            public_url = check_public_url(public_url)
        api_key = None
        if args.exchange_api_key_file:
            try:
                api_key = Path(args.exchange_api_key_file).expanduser().read_text()
            except OSError as e:
                raise CLIError(f"cannot read --exchange-api-key-file: {e.strerror}") from e
        tenant, created = put_tenant(
            _setting(args, "data_dir", "ATP_ARCHIVE_DATA_DIR"),
            args.name,
            args.retention_days,
            api_key=api_key,
        )
    except (TenantError, ValueError) as e:
        raise CLIError(str(e)) from e
    print("Created" if created else "Exists:", end=" ")
    _print_tenant(tenant, public_url)
    return 0


def cmd_tenant_list(args: argparse.Namespace) -> int:
    public_url = _setting(args, "public_url", "ATP_ARCHIVE_PUBLIC_URL", required=False)
    for tenant in list_tenants(_setting(args, "data_dir", "ATP_ARCHIVE_DATA_DIR")):
        _print_tenant(tenant, public_url.rstrip("/"))
    return 0


def cmd_sweep(args: argparse.Namespace) -> int:
    removed = 0
    data_dir = _setting(args, "data_dir", "ATP_ARCHIVE_DATA_DIR")
    for tenant in list_tenants(data_dir):
        directory = tenants_root(data_dir) / tenant.name
        removed += DirectoryObjectStore(directory / "objects").sweep()
        kv = SQLiteKeyValueStore(directory / "archive.db")
        kv.purge_expired()
        kv.close()
    print(f"Removed {removed} expired Proof(s).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="The Proof archive of local Constructs on one computer, without a cloud: "
        "development and tests. Proofs are files in a directory; see "
        "atp.construct.archive_local for what that does and does not protect.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--data-dir", help="where tenants are kept (or ATP_ARCHIVE_DATA_DIR)")
        p.add_argument(
            "--public-url",
            help="where clients reach the archive, e.g. http://localhost:8090 "
            "(or ATP_ARCHIVE_PUBLIC_URL); plain http on a loopback address only",
        )

    serve = sub.add_parser(
        "serve",
        help="serve every tenant's archive",
        description="Serve {public-url}/<tenant>/archive for every tenant under --data-dir. "
        f"With {ADMIN_TOKEN_ENV} set, the admin API (/_admin/tenants/<tenant>) creates "
        "tenants for an Exchange's local hosting provider.",
    )
    common(serve)
    serve.add_argument("--exchange-url", help="the Exchange (or ATP_EXCHANGE_URL)")
    serve.add_argument(
        "--system-uri-base",
        help="the base of the Exchange's System URIs when it is not --exchange-url "
        "(or ATP_ARCHIVE_SYSTEM_URI_BASE)",
    )
    serve.add_argument(
        "--recognized-exchange",
        action="append",
        metavar="URI",
        help="a further Exchange whose systems may challenge (repeatable)",
    )
    serve.add_argument("--host", default="127.0.0.1", help="listen address (default 127.0.0.1)")
    serve.add_argument("--port", type=int, help="listen port (default: the public url's)")
    serve.add_argument(
        "--ssl-certfile",
        metavar="PATH",
        help="serve TLS 1.3 with X25519MLKEM768 only (spec §7.7) with this certificate "
        "chain (PEM); without it, plain HTTP for this computer's loopback address",
    )
    serve.add_argument("--ssl-keyfile", metavar="PATH", help="its private key (PEM)")
    serve.add_argument(
        "--immutable",
        action="store_true",
        help="also set the user-immutable file flag on stored Proofs (macOS, BSD)",
    )
    serve.add_argument(
        "--sweep-interval",
        type=float,
        default=DEFAULT_SWEEP_SECONDS,
        help="seconds between removals of expired Proofs (default 3600; 0: never)",
    )
    serve.add_argument("--log-level", default="info")
    serve.set_defaults(run=cmd_serve)

    tenant = sub.add_parser("tenant", help="create or list tenants without the admin API")
    tenant_sub = tenant.add_subparsers(dest="tenant_command", required=True)
    add = tenant_sub.add_parser("add", help="create a tenant (a running archive serves it)")
    common(add)
    add.add_argument("name")
    add.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS)
    add.add_argument(
        "--exchange-api-key-file",
        metavar="PATH",
        help="a file holding the organization's Exchange API key, with which the tenant "
        "reads the key histories and system records it verifies (spec v0.3 §4.6); "
        "without one, the tenant refuses every upload and Challenge",
    )
    add.set_defaults(run=cmd_tenant_add)
    listing = tenant_sub.add_parser("list", help="list the tenants")
    common(listing)
    listing.set_defaults(run=cmd_tenant_list)

    sweep = sub.add_parser("sweep", help="remove expired Proofs now")
    common(sweep)
    sweep.set_defaults(run=cmd_sweep)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        return int(args.run(args))
    except CLIError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())


__all__ = [
    "ADMIN_TOKEN_ENV",
    "DirectoryObjectStore",
    "LocalArchive",
    "Tenant",
    "TenantError",
    "check_api_key",
    "check_public_url",
    "list_tenants",
    "main",
    "put_tenant",
    "put_tenant_api_key",
    "tenant_api_key",
]
