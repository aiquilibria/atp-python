"""
Ports of the Construct runtime — the interfaces a backend implements.

The runtime is vendor-neutral: it depends only on these ports, and a backend
(``atp.construct.local``, ``atp.construct.aws``) supplies them.

===================  =====================================================================
``KeyValueStore``    items with versions and conditional writes: the state of each Task
                     the Construct opens (and the calls served within it), the commit
                     state of each Task it records, and the nonce cache of signed
                     requests (§7.5, §8.5)
``ObjectStore``      create-only objects with a retention lock: the Proofs (§5.1)
``SecretStore``      credentials the Construct holds for services that are not
                     ATP-compliant, which it proxies (§4.3)
``Signer``           the registered ML-DSA-65 key (``atp.core.keys.Signer``, §4.6)
``Scheduler``        optional: one-time events, to close Tasks whose agent never
                     returns, to commit what the Exchange did not accept in time, to
                     recover streams a stopped process left, and to check omissions
                     again (§7.8, §8.5, §9.5)
===================  =====================================================================

Inbound, the platform hands the runtime one ``HttpRequest`` per call and takes back
an ``HttpResponse`` (``ConstructApp.handle``), and delivers scheduled events to
``ConstructApp.handle_event``; the runtime keeps no state between calls outside
these ports.

Ports are synchronous. The runtime is asynchronous for its network calls (the
Exchange, agents, services); a backend's blocking calls are short, and a
serverless platform runs one request per instance.
"""

from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from atp.core.exceptions import ATPError
from atp.core.keys import Signer


class ConditionFailedError(ATPError):
    """A conditional write found the item absent, present, or at another version."""


@dataclass(frozen=True)
class Item:
    """A stored value and its version (1 for a new item, +1 on each write)."""

    value: dict[str, Any]
    version: int


class KeyValueStore(Protocol):
    """
    Items with versions and conditional writes.

    ``put`` with ``expect=None`` creates the item only if it is absent (or its
    ``expires_at`` has passed); with ``expect=n`` it replaces the item only if its
    version is ``n``. Either way it returns the new version or raises
    ``ConditionFailedError``. ``get`` treats an item whose ``expires_at`` has passed as
    absent. ``expires_at`` is in seconds since the epoch.
    """

    def get(self, key: str) -> Item | None: ...

    def put(
        self,
        key: str,
        value: dict[str, Any],
        *,
        expect: int | None,
        expires_at: float | None = None,
    ) -> int: ...


@dataclass(frozen=True)
class StoredObject:
    """An object's bytes and the version they were read from (``None`` in a store
    without versions)."""

    data: bytes
    version: str | None = None


class ObjectStore(Protocol):
    """
    Create-only objects under a retention lock: ``put`` raises ``ConditionFailedError``
    if ``key`` exists, and the object cannot be deleted or overwritten before
    ``retain_until``. ``get`` returns ``None`` for an absent key.

    A store may keep versions (S3 under Object Lock does): what the lock keeps is
    then the version written, and a later delete can hide it from a read by key
    alone without removing it. ``put`` returns the version it wrote (``None`` in a
    store without versions), ``read`` returns the bytes with their version, and both
    reads take ``version`` to read that version, hidden or not. Whoever records an
    object records its version and reads by it.

    ``extend_retention`` moves the retention lock of ``key`` (of ``version``, in a
    store that keeps versions) to ``until`` when that is later, never earlier, and
    leaves the object's bytes as they are: a Proof cited as evidence is kept longer
    (spec v0.3 §5.1). It raises ``KeyError`` when the object is no longer held.
    """

    def put(self, key: str, data: bytes, *, retain_until: datetime) -> str | None: ...

    def extend_retention(
        self, key: str, until: datetime, *, version: str | None = None
    ) -> None: ...

    def get(self, key: str, *, version: str | None = None) -> bytes | None: ...

    def read(self, key: str, *, version: str | None = None) -> StoredObject | None: ...


class SecretStore(Protocol):
    """Credentials held for proxied services; ``get`` raises ``KeyError`` when absent."""

    def get(self, name: str) -> str: ...


class Scheduler(Protocol):
    """
    One-time events: at ``at`` (or soon after), ``event`` is delivered to
    ``ConstructApp.handle_event``. Scheduling a name again replaces the event.
    """

    def schedule(self, name: str, at: datetime, event: dict[str, Any]) -> None: ...

    def cancel(self, name: str) -> None: ...


class ArchiveError(Exception):
    """
    A Proof could not be stored in the archive. ``retryable`` is false when trying
    again cannot help (the archive refused the request, or holds another Proof for
    the Task).
    """

    def __init__(self, message: str, *, retryable: bool = True):
        super().__init__(message)
        self.retryable = retryable


class ProofArchive(Protocol):
    """
    A second store that every Proof reaches before its Proof Sketch is committed
    ("store, then commit"): a Construct on its principal's computer cannot answer
    Challenges while the computer sleeps, so its Proofs are kept, and answered for,
    elsewhere (``atp.construct.archive``).

    ``put`` stores ``proof``, the Proof of ``task_id`` exactly as the Construct stored
    it (the bytes a Challenge is answered from, §12.2), and returns only once it is
    stored. Storing the same bytes again succeeds. It raises ``ArchiveError``
    otherwise; the Construct then commits nothing for the Task until a later ``put``
    succeeds.

    An archive that answers Challenges for the Proofs it keeps also offers
    ``async retain(task_id, until: datetime)``: keep the stored Proof of ``task_id``
    at least until ``until``, unchanged (spec v0.3 §5.1, "Evidence restarts
    retention"); it raises ``ArchiveError`` when it cannot. The Construct calls it
    when it has one (``HttpProofArchive``, ``DirectoryProofArchive``).
    """

    async def put(self, task_id: str, proof: bytes) -> None: ...


@dataclass(frozen=True)
class HttpRequest:
    """One inbound call, as the platform received it."""

    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    host: str | None = None  # the hostname it arrived on (default: the Host header)
    query: str = ""  # the query string, without "?" (never logged: it may carry an id)

    @property
    def hostname(self) -> str | None:
        """The hostname the request arrived on: ``host``, else the ``Host`` header."""
        return self.host or self.header("host")

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup."""
        lower = name.lower()
        for k, v in self.headers.items():
            if k.lower() == lower:
                return v
        return None


@dataclass(frozen=True)
class HttpResponse:
    """
    The runtime's answer to one inbound call: ``body``, or, for a streamed response
    (``text/event-stream``, spec v0.3 §7.8), the chunks of ``stream`` as they come.
    A platform that stops reading (the client went away) closes ``stream``
    (``aclose``): the stream is then interrupted and its Task committed.
    """

    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=lambda: {"content-type": "application/json"})
    stream: AsyncGenerator[bytes] | None = None


__all__ = [
    "ArchiveError",
    "ConditionFailedError",
    "HttpRequest",
    "HttpResponse",
    "Item",
    "KeyValueStore",
    "ObjectStore",
    "ProofArchive",
    "Scheduler",
    "SecretStore",
    "Signer",
    "StoredObject",
]
