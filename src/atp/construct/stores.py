"""
The SDK's stores over the Construct's ports.

``KVReplayCache`` is the nonce cache of signed requests (§7.5 check 4, §13.4) in a
``KeyValueStore``: each (issuer, nonce) is claimed with a create-only write that
expires with the request, so two instances receiving the same request cannot both
accept it. ``ObjectProofStore`` keeps the Construct's Proofs in an ``ObjectStore``
under a retention lock until each Proof's ``expires_at`` (§5.1) and answers
Challenges with each Proof exactly as recorded (§12.2). A Proof cited as evidence by an
assessment its Task filed is kept longer (``retain``, spec v0.3 §5.1): the later end is
recorded in the index beside the Proof (``retained_until``, the index item kept that
long plus the tombstone) and the object's lock is moved to it, the object unchanged.

With an index (a ``KeyValueStore``), whether a Proof exists and when it expires is
read from the index, never inferred from the object store: an object store may be
unable to tell a missing object from a forbidden one (S3 answers ``AccessDenied``
for a missing key to a principal without ``s3:ListBucket``, which a Construct
sharing its organization's bucket is not granted).

``TokenStore`` keeps the bearer tokens the Construct issues to agents that are not
ATP-compliant (spec v0.3 §7.5, token access) in a ``KeyValueStore`` — SQLite locally,
DynamoDB on AWS — under the SHA-256 hash of each token only: ``token:<hash>`` holds the
Task the token is bound to, the permitted ``[{cmd, pol}]``, the principal's label for the
agent, whether the token is valid on the lenient address, and its expiry (also the
item's ``expires_at``). The token itself is returned once, when it is issued, and never
stored or recorded.

``StreamStore`` keeps each message of a stream the Construct forwards before it is
forwarded (spec v0.3 §7.8, record before forward), in the ``KeyValueStore``:
``stream:<task>`` holds what is needed to commit the Task without its caller (the Task
``R``, the previous use, the recorded invocation) and its lease, ``stream:<task>:<n>``
the ``n``-th entry of ``outcome.stream`` (split over ``stream:<task>:<n>.<k>`` when
large), and ``streams`` the Tasks whose streams are open. Only create-only and
conditional writes and single-item reads are used (the hosted runtime's role has
``GetItem`` and ``PutItem`` only). A stream still open when its lease ends belongs to
a Construct that stopped: it is committed as interrupted from the stored entries
(``Construct.recover_streams``).
"""

import hashlib
import json
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from atp.construct.ports import ConditionFailedError, KeyValueStore, ObjectStore
from atp.core.exceptions import ATPProofExpiredError, ATPStorageError
from atp.core.identity import split_did_url
from atp.core.keys import b64url_encode
from atp.core.models import Proof
from atp.core.signed_requests import InvalidSignedRequestError
from atp.core.storage import ProofStore, proof_from_record

NONCE_PREFIX = "nonce:"
PROOF_PREFIX = "proofs/"
PROOF_INDEX_PREFIX = "proof:"
# A later end of retention recorded before the Proof is saved (§5.1): applied by save.
PROOF_RETAIN_PREFIX = "proof-retain:"
# How long the index remembers a Proof after its expires_at, so that a Challenge
# then is answered -32002 (expired) rather than -32001 (never existed), §12.2.
TOMBSTONE_SECONDS = 90 * 86400


class KVReplayCache:
    """A ``ReplayCache`` (``atp.core.signed_requests``) in a ``KeyValueStore``."""

    def __init__(self, kv: KeyValueStore):
        self.kv = kv

    @staticmethod
    def _key(iss: str, nonce: bytes) -> str:
        return f"{NONCE_PREFIX}{split_did_url(iss)[0]}:{b64url_encode(nonce)}"

    def seen(self, iss: str, nonce: bytes, now: float) -> bool:
        return self.kv.get(self._key(iss, nonce)) is not None

    def record(self, iss: str, nonce: bytes, exp: float, now: float) -> None:
        """Claim the nonce until ``exp``; a concurrent claim of the same nonce loses."""
        try:
            self.kv.put(self._key(iss, nonce), {"exp": exp}, expect=None, expires_at=exp)
        except ConditionFailedError:
            raise InvalidSignedRequestError("nonce replayed", check="nonce") from None


def _expires_at(record: dict[str, Any]) -> datetime:
    value = datetime.fromisoformat(record["storage"]["expires_at"].replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def retention_end(record: dict[str, Any]) -> float:
    """
    The end of retention of an indexed Proof, in seconds: the later of its
    ``expires_at`` (the Proof's ``storage.expires_at``) and the ``retained_until`` an
    assessment citing it as evidence restarted (spec v0.3 §5.1).
    """
    end = float(record["expires_at"])
    later = record.get("retained_until")
    return max(end, float(later)) if later is not None else end


class ObjectProofStore(ProofStore):
    """
    A ``ProofStore`` in an ``ObjectStore``: the object ``<prefix><task_id>``, written
    once (``prefix`` is ``proofs/`` by default; ``proofs/<construct-id>/`` when the
    Constructs of an organization share a bucket).

    ``index``: a ``KeyValueStore`` that records each saved Proof under
    ``proof:<task_id>`` with its ``expires_at`` and the version the object store
    wrote (``version``, when the store keeps versions), kept for
    ``tombstone_seconds`` after it. With an index, the index alone answers whether
    a Proof exists and whether it has expired; the object store is read only for a
    Proof the index holds and has not expired, and by the recorded version, so a
    delete marker laid over a locked version does not hide the Proof. A record
    without a version (written before versions were recorded) is read by key
    alone. Without an index, the object store answers (it must then return ``None``
    for a missing object).

    Proofs are deleted by the object store's lifecycle after their retention lock
    ends, never by the runtime; ``delete`` is refused and ``list`` is not offered.
    A Challenge for a deleted Proof is answered from the index's tombstone, else
    from the commit at the Exchange (``ChallengeHandler``).
    """

    def __init__(
        self,
        objects: ObjectStore,
        index: KeyValueStore | None = None,
        *,
        prefix: str = PROOF_PREFIX,
        tombstone_seconds: float = TOMBSTONE_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        self.objects = objects
        self.index = index
        self.prefix = prefix
        self.tombstone_seconds = tombstone_seconds
        self._clock = clock

    def key(self, task_id: str) -> str:
        """The object key of the Proof of ``task_id``."""
        return f"{self.prefix}{task_id}"

    @staticmethod
    def index_key(task_id: str) -> str:
        return f"{PROOF_INDEX_PREFIX}{task_id}"

    async def save(self, proof: Proof) -> None:
        until = (
            proof.expires_at if proof.expires_at.tzinfo else proof.expires_at.replace(tzinfo=UTC)
        )
        later = self._pending_retention(proof.task_id)
        lock = (
            datetime.fromtimestamp(later, tz=UTC)
            if later is not None and later > until.timestamp()
            else until
        )
        try:
            version = self.objects.put(
                self.key(proof.task_id),
                proof.model_dump_json().encode("utf-8"),
                retain_until=lock,
            )
            if self.index is not None:
                expires_at = until.timestamp()
                record: dict[str, Any] = {"key": self.key(proof.task_id), "expires_at": expires_at}
                if version is not None:
                    record["version"] = version
                if lock is not until:
                    record["retained_until"] = lock.timestamp()
                self.index.put(
                    self.index_key(proof.task_id),
                    record,
                    expect=None,
                    expires_at=retention_end(record) + self.tombstone_seconds,
                )
        except ConditionFailedError as e:
            raise ATPStorageError(f"Proof {proof.task_id} is already stored") from e

    def _pending_retention(self, task_id: str) -> float | None:
        if self.index is None:
            return None
        item = self.index.get(PROOF_RETAIN_PREFIX + task_id)
        return float(item.value["until"]) if item is not None else None

    async def retain(self, task_id: str, until: datetime) -> None:
        """
        Keep the Proof of ``task_id`` at least until ``until`` (spec v0.3 §5.1): the
        index records the later end beside the Proof (``retained_until``; the item is
        kept that long plus the tombstone), and the object's lock is moved to it
        (``ObjectStore.extend_retention``), the object's bytes unchanged. Before the
        Proof is saved, the end is kept under ``proof-retain:<task_id>`` and ``save``
        applies it. Without an index, only the object's lock is moved.
        """
        at = (until if until.tzinfo else until.replace(tzinfo=UTC)).timestamp()
        if self.index is None:
            self._extend_object(task_id, at, None)
            return
        for _ in range(16):
            item = self.index.get(self.index_key(task_id))
            if item is None:
                self._record_pending(task_id, at)
                if self.index.get(self.index_key(task_id)) is None:
                    return
                continue  # saved meanwhile: record it on the Proof's own item
            record = dict(item.value)
            if at <= retention_end(record):
                return
            self._extend_object(task_id, at, record.get("version"))
            record["retained_until"] = at
            try:
                self.index.put(
                    self.index_key(task_id),
                    record,
                    expect=item.version,
                    expires_at=at + self.tombstone_seconds,
                )
                return
            except ConditionFailedError:
                continue
        raise ATPStorageError(f"the index record of {task_id} stayed contended")

    def _record_pending(self, task_id: str, at: float) -> None:
        assert self.index is not None
        key = PROOF_RETAIN_PREFIX + task_id
        for _ in range(16):
            item = self.index.get(key)
            if item is not None and float(item.value["until"]) >= at:
                return
            try:
                self.index.put(
                    key,
                    {"until": at},
                    expect=item.version if item is not None else None,
                    expires_at=at + self.tombstone_seconds,
                )
                return
            except ConditionFailedError:
                continue
        raise ATPStorageError(f"the later retention of {task_id} stayed contended")

    def _extend_object(self, task_id: str, at: float, version: Any) -> None:
        extend = getattr(self.objects, "extend_retention", None)
        if extend is None:
            raise ATPStorageError(f"{type(self.objects).__name__} cannot extend a retention lock")
        try:
            extend(
                self.key(task_id),
                datetime.fromtimestamp(at, tz=UTC),
                version=str(version) if version else None,
            )
        except KeyError as e:
            raise ATPStorageError(f"the Proof of {task_id} is no longer held") from e

    async def retained_until(self, task_id: str) -> datetime | None:
        indexed = self._indexed(task_id)
        later = indexed.get("retained_until") if indexed is not None else None
        if later is None:
            later = self._pending_retention(task_id)
        return datetime.fromtimestamp(float(later), tz=UTC) if later is not None else None

    def stored_bytes(self, task_id: str) -> bytes | None:
        """
        The Proof of ``task_id`` exactly as stored: the bytes ``get_record`` parses
        and a Challenge is answered from (§12.2). ``None`` when absent.
        """
        indexed = self._indexed(task_id)
        if indexed is None:
            return self.objects.get(self.key(task_id))
        return self._read(task_id, indexed)

    def _indexed(self, task_id: str) -> dict[str, Any] | None:
        if self.index is None:
            return None
        item = self.index.get(self.index_key(task_id))
        return item.value if item is not None else None

    def _indexed_expiry(self, task_id: str) -> float | None:
        indexed = self._indexed(task_id)
        return retention_end(indexed) if indexed is not None else None

    def _read(self, task_id: str, indexed: dict[str, Any]) -> bytes | None:
        """The object of an indexed Proof: the recorded version, else the current one."""
        version = indexed.get("version")
        if version:
            return self.objects.get(self.key(task_id), version=str(version))
        return self.objects.get(self.key(task_id))

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        if self.index is not None:
            indexed = self._indexed(task_id)
            if indexed is None:
                return None
            if retention_end(indexed) < self._clock():
                raise ATPProofExpiredError(f"Proof for task {task_id} has expired")
            data = self._read(task_id, indexed)
            if data is None:
                raise ATPStorageError(f"Proof {task_id} is indexed but its object is missing")
            stored: dict[str, Any] = json.loads(data)
            return stored
        data = self.objects.get(self.key(task_id))
        if data is None:
            return None
        record: dict[str, Any] = json.loads(data)
        if _expires_at(record) < datetime.now(UTC):
            raise ATPProofExpiredError(f"Proof for task {task_id} has expired")
        return record

    async def get(self, task_id: str) -> Proof | None:
        record = await self.get_record(task_id)
        return proof_from_record(record) if record is not None else None

    async def expired_at(self, task_id: str) -> datetime | None:
        """The end of retention of an indexed Proof whose retention has ended (§12.2):
        a retention an assessment citing it as evidence restarted included (§5.1)."""
        expires_at = self._indexed_expiry(task_id)
        if expires_at is None or expires_at >= self._clock():
            return None
        return datetime.fromtimestamp(expires_at, tz=UTC)

    async def delete(self, task_id: str) -> None:
        raise ATPStorageError("Proofs are retained under a retention lock and not deleted")

    async def list(self) -> list[str]:
        raise ATPStorageError("The object store is not listed by the runtime")


TOKEN_PREFIX = "token:"
TOKEN_BYTES = 32  # 256 random bits (§7.5, token access)
TOKEN_MARK = "atp_"  # makes a leaked token recognizable to secret scanners


def token_hash(token: str) -> str:
    """The hash under which a token is stored: ``sha256:`` and the hex digest."""
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()


class TokenStore:
    """Bearer tokens in a ``KeyValueStore``, stored only as hashes (see module docstring)."""

    def __init__(self, kv: KeyValueStore, *, clock: Callable[[], float] = time.time):
        self.kv = kv
        self._clock = clock

    @staticmethod
    def key(digest: str) -> str:
        return f"{TOKEN_PREFIX}{digest}"

    def issue(
        self,
        *,
        task_id: str,
        permitted: list[dict[str, Any]],
        label: str,
        lenient: bool,
        expires_at: float,
    ) -> tuple[str, str]:
        """
        Issue a token bound to ``task_id``; returns ``(token, hash)``. Only the hash
        is stored, with the token's record, until ``expires_at``.
        """
        token = TOKEN_MARK + secrets.token_urlsafe(TOKEN_BYTES)
        digest = token_hash(token)
        record = {
            "task_id": task_id,
            "permitted": permitted,
            "label": label,
            "lenient": bool(lenient),
            "expires_at": expires_at,
        }
        self.kv.put(self.key(digest), record, expect=None, expires_at=expires_at)
        return token, digest

    def lookup(self, token: str) -> tuple[str, dict[str, Any]] | None:
        """``(hash, record)`` of an issued, unexpired token; ``None`` otherwise."""
        if not isinstance(token, str) or not token:
            return None
        digest = token_hash(token)
        item = self.kv.get(self.key(digest))
        if item is None or float(item.value.get("expires_at", 0)) <= self._clock():
            return None
        return digest, item.value


STREAM_PREFIX = "stream:"
STREAM_REGISTRY = "streams"
STREAM_PIECE = 100_000  # characters of an entry's JSON per item (DynamoDB: 400 KB)
STREAM_RETAIN_SECONDS = 86400  # stream items outlive their lease by a day


class StreamStore:
    """Streams being forwarded, message by message, in a ``KeyValueStore``."""

    def __init__(
        self, kv: KeyValueStore, *, clock: Callable[[], float] = time.time, attempts: int = 64
    ):
        self.kv = kv
        self._clock = clock
        self.attempts = attempts

    def _update_registry(self, change: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        for _ in range(self.attempts):
            item = self.kv.get(STREAM_REGISTRY)
            current = dict(item.value.get("open", {})) if item is not None else {}
            try:
                self.kv.put(
                    STREAM_REGISTRY,
                    {"open": change(current)},
                    expect=item.version if item is not None else None,
                )
                return
            except ConditionFailedError:
                continue
        raise ATPStorageError("the register of open streams stayed contended")

    def begin(self, task_id: str, header: dict[str, Any], lease_until: float) -> None:
        """Open the stream of ``task_id``, committable alone until ``lease_until``."""
        expires = lease_until + STREAM_RETAIN_SECONDS
        self.kv.put(
            STREAM_PREFIX + task_id,
            {**header, "lease_until": lease_until},
            expect=None,
            expires_at=expires,
        )
        self._update_registry(lambda current: {**current, task_id: lease_until})

    def header(self, task_id: str) -> dict[str, Any] | None:
        item = self.kv.get(STREAM_PREFIX + task_id)
        return item.value if item is not None else None

    def append(self, task_id: str, index: int, entry: dict[str, Any], lease_until: float) -> None:
        """Store the ``index``-th entry (from 0) durably; create-only."""
        data = json.dumps(entry, separators=(",", ":"))
        pieces = [data[i : i + STREAM_PIECE] for i in range(0, len(data), STREAM_PIECE)] or [""]
        expires = lease_until + STREAM_RETAIN_SECONDS
        key = f"{STREAM_PREFIX}{task_id}:{index}"
        for k, piece in enumerate(pieces[1:], start=1):
            self.kv.put(f"{key}.{k}", {"data": piece}, expect=None, expires_at=expires)
        self.kv.put(
            key, {"data": pieces[0], "pieces": len(pieces)}, expect=None, expires_at=expires
        )

    def entries(self, task_id: str) -> list[dict[str, Any]]:
        """The stored entries, in order."""
        found: list[dict[str, Any]] = []
        while True:
            key = f"{STREAM_PREFIX}{task_id}:{len(found)}"
            item = self.kv.get(key)
            if item is None:
                return found
            data = str(item.value.get("data", ""))
            for k in range(1, int(item.value.get("pieces", 1))):
                piece = self.kv.get(f"{key}.{k}")
                if piece is None:
                    raise ATPStorageError(f"a piece of {key} is missing")
                data += str(piece.value.get("data", ""))
            found.append(json.loads(data))

    def finish(self, task_id: str) -> None:
        """The stream's Task is committed: it is no longer open."""
        self._update_registry(lambda current: {k: v for k, v in current.items() if k != task_id})

    def open(self) -> dict[str, float]:
        """The open streams: ``{task_id: lease_until}``."""
        item = self.kv.get(STREAM_REGISTRY)
        return {str(k): float(v) for k, v in (item.value.get("open", {}) if item else {}).items()}


__all__ = [
    "PROOF_PREFIX",
    "PROOF_RETAIN_PREFIX",
    "retention_end",
    "STREAM_PREFIX",
    "StreamStore",
    "KVReplayCache",
    "ObjectProofStore",
    "TOKEN_PREFIX",
    "TokenStore",
    "token_hash",
]
