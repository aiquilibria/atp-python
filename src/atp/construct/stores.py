"""
The SDK's stores over the Construct's ports.

``KVReplayCache`` is the nonce cache of signed requests (§7.5 check 4, §13.4) in a
``KeyValueStore``: each (issuer, nonce) is claimed with a create-only write that
expires with the request, so two instances receiving the same request cannot both
accept it. ``ObjectProofStore`` keeps the Construct's Proofs in an ``ObjectStore``
under a retention lock until each Proof's ``expires_at`` (§5.1) and answers
Challenges with each Proof exactly as recorded (§12.2).

With an index (a ``KeyValueStore``), whether a Proof exists and when it expires is
read from the index, never inferred from the object store: an object store may be
unable to tell a missing object from a forbidden one (S3 answers ``AccessDenied``
for a missing key to a principal without ``s3:ListBucket``, which a Construct
sharing its organization's bucket is not granted).
"""

import json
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


class ObjectProofStore(ProofStore):
    """
    A ``ProofStore`` in an ``ObjectStore``: the object ``<prefix><task_id>``, written
    once (``prefix`` is ``proofs/`` by default; ``proofs/<construct-id>/`` when the
    Constructs of an organization share a bucket).

    ``index``: a ``KeyValueStore`` that records each saved Proof under
    ``proof:<task_id>`` with its ``expires_at``, kept for ``tombstone_seconds``
    after it. With an index, the index alone answers whether a Proof exists and
    whether it has expired; the object store is read only for a Proof the index
    holds and has not expired. Without one, the object store answers (it must then
    return ``None`` for a missing object).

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
        try:
            self.objects.put(
                self.key(proof.task_id),
                proof.model_dump_json().encode("utf-8"),
                retain_until=until,
            )
            if self.index is not None:
                expires_at = until.timestamp()
                self.index.put(
                    self.index_key(proof.task_id),
                    {"key": self.key(proof.task_id), "expires_at": expires_at},
                    expect=None,
                    expires_at=expires_at + self.tombstone_seconds,
                )
        except ConditionFailedError as e:
            raise ATPStorageError(f"Proof {proof.task_id} is already stored") from e

    def _indexed_expiry(self, task_id: str) -> float | None:
        if self.index is None:
            return None
        item = self.index.get(self.index_key(task_id))
        return float(item.value["expires_at"]) if item is not None else None

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        if self.index is not None:
            expires_at = self._indexed_expiry(task_id)
            if expires_at is None:
                return None
            if expires_at < self._clock():
                raise ATPProofExpiredError(f"Proof for task {task_id} has expired")
            data = self.objects.get(self.key(task_id))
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
        """The expiry of an indexed Proof whose retention has ended (§12.2)."""
        expires_at = self._indexed_expiry(task_id)
        if expires_at is None or expires_at >= self._clock():
            return None
        return datetime.fromtimestamp(expires_at, tz=UTC)

    async def delete(self, task_id: str) -> None:
        raise ATPStorageError("Proofs are retained under a retention lock and not deleted")

    async def list(self) -> list[str]:
        raise ATPStorageError("The object store is not listed by the runtime")


__all__ = ["PROOF_PREFIX", "KVReplayCache", "ObjectProofStore"]
