"""
The SDK's stores over the Construct's ports.

``KVReplayCache`` is the nonce cache of signed requests (§7.5 check 4, §13.4) in a
``KeyValueStore``: each (issuer, nonce) is claimed with a create-only write that
expires with the request, so two instances receiving the same request cannot both
accept it. ``ObjectProofStore`` keeps the Construct's Proofs in an ``ObjectStore``
under a retention lock until each Proof's ``expires_at`` (§5.1) and answers
Challenges with each Proof exactly as recorded (§12.2).
"""

import json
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
    A ``ProofStore`` in an ``ObjectStore``: ``proofs/<task_id>.json``, written once.

    Proofs are deleted by the object store's lifecycle after their retention lock
    ends, never by the runtime; ``delete`` is refused and ``list`` is not offered.
    A Challenge for a deleted Proof is answered from the commit at the Exchange
    (``ChallengeHandler``).
    """

    def __init__(self, objects: ObjectStore):
        self.objects = objects

    @staticmethod
    def key(task_id: str) -> str:
        return f"{PROOF_PREFIX}{task_id}.json"

    async def save(self, proof: Proof) -> None:
        try:
            self.objects.put(
                self.key(proof.task_id),
                proof.model_dump_json().encode("utf-8"),
                retain_until=proof.expires_at,
            )
        except ConditionFailedError as e:
            raise ATPStorageError(f"Proof {proof.task_id} is already stored") from e

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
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

    async def delete(self, task_id: str) -> None:
        raise ATPStorageError("Proofs are retained under a retention lock and not deleted")

    async def list(self) -> list[str]:
        raise ATPStorageError("The object store is not listed by the runtime")


__all__ = ["KVReplayCache", "ObjectProofStore"]
