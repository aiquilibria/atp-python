"""
The Proof archive of local Constructs: the hosting side of "store, then commit".

A Construct that runs on its member's computer, and the agents it runs there, cannot
answer Challenges while the computer sleeps. Each stores its Proofs in the
organization's hosting, before committing them (``atp.construct.archive``, the
client), and the archive answers ``atp.challenge`` for them. ``ArchiveService`` is
that archive: one HTTP application at ``{archive_url}``
(``https://<slug>.<parent>/archive`` in the hosted deployment, ``deploy/aws/HOSTED.md``)
with the DID ``did:web:<slug>.<parent>:archive``. It holds no signing key: every
answer is either a status or a stored Proof, which the challenger verifies against
the committed Proof Sketch. It holds one Exchange API key, the organization's
archive credential (``ExchangeReader``), with which it reads what it verifies: the
uploaders' and challengers' key histories and system records, which an Exchange may
serve only with its credential (an Exchange MAY require one, spec §4.6; the
AIquilibria Exchange does). It sends the credential it holds, and reads without one
when it holds none; where the Exchange then refuses, the archive refuses every upload
and Challenge it cannot verify (503, ``-32005``); it never accepts one unverified. See ``HOSTED.md`` for how the Exchange delivers it.

==============================  =====================================================
``PUT {url}/proofs/{task_id}``  store a Proof (the upload of ``HttpProofArchive`` and
                                of aiquilibria-desktop's ``HTTPArchive``)
``PUT {url}/proofs/{task_id}/retention``  keep a stored Proof longer (below)
``POST {url}``                  JSON-RPC ``atp.challenge`` for any system whose
                                Proofs are stored here (spec v0.3 §12.2)
``GET {url}/did.json``          the archive's DID document (no keys)
==============================  =====================================================

**Uploads.** The request is a signed request in the HTTP binding (§7.5):
``ATP-Invocation`` signed by the uploading system, ``aud`` and ``sub`` the archive's
DID, ``cmd`` ``/atp/proofs/put``, ``args`` the digest of the body,
``meta.atp.caller_task_id`` the ``task_id`` of the path, no delegations. The archive
runs the receiver checks of §7.5 and then requires that

- the path's ``task_id``, ``meta.atp.caller_task_id``, and the body's
  ``atp_metadata.task_id`` are equal (a version 4 UUID);
- the body's ``atp_metadata.system_uri`` is the system of ``iss``: a system stores
  Proofs only as itself (a Construct, or an agent a local Construct runs);
- ``iss`` is a system of this organization: registered at the organization's
  Exchange, not deprecated, and with this archive as its registered ``url`` (its
  challenge address). The archive reads this from the system's record
  (``GET /systems/{id}``, read with the archive's credential where it has one, §4.6, §12.1); see
  ``HOSTED.md`` for what the Exchange guarantees about that ``url``;
- the Proof's ``storage.expires_at`` is within the archive's retention.

The bytes are stored unchanged under ``proofs/<system_id>/<task_id>``, where the
object store keeps them from deletion and change until the Proof's ``expires_at``.
The same bytes again are answered ``200``; other bytes for a stored ``task_id``, or
a Proof that has already expired, ``409``.

**Keeping a Proof longer.** A system that files an assessment citing one of its
Proofs as evidence (``assessor_task_id`` and ``evidence_hash``) keeps that Proof at least
its ``proof_ttl_seconds`` from the assessment's ``recorded_at`` (spec v0.3 §5.1,
"Evidence restarts retention"). The archive is where its Proofs are kept, so it asks
the archive: ``PUT {url}/proofs/{task_id}/retention`` with the body
``{"retain_until": "<RFC 3339 timestamp>"}`` and a signed request in the HTTP binding
as for an upload, with ``cmd`` ``/atp/proofs/retain`` and ``args`` the digest of that
body. This is an operation of this archive, not an ATP method. The archive runs the
same checks of the request and of its sender, and then requires that it holds a
Proof of the Task uploaded by that system (``404`` otherwise), whose bytes it still
holds (``409`` when its retention ended and the object is gone), and that
``retain_until`` lies within its retention from now (``422``). It moves the object's
lock to ``retain_until`` (``ObjectStore.extend_retention``: on AWS,
``PutObjectRetention`` on the recorded version, which S3's lifecycle respects) and
records the later end beside the Proof (``retained_until`` in its record, whose item
is kept that long plus the tombstone); the stored bytes, and so the ``evidence_hash``
of the Proof as stored, are unchanged. An earlier date changes nothing. It answers
``200`` with ``{"task_id", "system_id", "retain_until"}``, the end of retention now.
Challenges are answered with the Proof until then, and ``-32002`` after.

**Challenges.** The Challenge names its target in the signed invocation (``aud`` and
``sub``, §10), so one address serves every system: a local Construct and its agents
register ``{archive_url}`` as their ``url``. The archive validates the challenger as
``ChallengeHandler`` does (a registered system of a recognized Exchange whose key
verifies, replay refused), applies the deployment's challenge policy, and returns the
stored bytes as the ``result``, byte for byte. An expired Proof (``-32002``) is told
from one that never existed (``-32001``) by the archive's own record of what it
stored, kept past the Proof's expiry, and after that by the target's commit at the
Exchange where the archive may read it.

Storage is two ports of the Construct runtime (``atp.construct.ports``): an
``ObjectStore`` for the bytes and a ``KeyValueStore`` for the record of each Proof
and the nonces seen; ``atp.construct.archive_aws`` binds them to S3 and DynamoDB.
"""

import asyncio
import hashlib
import json
import logging
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from atp.construct.archive import ARCHIVE_COMMAND, ARCHIVE_RETAIN_COMMAND
from atp.construct.ports import (
    ConditionFailedError,
    HttpRequest,
    HttpResponse,
    KeyValueStore,
    ObjectStore,
)
from atp.construct.stores import TOMBSTONE_SECONDS, KVReplayCache, retention_end
from atp.core.challenge import (
    CHALLENGE_DENIED,
    EXCHANGE_NOT_RECOGNIZED,
    INTERNAL_ERROR,
    INVALID_REQUEST,
    VALIDATION_UNAVAILABLE,
    ChallengeHandler,
    ChallengePolicy,
)
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.exceptions import (
    ATPCredentialRequiredError,
    ATPError,
    ATPNotFoundError,
    ATPProofExpiredError,
    ATPStorageError,
    ATPUnrecognizedExchangeError,
)
from atp.core.identity import (
    ExchangeResolver,
    did_from_system_uri,
    same_principal,
    split_did_url,
)
from atp.core.models import Proof
from atp.core.proof import is_valid_task_id
from atp.core.signed_requests import (
    INVALID_SIGNED_REQUEST,
    ReplayCache,
    RequestVerifier,
    SignedRequestError,
    from_http_headers,
)
from atp.core.storage import ProofStore, proof_from_record
from atp.core.ucan import UCANError, decode_invocation
from atp.core.verification import check_proof_hashes

logger = logging.getLogger(__name__)

# A Proof travels through API Gateway into a Lambda function as base64 (4/3 of its
# size) in an event of at most 6 MB, and back the same way in a Challenge's answer.
MAX_PROOF_BYTES = 4 * 1024 * 1024
MAX_CHALLENGE_BYTES = 64 * 1024  # a Challenge is a task_id and one signed invocation
PROOFS_PATH = "/proofs/"
RETENTION_SUFFIX = "/retention"
MAX_RETENTION_BYTES = 1024  # {"retain_until": "<timestamp>"}
DID_DOCUMENT_PATH = "/did.json"
SYSTEM_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# How long a system's record is reused: a removed Construct (its system
# deprecated at the Exchange) stops uploading within this time.
RECORD_TTL_SECONDS = 60.0

# Refusals of an upload that are not a failed §7.5 check (those carry -32006 etc.).
NOT_FOUND = "not_found"
BAD_REQUEST = "bad_request"
TOO_LARGE = "proof_too_large"
NOT_A_MEMBER = "not_a_system_of_this_organization"
NOT_THE_UPLOADER = "not_the_uploader"
CONFLICT = "conflict"
BEYOND_RETENTION = "beyond_retention"
UNAVAILABLE = "unavailable"


class ProofConflictError(ATPError):
    """Other bytes are stored for the Task, or its Proof has expired."""


class ProofGoneError(ATPError):
    """The archive holds no Proof of the Task (``held`` false) or no longer its bytes."""

    def __init__(self, message: str, *, held: bool):
        super().__init__(message)
        self.held = held


class ArchiveRefusedError(Exception):
    """An upload the archive refuses: the HTTP ``status`` and the error ``code``."""

    def __init__(self, status: int, code: int | str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code


def archive_did(url: str) -> str:
    """The did:web DID of the archive at ``url`` (``https://host/archive`` →
    ``did:web:host:archive``)."""
    return did_from_system_uri(url)


@dataclass(frozen=True)
class ArchiveSettings:
    """
    ``url``: the archive's address, as clients and registrations name it.
    ``did``: its DID, the ``aud`` of uploads (default: the did:web DID of ``url``).
    ``retention_seconds``: how long the object store keeps a Proof after it is
    written; an upload whose ``storage.expires_at`` lies beyond it is refused.
    """

    url: str
    did: str = ""
    retention_seconds: float = 31 * 86400.0
    max_proof_bytes: int = MAX_PROOF_BYTES
    tombstone_seconds: float = TOMBSTONE_SECONDS

    def __post_init__(self) -> None:
        url = self.url.rstrip("/")
        if not urlsplit(url).hostname:
            raise ValueError(f"not an archive url: {self.url!r}")
        object.__setattr__(self, "url", url)
        object.__setattr__(self, "did", self.did or archive_did(url))

    @property
    def path(self) -> str:
        """The path the archive is served at (``/archive``)."""
        return urlsplit(self.url).path.rstrip("/")

    @property
    def host(self) -> str:
        """The host the archive is served on, with its port when the url has one."""
        return urlsplit(self.url).netloc.lower()


NO_CREDENTIAL = (
    "the archive holds no Exchange credential and its Exchange serves key histories and "
    "system records only with one (an Exchange MAY require it, spec §4.6), so nothing "
    "can be verified; give the archive its organization's archive API key"
)


class ExchangeReader(ATPClient):
    """
    The organization's Exchange as the archive reads it: key histories and system
    records (spec §4.6, §12.1), read with ``api_key``, the archive's Exchange
    credential (``Authorization: Bearer <api_key>``). It holds no signing key.

    Without ``api_key`` it reads without a credential: an Exchange that serves these
    reads openly answers them (whether it requires its credential is the Exchange's
    choice, spec §4.6), and one that requires it (the AIquilibria Exchange) refuses
    them (401), which raises ``ATPCredentialRequiredError``: the archive then refuses
    what it cannot verify.

    ``system_uri_base``: the base of the Exchange's System URIs (and so of its
    systems' DIDs) when it differs from ``exchange_url``.
    """

    def __init__(
        self,
        exchange_url: str,
        *,
        system_uri_base: str | None = None,
        timeout: int = 10,
        tls_context: Any = None,
        api_key: str | None = None,
    ):
        super().__init__(
            ATPConfig(
                # ATPConfig requires a key; "-" stands for none and is never sent.
                api_key=api_key or "-",
                exchange_url=exchange_url.rstrip("/"),
                commit_timeout=timeout,
                tls_context=tls_context,
            )
        )
        self._api_key = api_key or None
        self._signing_key = None
        self._base = (system_uri_base or exchange_url).rstrip("/")
        self._public: httpx.AsyncClient | None = None
        self._public_loop: asyncio.AbstractEventLoop | None = None
        # Set once the Exchange refuses the key (401, 403): it was revoked or
        # rotated, and whoever built this reader may read the key again.
        self.refused = False

    def __repr__(self) -> str:  # never the key
        return (
            f"{type(self).__name__}({self.config.exchange_url!r}, credential={self.has_credential})"
        )

    @property
    def has_credential(self) -> bool:
        """Whether this reader holds an Exchange credential."""
        return self._api_key is not None

    def with_api_key(self, api_key: str | None) -> ExchangeReader:
        """The same Exchange read with another credential (``None``: none)."""
        return ExchangeReader(
            self.config.exchange_url or "",
            system_uri_base=self._base,
            timeout=self.config.commit_timeout,
            tls_context=self.config.tls_context,
            api_key=api_key,
        )

    def exchange_base_uri(self) -> str:
        return self._base

    async def __aenter__(self) -> ExchangeReader:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._public is not None:
            await self._public.aclose()

    def _get_client(self) -> httpx.AsyncClient:
        try:
            loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._public is None or self._public.is_closed or self._public_loop is not loop:
            url = self.config.exchange_url or ""
            self._public = httpx.AsyncClient(
                base_url=url,
                timeout=self.config.commit_timeout,
                verify=self.tls_verify(url),
                headers={"Authorization": f"Bearer {self._api_key}"} if self._api_key else {},
                event_hooks={"response": [self._note_refusal]},
            )
            self._public_loop = loop
        return self._public

    async def _note_refusal(self, response: httpx.Response) -> None:
        if response.status_code in (401, 403):
            self.refused = True

    async def _get_json(self, path: str, what: str) -> Any:
        try:
            return await super()._get_json(path, what)
        except ATPCredentialRequiredError:
            if self._api_key is None:
                raise ATPCredentialRequiredError(NO_CREDENTIAL) from None
            raise

    async def get_system(self, system_id: str) -> Any:
        try:
            return await super().get_system(system_id)
        except ATPCredentialRequiredError:
            if self._api_key is None:
                raise ATPCredentialRequiredError(NO_CREDENTIAL) from None
            raise

    async def get_public_system(self, system_uri: str) -> Any:
        raise ATPCredentialRequiredError(
            f"the archive reads no system without a credential: {system_uri}"
        )

    async def get_public_key_history(self, system_uri: str) -> Any:
        raise ATPCredentialRequiredError(
            f"the archive reads no keys without a credential: {system_uri}"
        )

    async def public_record(self, system_id: str) -> dict[str, Any]:
        """
        The record of a system (``GET /systems/{id}``, read with the archive's
        credential): ``system_uri``, ``did``, ``type``, ``name``, ``url``,
        ``proof_ttl_seconds``, ``status``.

        Raises:
            ATPCredentialRequiredError: If the archive holds no credential, or the
                Exchange refuses it
            ATPNotFoundError: If the system is not registered
            ATPError: If the Exchange cannot be reached or answers otherwise
        """
        record = await self._get_json(
            f"/api/v1/systems/{quote(system_id, safe='')}", f"System {system_id}"
        )
        if not isinstance(record, dict):
            raise ATPError(f"Invalid system record of {system_id}")
        return record


# The name of v0.2 and early v0.3, when these reads were served without a credential.
PublicExchange = ExchangeReader


class StoredProof(dict[str, Any]):
    """A stored Proof, parsed, with the bytes it was parsed from (``raw``)."""

    raw: bytes = b""


class SystemProofs(ProofStore):
    """
    The archived Proofs of one system: the object ``proofs/<system_id>/<task_id>``
    holds the bytes, and the item ``proof:<system_id>:<task_id>`` records its
    ``expires_at``, SHA-256, and the version the object store wrote (``version``,
    when the store keeps versions), and ``retained_until`` once an assessment citing
    the Proof as evidence restarted its retention (``keep_until``, spec v0.3 §5.1), kept
    ``tombstone_seconds`` past the end of retention, the later of the two. The
    record alone says whether a Proof exists and whether it has expired; the object
    store is read only for a recorded Proof that has not (it need not tell a missing
    object from a refused read), and by the recorded version, so a delete marker
    laid over a locked version does not hide the Proof; a record without a version
    is read by key alone. The object store keeps each object, unchanged and
    undeleted, until the Proof's ``expires_at`` (``ObjectStore``: on AWS, S3 Object
    Lock, as for a hosted Construct's Proofs).
    """

    def __init__(
        self,
        objects: ObjectStore,
        index: KeyValueStore,
        system_id: str,
        *,
        tombstone_seconds: float = TOMBSTONE_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        if not SYSTEM_ID.match(system_id):
            raise ValueError(f"not a system id: {system_id!r}")
        self.objects = objects
        self.index = index
        self.system_id = system_id
        self.tombstone_seconds = tombstone_seconds
        self._clock = clock

    def key(self, task_id: str) -> str:
        """The object key of the Proof of ``task_id``."""
        return f"proofs/{self.system_id}/{task_id}"

    def index_key(self, task_id: str) -> str:
        return f"proof:{self.system_id}:{task_id}"

    def _record(self, task_id: str) -> dict[str, Any] | None:
        item = self.index.get(self.index_key(task_id))
        return item.value if item is not None else None

    def _stored(self, task_id: str, record: dict[str, Any]) -> bytes:
        """The object of a recorded Proof: the recorded version, else the current one."""
        version = record.get("version")
        if version:
            data = self.objects.get(self.key(task_id), version=str(version))
        else:
            data = self.objects.get(self.key(task_id))
        if data is None:
            raise ATPStorageError(f"Proof {task_id} is recorded but its object is missing")
        return data

    def put(self, task_id: str, data: bytes, expires_at: float) -> bool:
        """
        Store ``data`` as the Proof of ``task_id``; returns whether it was new.

        Raises:
            ProofConflictError: other bytes are stored for the Task, or its Proof
                has expired (an object is locked until ``expires_at``, a date the
                store accepts only while it lies ahead).
        """
        if expires_at <= self._clock():
            raise ProofConflictError(f"the Proof of {task_id} has expired")
        digest = hashlib.sha256(data).hexdigest()
        record = self._record(task_id)
        if record is not None:
            if retention_end(record) < self._clock():
                raise ProofConflictError(f"the Proof of {task_id} has expired")
            if record.get("sha256") != digest:
                raise ProofConflictError(f"another Proof of {task_id} is stored")
            return False
        created = True
        try:
            version = self.objects.put(
                self.key(task_id), data, retain_until=datetime.fromtimestamp(expires_at, tz=UTC)
            )
        except ConditionFailedError:
            # Written before, and not recorded (the writer stopped in between, or
            # writes now): the same bytes complete it, other bytes conflict. The
            # version recorded is the one these bytes were read from.
            stored = self.objects.read(self.key(task_id))
            if stored is None:
                raise ATPStorageError(
                    f"Proof {task_id} is stored but its object is missing"
                ) from None
            if stored.data != data:
                raise ProofConflictError(f"another Proof of {task_id} is stored") from None
            version = stored.version
            created = False
        new: dict[str, Any] = {"key": self.key(task_id), "expires_at": expires_at, "sha256": digest}
        if version is not None:
            new["version"] = version
        try:
            self.index.put(
                self.index_key(task_id),
                new,
                expect=None,
                expires_at=expires_at + self.tombstone_seconds,
            )
        except ConditionFailedError:
            pass  # a concurrent upload of the same bytes recorded it
        return created

    def stored_bytes(self, task_id: str) -> bytes | None:
        """The Proof of ``task_id`` exactly as uploaded; ``None`` when none is recorded.

        Raises:
            ATPProofExpiredError: once its ``expires_at`` has passed.
        """
        record = self._record(task_id)
        if record is None:
            return None
        if retention_end(record) < self._clock():
            raise ATPProofExpiredError(f"Proof for task {task_id} has expired")
        return self._stored(task_id, record)

    def keep_until(self, task_id: str, until: float) -> float:
        """
        Keep the Proof of ``task_id`` at least until ``until`` (seconds; spec v0.3
        §5.1): the object's lock is moved there and ``retained_until`` recorded, the
        bytes unchanged. Returns the end of retention now (an earlier ``until``
        changes nothing).

        Raises:
            ProofGoneError: no Proof of the Task is recorded (``held`` false), or its
                retention has ended and the object store no longer holds its bytes.
        """
        for _ in range(16):
            item = self.index.get(self.index_key(task_id))
            if item is None:
                raise ProofGoneError(f"no Proof of {task_id} is stored here", held=False)
            record = dict(item.value)
            end = retention_end(record)
            if until <= end:
                return end
            version = record.get("version")
            try:
                self.objects.extend_retention(
                    self.key(task_id),
                    datetime.fromtimestamp(until, tz=UTC),
                    version=str(version) if version else None,
                )
            except KeyError as e:
                raise ProofGoneError(
                    f"the retention of the Proof of {task_id} has ended and it is gone", held=True
                ) from e
            record["retained_until"] = until
            try:
                self.index.put(
                    self.index_key(task_id),
                    record,
                    expect=item.version,
                    expires_at=until + self.tombstone_seconds,
                )
            except ConditionFailedError:
                continue
            return until
        raise ATPStorageError(f"the record of {task_id} stayed contended")

    async def retain(self, task_id: str, until: datetime) -> None:
        """``keep_until`` (the ``ProofStore`` interface)."""
        self.keep_until(task_id, (until if until.tzinfo else until.replace(tzinfo=UTC)).timestamp())

    async def retained_until(self, task_id: str) -> datetime | None:
        record = self._record(task_id)
        later = record.get("retained_until") if record is not None else None
        return datetime.fromtimestamp(float(later), tz=UTC) if later is not None else None

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        data = self.stored_bytes(task_id)
        if data is None:
            return None
        record = StoredProof(json.loads(data))
        record.raw = data
        return record

    async def get(self, task_id: str) -> Proof | None:
        record = await self.get_record(task_id)
        return proof_from_record(dict(record)) if record is not None else None

    async def expired_at(self, task_id: str) -> datetime | None:
        """The end of retention of a recorded Proof whose retention has ended (§12.2),
        a retention an assessment citing it as evidence restarted included (§5.1)."""
        record = self._record(task_id)
        if record is None or retention_end(record) >= self._clock():
            return None
        return datetime.fromtimestamp(retention_end(record), tz=UTC)

    async def save(self, proof: Proof) -> None:
        raise ATPStorageError("The archive stores Proofs as uploaded (put)")

    async def delete(self, task_id: str) -> None:
        raise ATPStorageError("Archived Proofs are removed by the store's lifecycle")

    async def list(self) -> list[str]:
        raise ATPStorageError("The archive is not listed")


class _ArchiveChallenges(ChallengeHandler):
    """``ChallengeHandler`` for one archived system: an absent Proof is expired when
    the archive recorded it, else by the system's commit and registered retention."""

    def __init__(self, *args: Any, expired: Callable[[str], Any], **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._expired_lookup = expired

    async def _expired(self, task_id: str) -> bool:
        try:
            if await self.proof_store.expired_at(task_id) is not None:
                return True
        except ATPStorageError as e:
            logger.warning(f"Tombstone lookup for task {task_id} failed: {e}")
        return bool(await self._expired_lookup(task_id))


def _refusal(status: int, code: int | str, message: str) -> HttpResponse:
    body = json.dumps({"error": {"code": code, "message": message}}).encode("utf-8")
    return HttpResponse(status, body)


def _json(status: int, value: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode("utf-8"))


def _rpc_bytes(answer: dict[str, Any]) -> bytes:
    """A JSON-RPC answer; a stored Proof is spliced in as its stored bytes (§12.2)."""
    result = answer.get("result")
    if isinstance(result, StoredProof):
        return (
            b'{"jsonrpc":"2.0","result":'
            + result.raw
            + b',"id":'
            + json.dumps(answer.get("id")).encode("utf-8")
            + b"}"
        )
    return json.dumps(answer).encode("utf-8")


def _expiry(proof: dict[str, Any]) -> float | None:
    """``storage.expires_at`` of a Proof (§5.1), in seconds; ``None`` when absent."""
    storage = proof.get("storage")
    value = storage.get("expires_at") if isinstance(storage, dict) else None
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("storage.expires_at is not a timestamp")
    at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (at if at.tzinfo else at.replace(tzinfo=UTC)).timestamp()


class ArchiveService:
    """
    The Proof archive at ``settings.url`` (see the module docstring).

    Args:
        settings: The archive's address, DID, retention, and size limit.
        exchange: The organization's Exchange, read with the archive's credential
            (``ExchangeReader``; without one every verification is refused).
        objects: Where the Proofs' bytes are kept (create-only).
        kv: The record of each stored Proof, and the nonces seen.
        policy: Optional challenge policy (``atp.core.challenge.ChallengePolicy``);
            the default answers every registered challenger of a recognized
            Exchange, as a hosted Construct does.
        recognized_exchanges: Base URIs of further Exchanges whose systems may
            challenge. Uploads are accepted from the organization's Exchange only.
        clock: Wall clock in seconds (for tests).
    """

    def __init__(
        self,
        settings: ArchiveSettings,
        exchange: ExchangeReader,
        objects: ObjectStore,
        kv: KeyValueStore,
        *,
        policy: ChallengePolicy | None = None,
        recognized_exchanges: Iterable[str] = (),
        clock: Callable[[], float] = time.time,
    ):
        self.settings = settings
        self.exchange = exchange
        if not getattr(exchange, "has_credential", True):
            logger.error(
                f"Archive {settings.url}: {NO_CREDENTIAL}; every upload and Challenge is refused"
            )
        self.objects = objects
        self.kv = kv
        self.policy = policy
        self._clock = clock
        self.replay_cache: ReplayCache = KVReplayCache(kv)
        # Uploaders are systems of the organization's Exchange; challengers, of it
        # or of a recognized one (the host of a DID is its Exchange, §12.2).
        self.uploaders = ExchangeResolver(exchange)
        self.challengers = ExchangeResolver(
            exchange, recognized_exchanges=list(recognized_exchanges)
        )
        self.upload_verifier = RequestVerifier(
            self.uploaders, settings.did, replay_cache=self.replay_cache, clock=clock
        )
        self._records: dict[str, tuple[float, dict[str, Any]]] = {}

    # -- the organization's systems ------------------------------------------------

    def proofs(self, system_id: str) -> SystemProofs:
        """The archived Proofs of one system."""
        return SystemProofs(
            self.objects,
            self.kv,
            system_id,
            tombstone_seconds=self.settings.tombstone_seconds,
            clock=self._clock,
        )

    async def _record(self, system_id: str) -> dict[str, Any]:
        """The system's record at the organization's Exchange (cached briefly)."""
        now = self._clock()
        cached = self._records.get(system_id)
        if cached is not None and cached[0] > now:
            return cached[1]
        record = await self.exchange.public_record(system_id)
        self._records[system_id] = (now + RECORD_TTL_SECONDS, record)
        return record

    def _names_archive(self, record: dict[str, Any]) -> bool:
        url = record.get("url")
        return isinstance(url, str) and url.rstrip("/") == self.settings.url

    async def member(self, did: str) -> str:
        """
        The system id of ``did`` when it is a system of this organization: a system
        of the organization's Exchange, not deprecated, whose registered ``url`` is
        this archive.

        Raises:
            ArchiveRefusedError: 403 when it is not; 503 when the Exchange cannot say.
        """
        did = split_did_url(did)[0]
        try:
            system_id, _ = self.uploaders.locate(did)
            if not SYSTEM_ID.match(system_id):
                raise ATPNotFoundError(f"{did} is not a registered system")
            record = await self._record(system_id)
        except (ATPUnrecognizedExchangeError, ValueError) as e:
            raise ArchiveRefusedError(403, EXCHANGE_NOT_RECOGNIZED, str(e)) from e
        except ATPNotFoundError as e:
            raise ArchiveRefusedError(403, CHALLENGE_DENIED, str(e)) from e
        except ATPCredentialRequiredError as e:
            logger.error(f"Cannot read the record of {did}: {e}")
            raise ArchiveRefusedError(
                503,
                VALIDATION_UNAVAILABLE,
                "the archive cannot read the Exchange: it holds no Exchange credential, or "
                "the Exchange refused it",
            ) from e
        except ATPError as e:
            logger.error(f"Looking up {did} at the Exchange failed: {e}")
            raise ArchiveRefusedError(
                503, VALIDATION_UNAVAILABLE, "the Exchange could not be reached; retry"
            ) from e
        if not same_principal(str(record.get("did") or did), did):
            raise ArchiveRefusedError(
                403, NOT_A_MEMBER, f"{did} is not the system the Exchange names"
            )
        if record.get("status", "active") != "active":
            raise ArchiveRefusedError(403, NOT_A_MEMBER, f"{did} is {record.get('status')}")
        if not self._names_archive(record):
            raise ArchiveRefusedError(
                403,
                NOT_A_MEMBER,
                f"{did} is not a system of this organization: its registered url is not "
                f"{self.settings.url}",
            )
        return system_id

    # -- HTTP -----------------------------------------------------------------------

    async def handle(self, request: HttpRequest) -> HttpResponse:
        """Answer one HTTP call (the path as the client sent it, ``/archive/…``)."""
        host = (request.hostname or "").lower()
        base = self.settings.path
        path = request.path
        # Served on the archive's own (strict) hostname only.
        if (host and host != self.settings.host) or not (
            path == base or path.startswith(base + "/")
        ):
            return _refusal(404, NOT_FOUND, "Not found")
        rest = path[len(base) :]
        method = request.method.upper()
        if rest in ("", "/"):
            if method != "POST":
                return self._not_allowed("POST")
            return await self._challenge(request)
        if rest == DID_DOCUMENT_PATH:
            if method != "GET":
                return self._not_allowed("GET")
            return self._did_document()
        if (
            rest.startswith(PROOFS_PATH)
            and rest.endswith(RETENTION_SUFFIX)
            and "/" not in rest[len(PROOFS_PATH) : -len(RETENTION_SUFFIX)]
        ):
            if method != "PUT":
                return self._not_allowed("PUT")
            try:
                return await self._retain(request, rest[len(PROOFS_PATH) : -len(RETENTION_SUFFIX)])
            except ArchiveRefusedError as e:
                return _refusal(e.status, e.code, str(e))
        if rest.startswith(PROOFS_PATH) and "/" not in rest[len(PROOFS_PATH) :]:
            if method != "PUT":
                return self._not_allowed("PUT")
            try:
                return await self._put(request, rest[len(PROOFS_PATH) :])
            except ArchiveRefusedError as e:
                return _refusal(e.status, e.code, str(e))
        return _refusal(404, NOT_FOUND, "Not found")

    @staticmethod
    def _not_allowed(allow: str) -> HttpResponse:
        response = _refusal(405, BAD_REQUEST, f"Method not allowed; use {allow}")
        response.headers["allow"] = allow
        return response

    def did_document(self) -> dict[str, Any]:
        """
        The archive's DID document: no verification method (the archive signs
        nothing), and where it is challenged and uploaded to.
        """
        return {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": self.settings.did,
            "service": [
                {
                    "id": f"{self.settings.did}#atp-challenge",
                    "type": "ATPChallenge",
                    "serviceEndpoint": self.settings.url,
                },
                {
                    "id": f"{self.settings.did}#atp-proof-archive",
                    "type": "ATPProofArchive",
                    "serviceEndpoint": self.settings.url + PROOFS_PATH.rstrip("/"),
                },
            ],
        }

    def _did_document(self) -> HttpResponse:
        response = _json(200, self.did_document())
        response.headers["content-type"] = "application/did+json"
        return response

    # -- PUT {url}/proofs/{task_id} -----------------------------------------------

    async def _put(self, request: HttpRequest, task_id: str) -> HttpResponse:
        body = request.body
        if not is_valid_task_id(task_id):
            raise ArchiveRefusedError(
                400, BAD_REQUEST, "the task_id of the path is a version 4 UUID"
            )
        if len(body) > self.settings.max_proof_bytes:
            raise ArchiveRefusedError(
                413,
                TOO_LARGE,
                f"the Proof is {len(body)} bytes; this archive stores Proofs of at most "
                f"{self.settings.max_proof_bytes} bytes",
            )
        iss = await self._verify_upload(request, task_id)
        system_id = await self.member(iss)
        expires_at = self._check_proof(body, task_id, iss)
        try:
            created = self.proofs(system_id).put(task_id, body, expires_at)
        except ProofConflictError as e:
            raise ArchiveRefusedError(409, CONFLICT, str(e)) from e
        except Exception as e:  # the store failed: not stored, the uploader retries
            logger.exception(f"Storing the Proof of {task_id} failed")
            raise ArchiveRefusedError(
                503, UNAVAILABLE, "the Proof could not be stored; retry"
            ) from e
        return _json(
            201 if created else 200,
            {
                "stored": True,
                "created": created,
                "system_id": system_id,
                "task_id": task_id,
                "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
            },
        )

    # -- PUT {url}/proofs/{task_id}/retention -------------------------------------

    async def _retain(self, request: HttpRequest, task_id: str) -> HttpResponse:
        body = request.body
        if not is_valid_task_id(task_id):
            raise ArchiveRefusedError(
                400, BAD_REQUEST, "the task_id of the path is a version 4 UUID"
            )
        if len(body) > MAX_RETENTION_BYTES:
            raise ArchiveRefusedError(413, TOO_LARGE, "the body is too large")
        iss = await self._verify_upload(request, task_id, cmd=ARCHIVE_RETAIN_COMMAND)
        system_id = await self.member(iss)
        try:
            value = json.loads(body.decode("utf-8"))
            text = value["retain_until"]
            if not isinstance(text, str):
                raise TypeError
            at = datetime.fromisoformat(text.replace("Z", "+00:00"))
            until = (at if at.tzinfo else at.replace(tzinfo=UTC)).timestamp()
        except (ValueError, UnicodeDecodeError, KeyError, TypeError) as e:
            raise ArchiveRefusedError(
                400, BAD_REQUEST, 'the body is {"retain_until": "<RFC 3339 timestamp>"}'
            ) from e
        if until > self._clock() + self.settings.retention_seconds:
            raise ArchiveRefusedError(
                422,
                BEYOND_RETENTION,
                "retain_until is beyond this archive's retention of "
                f"{int(self.settings.retention_seconds)} seconds",
            )
        try:
            end = self.proofs(system_id).keep_until(task_id, until)
        except ProofGoneError as e:
            raise ArchiveRefusedError(
                409 if e.held else 404, CONFLICT if e.held else NOT_FOUND, str(e)
            ) from e
        except Exception as e:
            logger.exception(f"Keeping the Proof of {task_id} longer failed")
            raise ArchiveRefusedError(
                503, UNAVAILABLE, "the retention could not be recorded; retry"
            ) from e
        return _json(
            200,
            {
                "task_id": task_id,
                "system_id": system_id,
                "retain_until": datetime.fromtimestamp(end, tz=UTC)
                .isoformat()
                .replace("+00:00", "Z"),
            },
        )

    async def _verify_upload(
        self, request: HttpRequest, task_id: str, *, cmd: str = ARCHIVE_COMMAND
    ) -> str:
        """The receiver checks of §7.5 and the upload's own; returns ``iss`` (a DID)."""
        try:
            signed = from_http_headers(request.headers)
            if signed is None:
                raise ArchiveRefusedError(
                    401, INVALID_SIGNED_REQUEST, "unsigned request: ATP-Invocation is required"
                )
            if signed.proofs:
                raise ArchiveRefusedError(
                    401, INVALID_SIGNED_REQUEST, "an upload carries no delegations (ATP-Proofs)"
                )
            verified = await self.upload_verifier.verify(signed, body=request.body, cmd=cmd)
        except SignedRequestError as e:
            status = {
                INVALID_SIGNED_REQUEST: 401,
                VALIDATION_UNAVAILABLE: 503,
            }.get(e.code, 403)
            raise ArchiveRefusedError(status, e.code, str(e)) from e
        invocation = verified.invocation
        if invocation.prf or verified.chain:
            raise ArchiveRefusedError(
                401, INVALID_SIGNED_REQUEST, "an upload carries no delegations"
            )
        if not same_principal(invocation.sub or "", self.settings.did):
            raise ArchiveRefusedError(401, INVALID_SIGNED_REQUEST, "sub is not this archive")
        if verified.caller_task_id != task_id:
            raise ArchiveRefusedError(
                400, BAD_REQUEST, "meta.atp.caller_task_id is not the task_id of the path"
            )
        return split_did_url(invocation.iss)[0]

    def _check_proof(self, body: bytes, task_id: str, iss: str) -> float:
        """Check the body against its uploader; returns the Proof's expiry (seconds)."""
        try:
            proof = json.loads(body.decode("utf-8"))
        except ValueError, UnicodeDecodeError:
            proof = None
        metadata = proof.get("atp_metadata") if isinstance(proof, dict) else None
        if not isinstance(metadata, dict):
            raise ArchiveRefusedError(
                400, BAD_REQUEST, "the body is not a Proof (UTF-8 JSON, §5.1)"
            )
        if metadata.get("task_id") != task_id:
            raise ArchiveRefusedError(
                400, BAD_REQUEST, "atp_metadata.task_id is not the task_id of the path"
            )
        system_uri = metadata.get("system_uri")
        try:
            own = isinstance(system_uri, str) and same_principal(
                did_from_system_uri(system_uri), iss
            )
        except ValueError:
            own = False
        if not own:
            raise ArchiveRefusedError(
                403, NOT_THE_UPLOADER, "atp_metadata.system_uri is not the system of iss"
            )
        # The Proof's objects, as received, hash to the hashes it declares: in a v0.3
        # Proof its classification and its context too (spec v0.3 §5.1, §5.5), so a Proof
        # that could not verify against any commit is not kept.
        consistent, why = check_proof_hashes(proof)
        if not consistent:
            raise ArchiveRefusedError(400, BAD_REQUEST, f"the Proof is not consistent: {why}")
        now = self._clock()
        limit = now + self.settings.retention_seconds
        try:
            expires_at = _expiry(proof)
        except (ValueError, TypeError) as e:
            raise ArchiveRefusedError(
                400, BAD_REQUEST, "storage.expires_at is not a timestamp"
            ) from e
        if expires_at is None:
            return limit  # kept as long as the store keeps it
        if expires_at > limit:
            raise ArchiveRefusedError(
                422,
                BEYOND_RETENTION,
                "storage.expires_at is beyond this archive's retention of "
                f"{int(self.settings.retention_seconds)} seconds",
            )
        return expires_at

    # -- POST {url}: atp.challenge ------------------------------------------------

    def _target(self, body: bytes) -> tuple[str, str | None]:
        """
        The DID a Challenge is addressed to and its system id here: read from the
        invocation before it is verified, to choose whose Proofs are asked for. The
        verification then requires ``aud`` and ``sub`` to be exactly that DID. A
        request addressed to no system of the organization's Exchange is verified
        as addressed to the archive itself, and so refused (-32006).
        """
        try:
            message = json.loads(body)
            invocation = decode_invocation(message["params"]["atp_invocation"])
            did = split_did_url(invocation.aud)[0]
            system_id, own = self.challengers.locate(did)
            if own and SYSTEM_ID.match(system_id):
                return did, system_id
        except ValueError, KeyError, TypeError, UCANError, ATPError:
            pass
        return self.settings.did, None

    async def _expired_by_commit(self, system_id: str, task_id: str) -> bool:
        """
        Whether a Proof this archive holds no record of existed and has expired: the
        system registered this archive as its ``url``, committed the Task, and the
        sketch's ``timestamp`` plus its registered ``proof_ttl_seconds`` has passed.
        ``False`` when the Exchange does not say (it may require credentials for
        commits): the Proof is then reported as not found.
        """
        try:
            record = await self._record(system_id)
            ttl = record.get("proof_ttl_seconds")
            if not self._names_archive(record) or not isinstance(ttl, int):
                return False
            commit = await self.exchange.get_commit_by_system_and_task(system_id, task_id)
        except ATPError:
            return False
        ends = commit.proof_sketch.timestamp + timedelta(seconds=ttl)
        return bool(ends <= datetime.fromtimestamp(self._clock(), tz=UTC))

    async def _challenge(self, request: HttpRequest) -> HttpResponse:
        if len(request.body) > MAX_CHALLENGE_BYTES:
            return _json(
                413,
                {
                    "jsonrpc": "2.0",
                    "error": {"code": INVALID_REQUEST, "message": "Request too large"},
                    "id": None,
                },
            )
        did, system_id = self._target(request.body)
        store: ProofStore = (
            self.proofs(system_id) if system_id is not None else _NoProofs()  # never read
        )

        async def expired(task_id: str) -> bool:
            return system_id is not None and await self._expired_by_commit(system_id, task_id)

        handler = _ArchiveChallenges(
            store,
            self.exchange,
            policy=self.policy,
            system_id=system_id,
            verifier=RequestVerifier(
                self.challengers, did, replay_cache=self.replay_cache, clock=self._clock
            ),
            expired=expired,
        )
        handler.resolver = self.challengers  # one cache of challengers' records
        try:
            answer = await handler.handle(request.body)
        except Exception:
            logger.exception("Answering a Challenge failed")
            answer = {
                "jsonrpc": "2.0",
                "error": {"code": INTERNAL_ERROR, "message": "Internal error"},
                "id": None,
            }
        if answer is None:
            return HttpResponse(204)
        return HttpResponse(200, _rpc_bytes(answer))


class _NoProofs(ProofStore):
    """The store of a Challenge addressed to no archived system: it holds nothing."""

    async def save(self, proof: Proof) -> None:
        raise ATPStorageError("nothing is stored here")

    async def get(self, task_id: str) -> Proof | None:
        return None

    async def get_record(self, task_id: str) -> dict[str, Any] | None:
        return None

    async def delete(self, task_id: str) -> None:
        raise ATPStorageError("nothing is stored here")

    async def list(self) -> list[str]:
        return []


__all__ = [
    "ARCHIVE_COMMAND",
    "MAX_CHALLENGE_BYTES",
    "MAX_PROOF_BYTES",
    "ArchiveRefusedError",
    "ArchiveService",
    "ArchiveSettings",
    "ExchangeReader",
    "ProofConflictError",
    "PublicExchange",
    "StoredProof",
    "SystemProofs",
    "archive_did",
]
