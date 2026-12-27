"""
Proof archives — store, then commit

A Construct that runs on its principal's computer cannot answer Challenges while the
computer sleeps. Its Proofs are therefore kept where a responder can answer for it
(the organization's hosting account), and each one is stored there **before** its
Proof Sketch is committed to the Exchange, so that no committed Task lacks a stored
Proof. A ``ProofArchive`` (``atp.construct.ports``) is that second store;
``Construct(archive=…)`` uploads every Proof to it — each use Task and ``R`` itself —
between writing it to its own store and committing it. Without an archive (the
default, and always when hosted) nothing changes.

======================  ==========================================================
``HttpProofArchive``    ``PUT {archive_url}/proofs/{task_id}`` with the Proof as the
                        body and an ATP signed request in the HTTP binding (below)
``DirectoryProofArchive``  one file per Proof in a folder (tests, single-host use)
======================  ==========================================================

**The request** (the archive that answers it is ``atp.construct.archive_service``,
deployed by the organization template of ``deploy/aws``; it accepts uploads from
systems that registered the archive's address as their ``url``):

- ``PUT {archive_url}/proofs/{task_id}``; ``Content-Type: application/json``. The
  body is the Proof exactly as the Construct stored it (``ObjectProofStore``: the
  UTF-8 JSON of the Proof, the bytes a Challenge is answered from, §12.2). The
  archive stores these bytes unchanged.
- ``ATP-Invocation``: a signed request (§7.5, HTTP binding), signed with the
  Construct's registered key: ``iss`` the Construct's DID, ``aud`` and ``sub`` the
  archive's DID (``archive_did``), ``cmd`` ``/atp/proofs/put``, ``args``
  ``{"digest": "sha256:<hex of the body>"}``, ``meta.atp.caller_task_id`` the
  ``task_id`` of the path, a fresh ``nonce``, and ``exp`` at most 300 seconds after
  ``iat``. No delegations (no ``ATP-Proofs``).
- The archive runs the receiver checks of §7.5 (signature with a key of ``iss`` valid
  at ``iat``, audience, time window, nonce, ``args`` against the body's digest),
  requires ``cmd`` ``/atp/proofs/put``, and requires that the ``task_id`` of the path,
  ``meta.atp.caller_task_id``, and the body's ``atp_metadata.task_id`` are equal and
  that the body's ``atp_metadata.system_uri`` is ``iss``'s system.
- Any ``2xx`` means the Proof is stored durably. A repeat with the same bytes is
  answered ``2xx``; other bytes for a ``task_id`` already stored, ``409``. ``408``,
  ``429``, and ``5xx`` (and a failed connection) are retried; other statuses are not.

**Keeping a Proof longer** (``retain``). A Proof cited as evidence by an assessment its
Task filed is kept at least ``proof_ttl_seconds`` from the assessment's ``recorded_at``
(spec v0.3 §5.1). ``PUT {archive_url}/proofs/{task_id}/retention`` with the body
``{"retain_until": "<RFC 3339 timestamp>"}`` and a signed request as above with
``cmd`` ``/atp/proofs/retain`` and ``args`` the digest of that body (an operation of
the archive, not an ATP method; ``atp.construct.archive_service``). ``2xx``: the Proof
is kept until then, unchanged; ``404`` (no such Proof), ``409`` (its bytes are gone),
and ``422`` (beyond the archive's retention) are not retried.
"""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import httpx

from atp.construct.ports import ArchiveError
from atp.core.client import ATPClient
from atp.core.exceptions import ATPError
from atp.core.keys import Signer
from atp.core.signed_requests import SignedEnvelopes, body_digest, http_headers, invoke
from atp.core.transport import transport_security_error

ARCHIVE_COMMAND = "/atp/proofs/put"
ARCHIVE_RETAIN_COMMAND = "/atp/proofs/retain"
RETRIED_STATUSES = (408, 429)


class HttpProofArchive:
    """
    The archive at ``url`` (DID ``did``), reached with the Construct's ``client``
    (its DID and ATP transport security, §7.7) and signed for with ``signer``; see
    the module docstring for the request.
    """

    def __init__(
        self, url: str, did: str, *, client: ATPClient, signer: Signer, timeout: float = 30.0
    ):
        if not url or not did:
            raise ValueError("a Proof archive has a url and a DID (archive_url, archive_did)")
        self.url = url.rstrip("/")
        self.did = did
        self.client = client
        self.signer = signer
        self.timeout = timeout

    def request(self, task_id: str, proof: bytes) -> tuple[str, dict[str, str]]:
        """The URL and headers of the upload of ``proof`` (signed now)."""
        iss = self.client.did
        if iss is None:
            raise ArchiveError("the Construct is not registered", retryable=False)
        signed = invoke(
            self.signer,
            iss=iss,
            aud=self.did,
            cmd=ARCHIVE_COMMAND,
            args=body_digest(proof),
            caller_task_id=task_id,
        )
        headers = {"content-type": "application/json", **http_headers(SignedEnvelopes.of(signed))}
        return f"{self.url}/proofs/{task_id}", headers

    async def retain(self, task_id: str, until: datetime) -> None:
        """Keep the archived Proof of ``task_id`` at least until ``until`` (above)."""
        until = until if until.tzinfo else until.replace(tzinfo=UTC)
        text = until.astimezone(UTC).isoformat().replace("+00:00", "Z")
        body = json.dumps({"retain_until": text}, separators=(",", ":")).encode("utf-8")
        iss = self.client.did
        if iss is None:
            raise ArchiveError("the Construct is not registered", retryable=False)
        signed = invoke(
            self.signer,
            iss=iss,
            aud=self.did,
            cmd=ARCHIVE_RETAIN_COMMAND,
            args=body_digest(body),
            caller_task_id=task_id,
        )
        headers = {"content-type": "application/json", **http_headers(SignedEnvelopes.of(signed))}
        await self._send(f"{self.url}/proofs/{task_id}/retention", body, headers)

    async def put(self, task_id: str, proof: bytes) -> None:
        url, headers = self.request(task_id, proof)
        await self._send(url, proof, headers)

    async def _send(self, url: str, body: bytes, headers: dict[str, str]) -> None:
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, verify=self.client.tls_verify(url)
            ) as http:
                response = await http.put(url, content=body, headers=headers)
        except (httpx.HTTPError, ATPError) as e:
            reason = transport_security_error(e, url) or e
            raise ArchiveError(f"{url}: {reason or type(e).__name__}") from e
        if response.is_success:
            return
        retryable = response.status_code >= 500 or response.status_code in RETRIED_STATUSES
        raise ArchiveError(f"{url} answered {response.status_code}", retryable=retryable)


class DirectoryProofArchive:
    """An archive in the folder ``root``: the file ``<task_id>.json`` per Proof."""

    def __init__(self, root: str | Path):
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, task_id: str) -> Path:
        if not task_id or "/" in task_id or task_id.startswith("."):
            raise ArchiveError(f"not a task_id: {task_id!r}", retryable=False)
        return self.root / f"{task_id}.json"

    def get(self, task_id: str) -> bytes | None:
        try:
            return self.path(task_id).read_bytes()
        except FileNotFoundError:
            return None

    def retained_until(self, task_id: str) -> datetime | None:
        """The later end of retention ``retain`` recorded for ``task_id``, if any."""
        path = self.path(task_id).with_suffix(".retention")
        try:
            return datetime.fromtimestamp(float(json.loads(path.read_text())["until"]), tz=UTC)
        except FileNotFoundError, ValueError, KeyError, TypeError:
            return None

    async def retain(self, task_id: str, until: datetime) -> None:
        """
        Keep the Proof of ``task_id`` at least until ``until``: recorded beside it in
        ``<task_id>.retention`` (the later end only); ``<task_id>.json`` is unchanged.
        """
        if self.get(task_id) is None:
            raise ArchiveError(f"no Proof of {task_id} is stored", retryable=False)
        until = until if until.tzinfo else until.replace(tzinfo=UTC)
        current = self.retained_until(task_id)
        if current is not None and current >= until:
            return
        path = self.path(task_id).with_suffix(".retention")
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.write_text(json.dumps({"until": until.timestamp()}))
            os.replace(tmp, path)
        except OSError as e:
            raise ArchiveError(f"{path}: {e.strerror or e}") from e

    async def put(self, task_id: str, proof: bytes) -> None:
        path = self.path(task_id)
        stored = self.get(task_id)
        if stored is not None:
            if stored != proof:
                raise ArchiveError(f"another Proof of {task_id} is stored", retryable=False)
            return
        tmp = path.with_name(path.name + ".tmp")
        try:
            with open(tmp, "wb") as f:
                f.write(proof)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except OSError as e:
            raise ArchiveError(f"{path}: {e.strerror or e}") from e


__all__ = [
    "ARCHIVE_COMMAND",
    "ARCHIVE_RETAIN_COMMAND",
    "DirectoryProofArchive",
    "HttpProofArchive",
]
