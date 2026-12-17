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
"""

import os
from pathlib import Path

import httpx

from atp.construct.ports import ArchiveError
from atp.core.client import ATPClient
from atp.core.exceptions import ATPError
from atp.core.keys import Signer
from atp.core.signed_requests import SignedEnvelopes, body_digest, http_headers, invoke
from atp.core.transport import transport_security_error

ARCHIVE_COMMAND = "/atp/proofs/put"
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

    async def put(self, task_id: str, proof: bytes) -> None:
        url, headers = self.request(task_id, proof)
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, verify=self.client.tls_verify(url)
            ) as http:
                response = await http.put(url, content=proof, headers=headers)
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


__all__ = ["ARCHIVE_COMMAND", "DirectoryProofArchive", "HttpProofArchive"]
