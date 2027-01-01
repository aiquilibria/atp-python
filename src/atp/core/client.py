"""
ATP Client

HTTP client for communicating with the AIquilibria backend.
"""

import asyncio
import logging
import ssl
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from atp.core.assessment_signature import evidence_hash as hash_evidence
from atp.core.assessment_signature import (
    is_evidence_hash,
    sign_assessment,
    verify_assessment_signature,
)
from atp.core.config import ATPConfig
from atp.core.countersignature import sign_commit, verify_countersignature
from atp.core.exceptions import (
    ATPAuthError,
    ATPChallengeError,
    ATPCommitError,
    ATPCredentialRequiredError,
    ATPError,
    ATPNetworkError,
    ATPNotFoundError,
    ATPQueryError,
    ATPRegistrationError,
    ATPVerificationError,
)
from atp.core.hashing import (
    PROOF_HASH_V0_3,
    canonical_timestamp,
    check_context,
    compute_classification_hash,
    compute_context_hash,
    compute_proof_hash,
    parse_json,
    parse_timestamp,
    proof_hash_formula,
)
from atp.core.identity import (
    RegisteredKey,
    did_from_system_uri,
    parse_key_list,
    same_system,
    sign_key_proof,
)
from atp.core.keys import Signer, registration_entry
from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    AssessmentDimension,
    AssessmentRecord,
    AssessmentsResponse,
    Commit,
    CommitResponse,
    CommitStatus,
    Dependency,
    DependencyEvaluation,
    IntegrityAssessment,
    Proof,
    ProofSketch,
    System,
    SystemRegistration,
    check_classification,
)
from atp.core.proof import is_valid_task_id, response_context_of
from atp.core.signed_requests import (
    SignedEnvelopes,
    challenge_invocation,
    with_jsonrpc_params,
)
from atp.core.silence import Silence
from atp.core.silence import silence_period as bounded_silence_period
from atp.core.streams import verify_stream
from atp.core.transport import is_loopback, pq_ssl_context, transport_security_error
from atp.core.verification import (
    check_answer_context,
    check_proof_hashes,
    compare_with_sketch,
    token_call_invoker,
    verify_outcome,
)

logger = logging.getLogger(__name__)

# §8.2, "An answer whose commit cannot be read": the longest a caller reads again the
# commit of the Task an answer names, from the receipt of the answer.
ANSWER_COMMIT_SECONDS = 300.0


_UNSET: Any = object()


def answer_as_received(response: Any, received: list[Any] | None = None) -> Any:
    """
    The answer of an ``outcome.received`` entry (spec §8.2): the response as received,
    complete, unchanged — the body of an HTTP response, the JSON-RPC response object
    (``jsonrpc``, ``id``, ``result``) of an MCP or A2A response — and, for a streamed
    answer (``received``, the messages before the final one, as received), the list of
    every message as received, in order, the final message last. Nothing is added,
    removed, or rebuilt: a verifier finds the response context in it as in any response
    (§7.3, §7.5).
    """
    if received:
        return [*received, response]
    return response


@dataclass
class AnswerCheck:
    """
    What a caller learned of an answer (``ATPClient.receive_answer``, spec §8.2):

    - ``verified``: the outcome (and the stream, and the context) match the committed
      Proof Sketch of the Task the answer names;
    - ``dependency``: the entry to list in the caller's own Proof (§8.2 step 6), with
      its Integrity evaluation; ``None`` when the answer names no Task;
    - ``uncommitted``: the answer named a Task whose commit could not be read within
      the bound: the dependency carries Integrity ``compromised`` (the one dependency on
      a Task that is not committed, §8.4), a signed assessment was submitted
      (``reported``), and the caller records ``answer`` as received in its own Proof;
    - ``answer``: the answer as received, complete (``answer_as_received``), for the
      caller's Proof: the response exactly as the caller received it and, for a streamed
      answer, the list of every message as received, the final message last;
    - ``recorded_at``: when a finding was filed, the time its retention counts from
      (its ``recorded_at``; the time the response arrived for a duplicate, ``409``): the
      caller keeps the Proof of its Task at least ``proof_ttl_seconds`` from then
      (spec v0.3 §5.1, "Evidence restarts retention"; ``ProofStore.retain``);
    - ``message``: why, in words.
    """

    verified: bool
    message: str
    dependency: Dependency | None
    uncommitted: bool = False
    reported: bool = False
    answer: Any = None
    names_task: bool = True
    evaluations: list[str] = field(default_factory=list)
    recorded_at: datetime | None = None

    def received_entry(self) -> dict[str, Any]:
        """The answer as a caller's Proof records it when its commit could not be read."""
        entry: dict[str, Any] = {}
        if self.dependency is not None:
            entry["system_uri"] = self.dependency.system_uri
            entry["task_id"] = self.dependency.task_id
        entry["answer"] = self.answer
        return entry


@dataclass
class OmissionCheck:
    """
    The result of ``ATPClient.check_omission`` (spec §9.5): ``state`` is ``listed``,
    ``omitted`` (a missing listing, or no commit by the end of the caller's retention
    window), ``pending`` (not committed yet, the window still open), or ``unreadable``;
    ``reported``: a finding was filed (only with a signed request as evidence);
    ``recorded_at``: the time its retention counts from (its ``recorded_at``; the time
    the response arrived for a duplicate, ``409``): the system keeps the Proof it cited
    as evidence at least ``proof_ttl_seconds`` from then (spec v0.3 §5.1,
    ``ProofStore.retain``), and files a finding due at the end of a window before it
    deletes that Proof. ``retain_until``: for ``pending``, the end of the caller's
    retention window, when it can be read: the system keeps the Proof of its own Task,
    the evidence of a finding that would be due then, at least until it, or until the
    caller's Task is committed and checked (spec v0.3 §9.5); ``None`` when the window
    cannot be read: it is never counted, the Proof is kept for the system's own window
    only, and the check ends without a finding when that window ends.
    """

    state: str
    message: str
    reported: bool = False
    recorded_at: datetime | None = None
    retain_until: datetime | None = None


def _finding_member(finding: Any, name: str) -> Any:
    if isinstance(finding, dict):
        return finding.get(name)
    return getattr(finding, name, None)


def evidence_findings(
    findings: Any, system_id: str | None, task_id: str
) -> list[tuple[str, datetime]]:
    """
    The ``(evidence_hash, recorded_at)`` of each finding that cites the Proof of the
    Task ``task_id`` of ``system_id`` as evidence (spec v0.3 §5.1, §12.2): an assessment
    (``AssessmentRecord``, or its JSON object) whose ``assessor_task_id`` is the Task,
    whose ``assessor_system_id`` is the system (when both are known), and which carries
    an ``evidence_hash`` and a ``recorded_at``. Other findings are not counted.
    """
    out: list[tuple[str, datetime]] = []
    for finding in findings or ():
        evidence = _finding_member(finding, "evidence_hash")
        recorded = _finding_member(finding, "recorded_at")
        assessor = _finding_member(finding, "assessor_system_id")
        if _finding_member(finding, "assessor_task_id") != task_id or not evidence:
            continue
        if system_id is not None and assessor is not None and assessor != system_id:
            continue
        if isinstance(recorded, str):
            recorded = parse_timestamp(recorded)
        if not isinstance(recorded, datetime):
            continue
        out.append((str(evidence), recorded if recorded.tzinfo else recorded.replace(tzinfo=UTC)))
    return out


class _NoAnswerError(Exception):
    """One attempt of a Challenge got no answer (spec §12.2): ``cause``, when given, is
    the failure of the request."""

    def __init__(self, message: str, cause: BaseException | None = None):
        super().__init__(message)
        self.cause = cause


def _network_error(message: str, error: httpx.RequestError) -> ATPError:
    """
    The error to raise for a failed request: a ``TransportSecurityError`` when the
    server refused the TLS handshake with a §7.7 alert, else ``ATPNetworkError``.
    """
    try:
        url: str | None = str(error.request.url)
    except RuntimeError:  # no request attached
        url = None
    return transport_security_error(error, url) or ATPNetworkError(message)


def _credential_refused(what: str) -> ATPCredentialRequiredError:
    """The error for a read of the Exchange that refused this client's API key (401)."""
    return ATPCredentialRequiredError(
        f"The Exchange refused the API key reading {what} (401): the key is missing, "
        "invalid, or revoked. This Exchange serves a system's DID document, key "
        "history, and metadata, and its own countersignature keys, only with its "
        "credential (an Exchange MAY require one, spec §4.6, §11.4)."
    )


def _credential_required(url: str) -> ATPCredentialRequiredError:
    """The error for a read made without a credential that the Exchange refused."""
    return ATPCredentialRequiredError(
        f"{url} is not served without a credential: that Exchange requires its own "
        "credential for a system's DID document, key history, and metadata (an Exchange "
        "MAY, spec §4.6); public reads between Exchanges belong to §16"
    )


def _json(response: Any) -> Any:
    """
    The JSON body of an Exchange or agent response, parsed strictly (spec §5.3):
    what the SDK reads here — Proofs, Proof Sketches, signed assessments — is hashed
    or verified in canonical form, so a body with duplicate member names, unpaired
    surrogates, or integers beyond 2^53 − 1 is refused (``ValueError``) rather than
    read one of several ways.
    """
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        return parse_json(content)
    return response.json()


class ATPClient:
    """
    Unified ATP client for all ATP protocol operations.

    Provides a single interface for:

    **ATP Exchange Operations (Agent-to-Exchange):**
    - System registration
    - Proof commit creation
    - Commit queries and verification
    - System information queries

    **Agent-to-Agent Operations:**
    - Challenge requests (JSON-RPC to other ATP agents)
    - Automatic proof verification against exchange

    The client handles both types of operations because challenge verification
    requires exchange access, making a unified client more practical than
    separate clients for each concern.

    Example:
        ```python
        async with ATPClient(config) as client:
            # Register with exchange
            reg = await client.register_system(
                "my-agent", url="https://agent.example.com/challenge"
            )

            # Commit proof to exchange
            await client.create_commit(system_id, task_id, proof)

            # Challenge another agent (agent-to-agent + exchange verification)
            proof, verified, msg = await client.challenge(
                "http://other-agent:8100",
                "task-123"
            )
        ```
    """

    def __init__(self, config: ATPConfig):
        """
        Initialize ATP client.

        Args:
            config: ATP configuration
        """
        self.config = config
        self._http_client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = (
            None  # Track which loop owns the client
        )
        self._registered_systems: dict[str, str] = {}  # name -> system_id mapping
        # Authoritative system_uri as returned by the backend during registration.
        # The backend constructs system_uri from EXCHANGE_BASE_URL (which may differ
        # from the client's exchange_url e.g. when behind a reverse proxy).
        self._system_uris: dict[str, str] = {}  # system_id -> system_uri
        self._system_types: dict[str, str] = {}  # system_id -> type ("agent"/"construct"/…)
        self._tls_context: ssl.SSLContext | None = None
        # The registered signing key (spec §4.6); defaults to config.signing_key.
        self._signing_key: Signer | None = config.signing_key

    def tls_verify(self, url: str) -> ssl.SSLContext | bool:
        """
        The TLS configuration for a request to ``url`` (spec §7.7): for ``https``, a
        context requiring TLS 1.3 with X25519MLKEM768 (``config.tls_context`` when
        given, else ``pq_ssl_context()``). Plain HTTP is not ATP transport; it is
        tolerated for development on this host and logged otherwise.

        Raises:
            TransportSecurityError: If post-quantum TLS cannot be configured
        """
        if urlsplit(url).scheme == "https":
            if self._tls_context is None:
                self._tls_context = self.config.tls_context or pq_ssl_context()
            return self._tls_context
        if url and not is_loopback(url):
            logger.warning(f"{url} is not served over TLS; ATP transport requires TLS 1.3 (§7.7)")
        return True

    async def __aenter__(self):
        """Async context manager entry."""
        self._http_client = httpx.AsyncClient(
            base_url=self.config.exchange_url,
            timeout=self.config.commit_timeout,
            verify=self.tls_verify(self.config.exchange_url or ""),
            headers={
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json",
            },
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self._http_client:
            await self._http_client.aclose()

    def _get_client(self) -> httpx.AsyncClient:
        """Get HTTP client, creating if needed and handling event loop changes."""
        # Get current event loop
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        # Check if we need to recreate the client for a different event loop
        if self._http_client and self._client_loop is not current_loop:
            logger.debug("Different event loop detected, recreating HTTP client...")
            # Don't try to close in different loop - just discard
            self._http_client = None
            self._client_loop = None

        if not self._http_client:
            # Ensure exchange_url is a string (should always be set in config)
            base_url = self.config.exchange_url or "http://localhost:8080"
            self._http_client = httpx.AsyncClient(
                base_url=base_url,
                timeout=self.config.commit_timeout,
                verify=self.tls_verify(base_url),
                headers={
                    "Authorization": f"Bearer {self.config.api_key}",
                    "Content-Type": "application/json",
                },
            )
            self._client_loop = current_loop
        return self._http_client

    @property
    def signing_key(self) -> Signer | None:
        """The system's registered signing key (spec §4.6)."""
        return self._signing_key

    @property
    def system_id(self) -> str | None:
        """The id of the (first) system registered through this client."""
        return next(iter(self._registered_systems.values()), None)

    @property
    def system_uri(self) -> str | None:
        """The System URI of the (first) system registered through this client."""
        system_id = self.system_id
        if system_id is None:
            return None
        return self._system_uris.get(system_id, f"{self.config.exchange_url}/systems/{system_id}")

    @property
    def did(self) -> str | None:
        """The did:web DID of the (first) registered system (spec §4.6)."""
        uri = self.system_uri
        return did_from_system_uri(uri) if uri else None

    def exchange_base_uri(self) -> str:
        """
        The base of the Exchange's System URIs (``{base}/systems/{id}``): taken from
        a System URI the Exchange returned, else ``config.exchange_url``.
        """
        for uri in self._system_uris.values():
            if "/systems/" in uri:
                return uri.rsplit("/systems/", 1)[0]
        return (self.config.exchange_url or "").rstrip("/")

    async def register_system(
        self,
        name: str,
        system_type: str = "agent",
        capabilities: list[dict] | None = None,
        extensions: dict | None = None,
        url: str | None = None,
        proof_ttl_seconds: int | None = None,
        keys: list[Signer] | None = None,
    ) -> SystemRegistration:
        """
        Register a system (agent or construct) with the ATP Exchange.

        This is idempotent - registering the same system multiple times will
        return the same system_id.

        Args:
            name: System name
            system_type: "agent", "construct", or "toolbox"
            capabilities: Optional list of capability declarations (ATP v0.2.0).
                When provided, these are stored on the system record and surfaced in
                the dashboard and marketplace. Derived from the adapter's
                ``classification`` parameter at registration time.
            extensions: Optional protocol extensions
            url: REQUIRED (spec §4.5): the publicly reachable endpoint at which the
                system's Challenges are answered with the JSON-RPC challenge
                interface (§12.2), served by the system itself or on its behalf
                (for example a second store that keeps its Proofs). The Exchange performs a HEAD check
                and stores the result in ``url_verified``. A registration without
                it is refused before anything is sent.
            proof_ttl_seconds: How long this system retains full proofs for
                challenge-response (seconds). Defaults to the local retention,
                ``config.proof_ttl_seconds``. A system MUST retain each Proof at
                least for the value it registers (spec §5.1), so a value above the
                local retention is refused.
            keys: The system's signing keys (spec §4.5, §4.6); defaults to
                ``[config.signing_key]``. The request lists each public key in
                ``keys`` and proves possession with a ``key_proof``: a signature by
                each key over the canonical JSON of the request without
                ``key_proof``. The first key signs commits and requests.

        Returns:
            SystemRegistration with system_uri, did, url_verified, and metadata

        Raises:
            ATPRegistrationError: If registration fails, ``url`` is missing or empty
                (spec §4.5), no signing key is configured (spec §4.5), or the
                registered retention exceeds the local retention (spec §5.1)
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails

        Example:
            ```python
            from atp.core.models import Capability, Ontology

            registration = await client.register_system(
                name="Medical Analysis Agent",
                system_type="agent",
                capabilities=[
                    Capability(
                        description="Patient diagnosis from symptoms and lab results",
                        ontology=Ontology(
                            ontology_version="0.2.1",
                            ontology_uri="https://agenttrustprotocol.org/ontology/v0.2.1",
                            occupation="29-1141.00",
                            work_activities=["4.A.4.a.5"],
                            capabilities=["document-question-answering"],
                        ),
                    ).model_dump(mode="json")
                ],
                url="https://agent.example.com/challenge",
                proof_ttl_seconds=7_776_000,  # 90 days
            )
            print(f"Registered at: {registration.system_uri}")
            print(f"URL verified:  {registration.url_verified}")
            ```
        """
        # Spec §4.5: a registration MUST include the url at which the system's
        # Challenges are answered; a commitment that cannot be challenged cannot be
        # verified.
        if not isinstance(url, str) or not url.strip():
            raise ATPRegistrationError(
                "A registration must include url (spec §4.5): the endpoint at which the "
                "system's Challenges are answered (JSON-RPC, §12.2), served by the system "
                "itself or on its behalf; pass url=..."
            )

        # Spec §5.1: local retention must cover the registered proof_ttl_seconds.
        local_ttl = self.config.proof_ttl_seconds
        if proof_ttl_seconds is None:
            proof_ttl_seconds = local_ttl
        elif proof_ttl_seconds > local_ttl:
            raise ATPRegistrationError(
                f"proof_ttl_seconds={proof_ttl_seconds} exceeds the local retention "
                f"config.proof_ttl_seconds={local_ttl}; a system must retain each Proof "
                "at least for the value it registers (spec §5.1)"
            )

        # Spec §4.5: a registration MUST include keys and a key_proof.
        signing_keys = list(keys) if keys else ([self._signing_key] if self._signing_key else [])
        if not signing_keys:
            raise ATPRegistrationError(
                "A registration must include a signing key (spec §4.5): pass keys= or "
                "configure ATPConfig(signing_key=SigningKey.generate())"
            )
        if len({k.kid for k in signing_keys}) != len(signing_keys):
            raise ATPRegistrationError("Signing keys need distinct kids")
        self._signing_key = signing_keys[0]

        # Check if already registered in this session
        if name in self._registered_systems:
            logger.info(
                f"System '{name}' already registered with ID: {self._registered_systems[name]}"
            )
            # Return cached registration (approximation since we don't cache full details)
            system_id = self._registered_systems[name]
            system_uri = self._system_uris.get(
                system_id, f"{self.config.exchange_url}/systems/{system_id}"
            )
            return SystemRegistration(
                system_uri=system_uri,
                system_id=system_id,
                did=did_from_system_uri(system_uri),
                registered_at=datetime.now(),  # Approximation
                status="active",
                capabilities_registered=len(capabilities) if capabilities else 0,
                url=url,
            )

        client = self._get_client()

        payload: dict[str, Any] = {
            "name": name,
            "type": system_type,
        }

        # Add capabilities if provided (ATP v0.2.0)
        if capabilities:
            payload["capabilities"] = capabilities

        # Add extensions if provided
        if extensions:
            payload["extensions"] = extensions

        payload["url"] = url
        if proof_ttl_seconds is not None:
            payload["proof_ttl_seconds"] = proof_ttl_seconds
        payload["keys"] = [registration_entry(k) for k in signing_keys]
        payload["key_proof"] = sign_key_proof(payload, signing_keys)

        try:
            logger.info(f"Registering system '{name}' as {system_type}...")
            response = await client.post("/api/v1/register", json=payload)

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            # Accept both 200 OK and 201 Created
            if response.status_code not in (200, 201):
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPRegistrationError(
                    f"Registration failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            registration = SystemRegistration(
                system_uri=data["system_uri"],
                system_id=data["system_id"],
                did=data.get("did") or did_from_system_uri(data["system_uri"]),
                registered_at=parse_timestamp(data["registered_at"]),
                status=data["status"],
                capabilities_registered=data["capabilities_registered"],
                url=data.get("url"),
                url_verified=data.get("url_verified", False),
                proof_ttl_seconds=data.get("proof_ttl_seconds"),
            )

            registered_ttl = registration.proof_ttl_seconds
            if registered_ttl is not None and registered_ttl > local_ttl:
                raise ATPRegistrationError(
                    f"The Exchange registered proof_ttl_seconds={registered_ttl}, above the "
                    f"local retention config.proof_ttl_seconds={local_ttl} (spec §5.1); "
                    "raise the local retention or register a shorter window"
                )

            # Cache the system_id, authoritative system_uri, and system type
            self._registered_systems[name] = registration.system_id
            self._system_uris[registration.system_id] = registration.system_uri
            self._system_types[registration.system_id] = system_type
            logger.info(f"System '{name}' registered: {registration.system_uri}")

            return registration

        except httpx.RequestError as e:
            raise _network_error(f"Network error during registration: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPRegistrationError(f"Invalid response from backend: {e}")

    async def create_commit(
        self,
        system_id: str,
        task_id: str,
        proof_sketch: ProofSketch,
    ) -> CommitResponse:
        """
        Commit a proof sketch to the ATP Exchange (ATP v0.2.0).

        The Exchange stores only the proof sketch — it never receives the full
        invocation/outcome content.  Agents must store full proofs locally for
        challenge-response.

        The client:
        0. Signs ``"atp-commit|" + proof_hash`` with the registered key and sends
           it as ``system_signature`` (spec §11.6).
        1. Checks that ``proof_sketch.atp_metadata.system_uri`` is the system's URI
           at the Exchange, ``{exchange_url}/systems/{system_id}`` (as returned at
           registration), and refuses the commit otherwise. It never rewrites the
           URI: the sketch is the record of a Proof kept locally, and a sketch
           committed under another URI than its Proof's could not be verified
           against it.
        2. Checks that the classification is valid (``check_classification``:
           ontology v0.2.0, v0.2.1, or v0.3.0, identifiers from the registry of
           the version named, spec §6.2) and refuses the commit otherwise. For a
           v0.3 sketch, checks that ``cryptography.classification_hash`` is
           the hash of the sketch's classification (spec §5.5), and refuses the
           commit otherwise. Only a sketch that carries no classification or no
           ``classification_hash`` at all is completed: the Task is recorded as
           ``unclassified`` and the hash computed. Build Proofs with
           ``build_proof``, which sets both, so the Proof kept locally and the
           sketch committed agree.
        3. Computes the ephemeral ``proof_hash`` with the formula the sketch's
           ``spec_version`` selects and sends it alongside the proof sketch so the
           Exchange can verify it on arrival.

        Args:
            system_id: System identifier (must match a registered system)
            task_id: Task identifier (lowercase version 4 UUID; must equal
                ``proof_sketch.atp_metadata.task_id``)
            proof_sketch: Privacy-preserving proof sketch (no content)

        Returns:
            CommitResponse with commit details

        Raises:
            ATPCommitError: If the task_id is invalid, the sketch's ``system_uri`` is
                not this system's URI at the Exchange, its ``spec_version`` selects
                no ``proof_hash`` formula, its classification is not valid, its
                ``classification_hash`` does not match its classification, or
                commit creation fails
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails
        """
        # Spec §10, §11.5: task_id is a version 4 UUID and equals the sketch's task_id.
        if not is_valid_task_id(task_id):
            raise ATPCommitError(
                f"task_id must be a lowercase, hyphenated version 4 UUID (spec §10): {task_id!r}"
            )
        if proof_sketch.atp_metadata.task_id != task_id:
            raise ATPCommitError(
                f"task_id {task_id!r} does not equal proof.atp_metadata.task_id "
                f"{proof_sketch.atp_metadata.task_id!r} (spec §5.5)"
            )

        client = self._get_client()

        # Use the authoritative system_uri returned by the backend at registration time.
        # The Exchange constructs system_uri from its EXCHANGE_BASE_URL (which may differ
        # from the client's exchange_url when behind a proxy). Using the cached value
        # ensures the proof_hash is computed with the exact same URI as the backend.
        # Fall back to constructing from exchange_url when no cached value exists.
        system_uri = self._system_uris.get(
            system_id, f"{self.config.exchange_url}/systems/{system_id}"
        )
        # The sketch names the system that recorded the Proof. One that names another
        # URI is refused, not rewritten: proof_hash covers system_uri, and the Proof
        # kept locally would no longer match the commit (spec §5.5).
        if proof_sketch.atp_metadata.system_uri != system_uri:
            raise ATPCommitError(
                f"proof.atp_metadata.system_uri {proof_sketch.atp_metadata.system_uri!r} is "
                f"not the URI of system {system_id} at the Exchange, {system_uri!r} "
                "(spec §5.5); build the Proof with the system_uri returned at registration"
            )

        formula = proof_hash_formula(proof_sketch.atp_metadata.spec_version)
        if formula is None:
            raise ATPCommitError(
                f"proof.atp_metadata.spec_version {proof_sketch.atp_metadata.spec_version!r} "
                "selects no proof_hash formula (spec §5.5)"
            )

        # Substitute DEFAULT_CLASSIFICATION (unclassified) when the caller hasn't
        # provided one: the commit records that the task was not classified.
        if proof_sketch.atp_metadata.classification is None:
            if proof_sketch.cryptography.classification_hash is not None:
                raise ATPCommitError(
                    "The sketch carries a classification_hash but no classification (spec §5.5)"
                )
            proof_sketch.atp_metadata.classification = DEFAULT_CLASSIFICATION
            logger.debug(
                "No classification provided — recording the task as unclassified. "
                "Set atp_metadata.classification explicitly to build per-class "
                "reputation."
            )

        # Spec §6.1, §6.2, §11.5 step 7: the Exchange refuses a classification that is
        # not valid (an ontology version it does not accept, or an identifier outside
        # the registry of the version named), so the commit is refused here first.
        valid, reason = check_classification(proof_sketch.atp_metadata.classification_record())
        if not valid:
            raise ATPCommitError(f"The sketch's classification is not valid: {reason}")

        # Spec §5.5: a v0.3 sketch carries the hash of its classification, which
        # proof_hash covers; a v0.2.1 sketch carries none.
        if formula == PROOF_HASH_V0_3:
            expected = compute_classification_hash(
                proof_sketch.atp_metadata.classification_record()
            )
            if proof_sketch.cryptography.classification_hash is None:
                proof_sketch.cryptography.classification_hash = expected
            elif proof_sketch.cryptography.classification_hash != expected:
                raise ATPCommitError(
                    "cryptography.classification_hash is not the hash of "
                    "atp_metadata.classification (spec §5.5); the classification of a "
                    "Proof cannot change after the Proof is built"
                )
        elif proof_sketch.cryptography.classification_hash is not None:
            raise ATPCommitError("A v0.2.1 Proof Sketch carries no classification_hash (spec §5.5)")

        # Spec §5.1, §5.5: a v0.3 sketch carries its context (the empty object when
        # nothing invoked the Task) and its hash, which proof_hash covers; a v0.2.1
        # sketch carries neither.
        if formula == PROOF_HASH_V0_3:
            if proof_sketch.atp_metadata.context is None:
                if proof_sketch.cryptography.context_hash is not None:
                    raise ATPCommitError(
                        "The sketch carries a context_hash but no context (spec §5.1)"
                    )
                proof_sketch.atp_metadata.context = {}
            valid, reason = check_context(proof_sketch.atp_metadata.context)
            if not valid:
                raise ATPCommitError(f"The sketch's context is not valid: {reason}")
            expected = compute_context_hash(proof_sketch.atp_metadata.context)
            if proof_sketch.cryptography.context_hash is None:
                proof_sketch.cryptography.context_hash = expected
            elif proof_sketch.cryptography.context_hash != expected:
                raise ATPCommitError(
                    "cryptography.context_hash is not the hash of atp_metadata.context "
                    "(spec §5.5); the context of a Proof cannot change after the Proof is built"
                )
        elif (
            proof_sketch.cryptography.context_hash is not None
            or proof_sketch.atp_metadata.context is not None
        ):
            raise ATPCommitError(
                "A v0.2.1 Proof Sketch carries no context or context_hash (spec §5.5)"
            )

        # Compute ephemeral proof_hash — sent alongside the sketch so the Exchange
        # can validate it without storing it.
        try:
            proof_hash = compute_proof_hash(proof_sketch)
        except ValueError as e:
            raise ATPCommitError(str(e)) from e

        # Spec §11.6: the system signs "atp-commit|" + proof_hash with a registered key.
        if self._signing_key is None:
            raise ATPCommitError(
                "A commit must carry the system's signature (spec §11.6); configure "
                "ATPConfig(signing_key=...) with the key registered for this system"
            )
        payload = {
            "system_id": system_id,
            "task_id": task_id,
            "proof": proof_sketch.model_dump(mode="json"),
            "proof_hash": proof_hash,
            "system_signature": sign_commit(
                self._signing_key, did_from_system_uri(system_uri), proof_hash
            ),
        }

        try:
            logger.info(f"Creating commit for task {task_id} by system {system_id}...")
            response = await client.post("/api/v1/commit", json=payload)

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            # Accept both 200 OK and 201 Created
            if response.status_code not in (200, 201):
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPCommitError(
                    f"Commit creation failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            commit = CommitResponse(
                commit_id=data["commit_id"],
                system_id=data["system_id"],
                task_id=data["task_id"],
                status=data["status"],
                signature=data.get("signature"),
                cataloged_at=parse_timestamp(data["cataloged_at"])
                if data.get("cataloged_at")
                else None,
                cataloged_at_raw=data.get("cataloged_at"),
                created_at=parse_timestamp(data["created_at"]),
                message=data["message"],
                proof_hash=proof_hash,
            )

            logger.info(f"Commit created: {commit.commit_id} (status: {commit.status})")
            return commit

        except httpx.RequestError as e:
            raise _network_error(f"Network error during commit: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPCommitError(f"Invalid response from backend: {e}")

    async def get_commit(self, commit_id: str | UUID) -> Commit:
        """
        Get a commit by ID.

        Useful for verifying responses from other ATP-compliant agents.

        Args:
            commit_id: Commit identifier (UUID string or UUID object)

        Returns:
            Commit object with current status and full proof

        Raises:
            ATPQueryError: If commit not found or query fails
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails
        """
        client = self._get_client()
        commit_id_str = str(commit_id)

        try:
            logger.debug(f"Querying commit {commit_id_str}...")
            response = await client.get(f"/api/v1/commits/{commit_id_str}")

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            if response.status_code == 404:
                raise ATPNotFoundError(f"Commit {commit_id_str} not found")

            if response.status_code != 200:
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Query failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            return Commit.from_api_response(data)

        except httpx.RequestError as e:
            raise _network_error(f"Network error during commit query: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid response from backend: {e}")

    async def get_system_commits(
        self,
        system_id: str,
        status: CommitStatus | None = None,
        limit: int = 10,
        offset: int = 0,
    ) -> list[Commit]:
        """
        Get commits for a specific system.

        Args:
            system_id: System identifier
            status: Optional filter by commit status
            limit: Maximum number of results (default: 10)
            offset: Number of results to skip (default: 0)

        Returns:
            List of Commit objects

        Raises:
            ATPQueryError: If query fails
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails
        """
        client = self._get_client()

        params: dict[str, Any] = {
            "limit": limit,
            "offset": offset,
        }
        if status:
            params["status"] = status.value

        try:
            logger.debug(f"Querying commits for system {system_id}...")
            response = await client.get(f"/api/v1/systems/{system_id}/commits", params=params)

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            if response.status_code != 200:
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Query failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            return [Commit.from_api_response(item) for item in data]

        except httpx.RequestError as e:
            raise _network_error(f"Network error during commit query: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid response from backend: {e}")

    async def get_commit_by_system_and_task(
        self,
        system_id: str,
        task_id: str | UUID,
    ) -> Commit:
        """
        Get a commit by system_id and task_id.

        This is useful for verifying responses from other ATP agents when you know
        both the system_id (from agent card) and task_id (from A2A response).

        Args:
            system_id: System identifier from ATP metadata
            task_id: Task identifier from A2A response

        Returns:
            Commit object

        Raises:
            ATPQueryError: If commit not found or query fails
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails
        """
        client = self._get_client()
        task_id_str = str(task_id)

        try:
            logger.debug(f"Querying commit for system {system_id}, task {task_id_str}...")
            response = await client.get(f"/api/v1/systems/{system_id}/tasks/{task_id_str}/commit")

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            if response.status_code == 404:
                raise ATPNotFoundError(
                    f"No commit found for system_id={system_id}, task_id={task_id_str}"
                )

            if response.status_code != 200:
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Query failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            return Commit.from_api_response(data)

        except httpx.RequestError as e:
            raise _network_error(f"Network error during commit query: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid response from backend: {e}")

    async def get_system(self, system_id: str) -> System:
        """
        Get system details by ID (``GET /systems/{id}``), read with this client's API
        key (an Exchange may require its credential for a system's metadata, spec
        §4.6, §12.1).

        Args:
            system_id: System identifier

        Returns:
            System object

        Raises:
            ATPQueryError: If system not found or query fails
            ATPNetworkError: If network communication fails
            ATPCredentialRequiredError: If the Exchange refuses the API key (401);
                an ``ATPAuthError``
        """
        client = self._get_client()

        try:
            logger.debug(f"Querying system {system_id}...")
            response = await client.get(f"/api/v1/systems/{system_id}")

            if response.status_code == 401:
                raise _credential_refused(f"the record of system {system_id}")

            if response.status_code == 404:
                raise ATPNotFoundError(f"System {system_id} not found")

            if response.status_code != 200:
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Query failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            return System.from_api_response(data)

        except httpx.RequestError as e:
            raise _network_error(f"Network error during system query: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid response from backend: {e}")

    async def verify_response(
        self,
        commit_id: str | UUID,
        outcome: dict[str, Any],
    ) -> bool:
        """
        Verify a received outcome against the commit's ``outcome_hash`` (spec §8.2).

        ``outcome`` is the recorded outcome object received in the response
        context (§7.3); it is hashed exactly as received — never rebuilt from
        response text.

        Args:
            commit_id: Commit identifier to verify against
            outcome: The ``outcome`` object from the response

        Returns:
            True if the outcome hash matches the commit, False otherwise

        Raises:
            TypeError: If ``outcome`` is not an object
            ATPVerificationError: If the commit cannot be fetched
        """
        if not isinstance(outcome, dict):
            raise TypeError(
                "verify_response needs the recorded outcome object (spec §7.3), not response text"
            )
        try:
            commit = await self.get_commit(commit_id)
        except (ATPQueryError, ATPNetworkError) as e:
            raise ATPVerificationError(f"Failed to verify response: {e}")
        verified, message = verify_outcome(outcome, commit.proof_sketch)
        if verified:
            logger.info(f"Response verified for commit {commit_id}")
        else:
            logger.warning(f"Response for commit {commit_id}: {message}")
        return verified

    async def verify_response_context(
        self,
        response: dict[str, Any],
        *,
        caller_task_id: str | None = None,
        caller_system_uri: str | None = None,
    ) -> tuple[bool, str, Dependency | None]:
        """
        Inline verification of a delegated Task's response (spec §7.3, §8.2 step 4).

        Reads ``atp_metadata.responder_system_uri``/``responder_task_id`` and the
        recorded ``outcome`` from the response — in any binding of §7.5: an HTTP
        body, an MCP ``CallToolResult`` (``_meta["atp/response"]``), or an A2A
        reply (``metadata["atp/response"]``) — fetches the committed Proof
        Sketch, and compares ``outcome_hash`` with the hash of the outcome as
        received; in a v0.3 sketch it checks ``context_hash`` and, given the caller's
        Task (``caller_task_id``; the caller's System URI defaults to this client's),
        that ``context.invoked_by`` names it (§8.2 step 4). A full check of every hash
        uses ``challenge()``. ``receive_answer`` adds the bounded wait for a commit that
        cannot be read yet (§8.2, "An answer whose commit cannot be read").

        Returns:
            ``(verified, message, dependency)`` — ``dependency`` is the entry to
            declare in this system's own Proof (§8.2 step 6), carrying the
            integrity evaluation; ``None`` when no verdict could be reached
            (malformed context or Exchange unreachable).
        """
        response = response_context_of(response) or {}
        meta = response.get("atp_metadata")
        if not isinstance(meta, dict):
            return False, "Response carries no atp_metadata response context", None
        system_uri = meta.get("responder_system_uri")
        task_id = meta.get("responder_task_id")
        if not isinstance(system_uri, str) or not isinstance(task_id, str):
            return False, "Response context lacks responder_system_uri/responder_task_id", None
        system_id = system_uri.rstrip("/").rsplit("/", 1)[-1]
        try:
            commit = await self.get_commit_by_system_and_task(system_id, task_id)
        except ATPError as e:
            return False, f"Failed to verify with ATP Exchange: {e}", None
        verified, message = verify_outcome(response.get("outcome"), commit.proof_sketch)
        if verified:
            verified, message = check_answer_context(
                commit.proof_sketch,
                caller_system_uri=(caller_system_uri or self.system_uri)
                if caller_task_id
                else None,
                caller_task_id=caller_task_id,
            )
        dependency = Dependency(
            system_uri=system_uri,
            task_id=task_id,
            evaluations=[
                DependencyEvaluation(
                    evaluation_type=AssessmentDimension.INTEGRITY.value,
                    evaluation_result=(
                        IntegrityAssessment.VERIFIED.value
                        if verified
                        else IntegrityAssessment.COMPROMISED.value
                    ),
                    evaluated_at=datetime.now(UTC),
                )
            ],
        )
        return verified, message, dependency

    async def verify_stream(
        self,
        received: list[Any],
        final: dict[str, Any],
        binding: str,
    ) -> tuple[bool, str, Dependency | None]:
        """
        Verify a streamed response (spec §7.8) before relying on it: the intermediate
        messages ``received`` (as they arrived, with their ``atp/stream``) against the
        final message ``final`` (its response context in any binding of §7.5) —
        ``seq`` without a gap, the running hash, the messages equal to the
        ``seq``-bearing entries of ``outcome.stream`` — and the outcome against the
        commit (``verify_response_context``). ``binding`` is ``mcp``, ``a2a``, or
        ``http``.

        Returns:
            ``(verified, message, dependency)`` as ``verify_response_context``; a
            stream that does not check marks the dependency Integrity
            ``compromised``.
        """
        context = response_context_of(final) or {}
        check = verify_stream(received, context, binding)
        verified, message, dependency = await self.verify_response_context(context)
        if check.verified:
            return verified, message, dependency
        if dependency is not None:
            for evaluation in dependency.evaluations:
                if evaluation.evaluation_type == AssessmentDimension.INTEGRITY.value:
                    evaluation.evaluation_result = IntegrityAssessment.COMPROMISED.value
        return False, f"stream: {check.reason}", dependency

    async def receive_answer(
        self,
        response: Any,
        *,
        caller_task_id: str | None = None,
        caller_system_uri: str | None = None,
        received: list[Any] | None = None,
        binding: str | None = None,
        context: dict[str, Any] | None = _UNSET,
        wait_seconds: float = ANSWER_COMMIT_SECONDS,
        report: bool = True,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        retry_initial: float = 0.5,
    ) -> AnswerCheck:
        """
        Receive a complete answer as a caller (spec §8.2), any caller: an agent, a
        Construct, or any system that made a request within its Task ``caller_task_id``.

        The answer's response context (§7.3) names the Task that answered. Its commit is
        read; while it cannot be read, or the answer is marked ``commit_pending``
        (§8.1), it is read again with backoff for at most ``wait_seconds`` (300 by
        default, never more) from now. Read: the outcome as received is checked against
        ``outcome_hash`` (§8.2 step 4), a streamed answer (``received`` and ``binding``)
        against its record (§7.8), and the commitment's context: its ``context_hash``
        and, when ``caller_task_id`` (and the caller's System URI, by default this
        client's) are given, that ``context.invoked_by`` names them. Not read within the
        bound: the answer is uncommitted — the dependency carries Integrity
        ``compromised``, a signed assessment of the Task is submitted (``report``), and
        the caller records the answer as received (``AnswerCheck.answer``) and commits
        its own Task: it never holds its own commit for a callee's beyond the bound.

        An answer that names no Task has no commit to read: it is recorded as received,
        with no dependency and no assessment (``names_task`` false).

        ``response`` is the response as received, complete (the whole JSON-RPC response
        object of an MCP or A2A response, the body of an HTTP response), and
        ``received`` the messages of a streamed answer before it, as received: the
        answer recorded is both, unchanged (``answer_as_received``). ``context``, when
        given, is the response context to check in place of the one found in
        ``response`` (``None``: the answer names no Task).

        ``sleep`` and ``clock`` are injectable (tests); ``wait_seconds`` above 300 is
        taken as 300.
        """
        if context is _UNSET:
            context = response_context_of(response)
        context = context or {}
        meta = context.get("atp_metadata") if isinstance(context, dict) else None
        answer = answer_as_received(response, received)
        system_uri = meta.get("responder_system_uri") if isinstance(meta, dict) else None
        task_id = meta.get("responder_task_id") if isinstance(meta, dict) else None
        if not isinstance(system_uri, str) or not isinstance(task_id, str):
            return AnswerCheck(
                False,
                "The answer names no Task: recorded as received",
                None,
                answer=answer,
                names_task=False,
            )
        caller_system_uri = caller_system_uri or self.system_uri
        pending = bool(meta.get("commit_pending")) if isinstance(meta, dict) else False
        system_id = system_uri.rstrip("/").rsplit("/", 1)[-1]
        wait = max(0.0, min(float(wait_seconds), ANSWER_COMMIT_SECONDS))
        until = clock() + wait
        delay = retry_initial
        commit: Commit | None = None
        while True:
            try:
                commit = await self.get_commit_by_system_and_task(system_id, task_id)
            except ATPNotFoundError:
                commit = None
            except ATPError as e:
                logger.warning(f"Reading the commit of {task_id} failed: {e}")
                commit = None
            if commit is not None:
                break
            now = clock()
            if now >= until:
                break
            await sleep(min(delay, until - now))
            delay = min(delay * 2, 30.0)
        if commit is None:
            dependency = Dependency(
                system_uri=system_uri,
                task_id=task_id,
                evaluations=[
                    DependencyEvaluation(
                        evaluation_type=AssessmentDimension.INTEGRITY.value,
                        evaluation_result=IntegrityAssessment.COMPROMISED.value,
                        evaluated_at=datetime.now(UTC),
                    )
                ],
            )
            reported = False
            recorded_at: datetime | None = None
            if report:
                try:
                    record = await self.report_assessment(
                        assessed_system_id=system_id,
                        assessed_task_id=task_id,
                        dimension=AssessmentDimension.INTEGRITY,
                        assessment=IntegrityAssessment.COMPROMISED.value,
                        assessed_at=datetime.now(UTC),
                        assessor_task_id=caller_task_id,
                        evidence=answer,
                    )
                    reported = record is not None
                    recorded_at = (record.recorded_at if record else None) or datetime.now(UTC)
                except (ATPError, RuntimeError) as e:
                    logger.warning(f"Reporting the uncommitted answer of {task_id} failed: {e}")
            why = "marked commit_pending and " if pending else ""
            return AnswerCheck(
                False,
                f"The answer is {why}without a commit that can be read within {wait:g} s "
                "(spec §8.2): recorded as received, the Task listed as compromised",
                dependency,
                uncommitted=True,
                reported=reported,
                answer=answer,
                recorded_at=recorded_at if caller_task_id else None,
            )
        verified, message = verify_outcome(context.get("outcome"), commit.proof_sketch)
        if verified:
            verified, message = check_answer_context(
                commit.proof_sketch,
                caller_system_uri=caller_system_uri if caller_task_id else None,
                caller_task_id=caller_task_id,
            )
        if verified and received is not None and binding is not None:
            checked = verify_stream(received, context, binding)
            if not checked.verified:
                verified, message = False, f"stream: {checked.reason}"
        dependency = Dependency(
            system_uri=system_uri,
            task_id=task_id,
            evaluations=[
                DependencyEvaluation(
                    evaluation_type=AssessmentDimension.INTEGRITY.value,
                    evaluation_result=(
                        IntegrityAssessment.VERIFIED.value
                        if verified
                        else IntegrityAssessment.COMPROMISED.value
                    ),
                    evaluated_at=datetime.now(UTC),
                )
            ],
        )
        return AnswerCheck(verified, message, dependency, answer=answer)

    async def check_omission(
        self,
        caller_system_uri: str,
        caller_task_id: str,
        own_task_id: str,
        *,
        evidence: Any = None,
        signed: bool = False,
        served_at: datetime | None = None,
        report: bool = True,
    ) -> OmissionCheck:
        """
        The omission check of spec §9.5, which any system that served a request made
        within a caller's Task MAY run: once the caller's Task (the ``invoked_by`` of
        this system's own Task ``own_task_id``) is committed, its commitment lists
        ``own_task_id`` among its dependencies. A caller Task with no commit by the end
        of the caller's registered retention window (``proof_ttl_seconds`` after
        ``served_at``) counts as a missing listing.

        A missing listing is a finding only with the request as evidence: ``signed``
        true and ``evidence`` the Proof of this system's own Task, which records the
        signed request (§5.1). Then Integrity ``compromised`` of the caller's Task is
        submitted through the Assessment API with ``evidence_hash`` the hash of that
        Proof. An unsigned request is never evidence: anyone could have sent it under
        the caller's name, so no finding is filed on it (``reported`` stays false).

        Reads the commitment of the caller's Task, to which this system is a party (its
        own Task names it in its context, §5.2).
        """
        system_id = caller_system_uri.rstrip("/").rsplit("/", 1)[-1]
        try:
            commit = await self.get_commit_by_system_and_task(system_id, caller_task_id)
        except ATPNotFoundError:
            commit = None
        except ATPError as e:
            return OmissionCheck("unreadable", f"The caller's commitment cannot be read: {e}")
        own_uri = self.system_uri
        if commit is not None:
            listed = any(
                d.task_id == own_task_id
                and (own_uri is None or d.system_uri is None or same_system(d.system_uri, own_uri))
                for d in commit.proof_sketch.dependencies
            )
            if listed:
                return OmissionCheck("listed", "The caller's commitment lists this Task")
        else:
            try:
                system = await self.get_system(system_id)
                ttl = getattr(system, "proof_ttl_seconds", None)
            except ATPError:
                ttl = None
            start = served_at or datetime.now(UTC)
            if not isinstance(ttl, int):
                return OmissionCheck(
                    "pending",
                    "The caller's Task is not committed yet, and its retention window cannot "
                    "be read (spec §9.5: never counted)",
                )
            if datetime.now(UTC) < start + timedelta(seconds=ttl):
                return OmissionCheck(
                    "pending",
                    "The caller's Task is not committed yet",
                    retain_until=start + timedelta(seconds=ttl),
                )
        if not (signed and evidence is not None):
            return OmissionCheck(
                "omitted",
                "The caller's commitment omits this Task; the request was not signed, so no "
                "finding is filed (spec §9.5)",
            )
        reported = False
        recorded_at: datetime | None = None
        if report:
            try:
                record = await self.report_assessment(
                    assessed_system_id=system_id,
                    assessed_task_id=caller_task_id,
                    dimension=AssessmentDimension.INTEGRITY,
                    assessment=IntegrityAssessment.COMPROMISED.value,
                    assessed_at=datetime.now(UTC),
                    assessor_task_id=own_task_id,
                    evidence=evidence,
                )
                reported = record is not None
                recorded_at = (record.recorded_at if record else None) or datetime.now(UTC)
            except (ATPError, RuntimeError) as e:
                logger.warning(f"Reporting the omission by {caller_task_id} failed: {e}")
        return OmissionCheck(
            "omitted", "The caller's commitment omits this Task", reported, recorded_at
        )

    async def check_token_call_listing(self, proof: dict[str, Any]) -> tuple[bool, str]:
        """
        §9.2 step 13 for a Construct's Task for a call made with a token: the Construct's
        Task its context names lists the challenged Task among its dependencies, once
        committed (a Task not yet committed passes). Any other Proof passes here.
        """
        invoker = token_call_invoker(proof)
        if invoker is None:
            return True, "Not a Task for a call made with a token"
        system_id = invoker["system_uri"].rstrip("/").rsplit("/", 1)[-1]
        task_id = (proof.get("atp_metadata") or {}).get("task_id")
        try:
            commit = await self.get_commit_by_system_and_task(system_id, invoker["task_id"])
        except ATPNotFoundError:
            return True, "The Construct's Task the context names is not committed yet"
        system_uri = (proof.get("atp_metadata") or {}).get("system_uri")
        if any(
            d.task_id == task_id and same_system(d.system_uri, system_uri)
            for d in commit.proof_sketch.dependencies
        ):
            return True, "The Construct's Task lists the call"
        return False, "The Construct's Task the context names does not list the call (§9.2)"

    def target_did(self, system_id: str) -> str:
        """The DID of a system registered at this client's Exchange (spec §4.6)."""
        return did_from_system_uri(f"{self.exchange_base_uri()}/systems/{system_id}")

    def challenge_request(
        self,
        task_id: str,
        target_did: str,
        *,
        caller_task_id: str | None = None,
        request_id: int | str = 1,
    ) -> dict[str, Any]:
        """
        Build a signed ``atp.challenge`` JSON-RPC request (spec §7.5, §10, §12.2).

        ``params.atp_invocation`` carries a UCAN invocation signed with this
        system's registered key: ``iss`` this system, ``sub`` the target,
        ``cmd`` ``/atp/challenge``, ``args`` ``{"task_id": …}``, and
        ``meta.atp.caller_task_id`` when the Challenge is made within a Task. The
        invocation's ``iss`` identifies the challenger; no ``challenger`` object is
        sent (it is optional and informational, §12.2).

        Raises:
            RuntimeError: If no system is registered or no signing key is configured
        """
        system_id, did, key = self.system_id, self.did, self._signing_key
        if system_id is None or did is None or key is None:
            raise RuntimeError(
                "Signing a challenge needs a registered system and its signing key "
                "(spec §7.5). Call register_system() first."
            )
        invocation = challenge_invocation(
            key, iss=did, target=target_did, task_id=task_id, caller_task_id=caller_task_id
        )
        params: dict[str, Any] = {"task_id": task_id}
        return {
            "jsonrpc": "2.0",
            "method": "atp.challenge",
            "params": with_jsonrpc_params(params, SignedEnvelopes.of(invocation)),
            "id": request_id,
        }

    async def challenge(
        self,
        agent_url: str,
        task_id: str,
        verify: bool = True,
        assessor_task_id: str | None = None,
        target_system_id: str | None = None,
        target_did: str | None = None,
        findings: Any = None,
        *,
        silence: Silence | None = None,
        silence_period: float | None = None,
        wait: bool = True,
        on_attempt: Callable[[Silence], Awaitable[None]] | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[Any]] | None = None,
    ) -> tuple[Proof, bool, str]:
        """
        Challenge an ATP-compliant agent to provide proof for a task and verify it.

        Sends a signed JSON-RPC challenge (spec §7.5, §10), receives the full Proof
        (spec §5.1), then verifies it against the ATP Exchange in a single call —
        hashing the received objects exactly as received. Callers just inspect the
        returned ``(verified, message)`` — they never need to touch raw hashes or
        proof fields.

        After a definite verdict, the client automatically reports an integrity
        assessment (``verified`` or ``compromised``) to the ATP Exchange; nothing is
        reported when the Exchange could not be consulted. The assessment is
        fire-and-forget: a failure to report does NOT cause ``challenge()`` to raise.

        Args:
            agent_url: Base URL of the agent (e.g., "http://localhost:8012")
            task_id: Task identifier to challenge for
            verify: If True (default), automatically verifies against ATP Exchange
            assessor_task_id: Optional: the caller's own ATP task_id for this
                verification work (links the assessment to a challengeable proof,
                and is the signed request's ``caller_task_id``). Pass
                ``verification_task.atp_task_id`` when calling from within an
                ``atp_task`` context.
            target_system_id: The challenged system's id at the Exchange. Names
                the target the Challenge is signed for (its ``sub``) when
                ``target_did`` is not given. When the target answers
                -32001/-32002, the raised ``ATPChallengeError.unproducible`` tells
                whether the target committed the task and is still inside its
                retention window.
            target_did: The challenged system's DID (spec §4.6).
            findings: The assessments through which the challenger reached this Task as
                the evidence of a finding (``AssessmentRecord`` objects, or their JSON
                objects, as ``get_assessments`` reads them on the Task they assess): each
                whose ``assessor_task_id`` is ``task_id`` and which carries an
                ``evidence_hash`` restarted the retention of its Proof (spec v0.3 §5.1).
                The window is then counted from the latest of their ``recorded_at``; the
                Proof returned must hash to each ``evidence_hash`` (otherwise it is not
                the evidence: ``verified`` is false); and a -32001, a -32002, or no
                answer before the window ends is unproducible (§12.2), after it is not.
                ``target_system_id`` defaults to their ``assessor_system_id``. Without
                findings the window is the commitment's alone: lenient by design, it
                never calls a Proof unproducible before the target's window has ended.
            silence: The record of earlier unanswered attempts of this Challenge, as
                journaled (``Silence.from_json``), to resume a period where it stood
                after a restart: still counted from its first attempt.
            silence_period: The period of retries in seconds (default
                ``ATPConfig.challenge_silence_seconds``, 300); never more than 300: a
                larger value behaves as 300 (spec §12.2).
            wait: True (default): retry an unanswered Challenge over the period, with
                backoff, until it is answered or the silence is established. False: make
                one attempt; on no answer, raise ``ATPNetworkError`` with ``silence``
                pending (``silence.next_at()`` says when to try again, passing it back
                as ``silence``). A caller that must not block on the period (a
                principal waiting for an answer) uses False and continues in the
                background.
            on_attempt: Awaited with the record after each unanswered attempt, to
                journal it with the caller's pending work.
            clock, sleep: The clock (epoch seconds) and the wait (for tests).

        No answer — the connection fails or times out, or what comes back is not a
        JSON-RPC response — establishes nothing by itself (spec §12.2). Silence counts
        as a Proof the target cannot produce only when every attempt of the period was
        unanswered, at least three, the last at the period's end, and the last inside
        the retention window. An answer ends the period at once: the Proof (verified),
        or a JSON-RPC error (``-32001``/``-32002`` decisive; any other code
        undetermined). A transport refused by this client's own policy (§7.7), and a
        canceled call, count for nothing.

        Returns:
            ``(proof, verified, message)`` — always a 3-tuple.
            ``verified`` is ``True`` only when hashes match the Exchange record.

        Raises:
            ATPChallengeError: If the target answers with a JSON-RPC error
            ATPQueryError: If the challenge request fails or the proof is unparseable
            ATPNetworkError: If the target gave no answer: with ``silence``, the
                record of the attempts. Once ``silence.established``, its
                ``unproducible`` is set when the target system is known: ``True`` when
                the Task is committed and its retention window had not ended at the last
                attempt. Before then (``wait=False``) ``unproducible`` is ``None``.
            ValueError: If neither ``target_system_id`` nor ``target_did`` is given
            RuntimeError: If no system has been registered (challenger identity required)

        Example::

            async with atp_task(client, store, query=q) as vt:
                proof, verified, msg = await client.challenge(
                    agent_url="http://other-agent:8100",
                    task_id="1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a",
                    target_system_id="a1b2b3",
                    assessor_task_id=vt.atp_task_id,
                )
            if verified:
                logger.info("✅ %s", msg)
            else:
                logger.warning("❌ %s", msg)
        """
        if target_system_id is None:
            for finding in findings or ():
                if _finding_member(finding, "assessor_task_id") == task_id:
                    target_system_id = _finding_member(finding, "assessor_system_id")
                    break
        cited = evidence_findings(findings, target_system_id, task_id)
        if target_did is None:
            if target_system_id is None:
                raise ValueError(
                    "A Challenge is signed for its target (sub, spec §10): pass "
                    "target_system_id or target_did"
                )
            target_did = self.target_did(target_system_id)
        clock = clock or time.time
        sleep = sleep or asyncio.sleep
        if silence is None:
            configured = (
                silence_period
                if silence_period is not None
                else getattr(self.config, "challenge_silence_seconds", None)
            )
            silence = Silence(task_id, period=bounded_silence_period(configured))

        async def no_answer_error(cause: BaseException | None) -> ATPNetworkError:
            assert silence is not None
            if silence.established:
                error = ATPNetworkError(
                    f"No answer to the Challenge for task {task_id} over "
                    f"{silence.period:g} s: {silence.describe()} (spec §12.2)"
                )
                if target_system_id:
                    # Silence counts only when every attempt fell inside the retention
                    # window: checked at the last one (§12.2).
                    error.unproducible = await self.committed_within_retention(
                        target_system_id, task_id, findings=findings, at=silence.last
                    )
                    if error.unproducible:
                        logger.warning(
                            f"{target_system_id} gave no answer to any Challenge for task "
                            f"{task_id} over the period, inside its retention window: it "
                            "cannot produce the Proof it committed to (spec §12.2)"
                        )
            else:
                due = silence.next_at()
                when = datetime.fromtimestamp(due, tz=UTC).isoformat() if due is not None else "?"
                error = ATPNetworkError(
                    f"No answer to the Challenge for task {task_id} "
                    f"({len(silence.attempts)} attempt(s)); a single unanswered attempt "
                    f"establishes nothing: the next attempt is due at {when} (spec §12.2)"
                )
            error.silence = silence
            if cause is not None:
                error.__cause__ = cause
            return error

        if silence.established:
            raise await no_answer_error(None)

        logger.info(f"Challenging agent at {agent_url} for task {task_id}...")
        while True:
            due = silence.next_at()
            if wait and due is not None and clock() < due:
                await sleep(due - clock())
            attempted_at = clock()
            try:
                data = await self._challenge_once(agent_url, task_id, target_did, assessor_task_id)
            except _NoAnswerError as e:
                silence.record(attempted_at)
                if on_attempt is not None:
                    await on_attempt(silence)
                if silence.established or not wait:
                    raise await no_answer_error(e.cause) from e.cause
                logger.warning(f"{e}; retrying (spec §12.2)")
                continue
            break

        try:
            # Check for JSON-RPC error: an answer, decisive at once (§12.2).
            if "error" in data and data.get("error"):
                error = data["error"]
                error = error if isinstance(error, dict) else {"message": str(error)}
                error_message = error.get("message", "Unknown error")
                error_code = error.get("code", -1)
                error_data = error.get("data")
                error_reason = (
                    error_data.get("reason", "unknown")
                    if isinstance(error_data, dict)
                    else "unknown"
                )

                unproducible = None
                if target_system_id and error_code in (-32001, -32002):
                    unproducible = await self.committed_within_retention(
                        target_system_id, task_id, findings=findings, at=attempted_at
                    )
                    if unproducible:
                        logger.warning(
                            f"{target_system_id} cannot produce the Proof it committed for "
                            f"task {task_id} within its retention window (spec §12.2)"
                        )
                raise ATPChallengeError(
                    f"Challenge failed (code {error_code}): {error_message} (reason: {error_reason})",
                    code=error_code,
                    reason=error_reason,
                    unproducible=unproducible,
                )

            # Extract result
            if "result" not in data:
                raise ATPQueryError("Invalid JSON-RPC response: missing 'result' field")

            # The result is the full Proof of spec §5.1. Verification hashes the
            # raw JSON as received; the parsed model is what the caller gets back.
            raw_proof = data["result"]
            try:
                proof = Proof.model_validate(raw_proof)
            except Exception as e:
                logger.error(f"Failed to parse Proof: {e}")
                raise ATPQueryError(f"Invalid proof structure from agent: {e}") from e

            logger.info(f"✓ Challenge successful for task {task_id}")

            # If verification disabled, return proof only
            if not verify:
                logger.warning("Verification disabled - proof not validated against ATP Exchange")
                return proof, False, "Verification skipped"

            verified, message, definite = await self._verify_raw(raw_proof)
            # The evidence of a finding is the Proof as stored: it must hash to the
            # finding's evidence_hash, or the target cannot produce what it cited.
            if cited and any(hash_evidence(raw_proof) != h for h, _ in cited):
                verified, definite = False, True
                message = (
                    "The Proof returned does not hash to the evidence_hash of the "
                    "finding that cites it: not the evidence (spec §12.2)"
                )

            # Auto-report a definite integrity verdict — fire-and-forget.
            # A failure to report does NOT cause challenge() to raise.
            if definite:
                assessed_system_id = proof.atp_metadata.system_uri.rstrip("/").rsplit("/", 1)[-1]
                try:
                    await self.report_assessment(
                        assessed_system_id=assessed_system_id,
                        assessed_task_id=proof.task_id,
                        dimension=AssessmentDimension.INTEGRITY,
                        assessment=(
                            IntegrityAssessment.VERIFIED
                            if verified
                            else IntegrityAssessment.COMPROMISED
                        ),
                        assessed_at=datetime.now(UTC),
                        assessor_task_id=assessor_task_id,
                        evidence=raw_proof,  # the Proof the Challenge returned (§9.3)
                    )
                    logger.info(
                        f"Integrity assessment reported: "
                        f"{'verified' if verified else 'compromised'} "
                        f"for {assessed_system_id}/{proof.task_id}"
                    )
                except Exception as e:
                    logger.warning(f"Failed to report integrity assessment (non-fatal): {e}")

            return proof, verified, message
        except ATPQueryError:
            # Re-raise our custom exceptions
            raise
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid response from agent: {e}")

    async def _challenge_once(
        self,
        agent_url: str,
        task_id: str,
        target_did: str,
        assessor_task_id: str | None,
    ) -> dict[str, Any]:
        """
        One attempt of a Challenge: a freshly signed request (a new nonce, ``iat`` and
        ``exp``, spec §7.5), sent to ``agent_url``. Returns the JSON-RPC response, with
        any HTTP status. Raises ``_NoAnswerError`` when there is none (the connection failed
        or timed out, or what came back is not a JSON-RPC response), and a
        ``TransportSecurityError`` when this client's own transport policy refused the
        connection (§7.7), which is not the target's silence.
        """
        request_payload = self.challenge_request(
            task_id, target_did, caller_task_id=assessor_task_id
        )
        try:
            async with httpx.AsyncClient(
                timeout=self.config.commit_timeout, verify=self.tls_verify(agent_url)
            ) as agent_client:
                response = await agent_client.post(agent_url, json=request_payload)
        except httpx.RequestError as e:
            error = _network_error(f"Network error during challenge: {e}", e)
            if not isinstance(error, ATPNetworkError):
                raise error from e  # the challenger's own TLS policy (§7.7)
            raise _NoAnswerError(f"No answer to the Challenge for task {task_id}: {e}", e) from e
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict) or not (
            ("error" in data and data.get("error")) or "result" in data
        ):
            detail = (response.text or "").strip()[:200] or "no body"
            raise _NoAnswerError(
                f"No JSON-RPC answer to the Challenge for task {task_id} "
                f"(status {response.status_code}: {detail})"
            )
        return data

    async def committed_within_retention(
        self,
        system_id: str,
        task_id: str,
        findings: Any = None,
        at: datetime | float | None = None,
    ) -> bool | None:
        """
        Whether ``system_id`` committed ``task_id`` and must still hold its Proof (§12.2)
        at ``at`` (a datetime or epoch seconds; default now): the time of a decisive
        answer, or of the last attempt of a period of silence.

        A Challenge answered with -32001 or -32002 for such a task means the target
        cannot produce a Proof it committed to; the Challenger MAY then record
        Integrity as compromised. This method only reports the condition.

        Returns:
            ``True`` if the Proof Sketch is committed and its retention window
            (the system's registered ``proof_ttl_seconds`` after the later of the sketch
            ``timestamp`` and the latest ``recorded_at`` of the ``findings`` given that
            cite the task's Proof as evidence, spec v0.3 §5.1) has not elapsed;
            ``False`` if the task is not committed or the window has elapsed; ``None``
            if it cannot be determined (no registered retention window, or the
            Exchange could not be queried). Without findings the window is the
            commitment's alone, which never reports ``True`` after the target's window
            has ended, but may miss a Proof the target was still bound to produce.
        """
        try:
            commit = await self.get_commit_by_system_and_task(system_id, task_id)
        except ATPNotFoundError:
            return False
        except ATPError as e:
            logger.warning(f"Could not look up commit {system_id}/{task_id}: {e}")
            return None
        try:
            system = await self.get_system(system_id)
        except ATPError as e:
            logger.warning(f"Could not look up system {system_id}: {e}")
            return None
        if system.proof_ttl_seconds is None:
            return None
        start = commit.proof_sketch.timestamp
        for _, recorded in evidence_findings(findings, system_id, task_id):
            start = max(start, recorded)
        retention_ends = start + timedelta(seconds=system.proof_ttl_seconds)
        if at is None:
            when = datetime.now(UTC)
        elif isinstance(at, datetime):
            when = at if at.tzinfo else at.replace(tzinfo=UTC)
        else:
            when = datetime.fromtimestamp(at, tz=UTC)
        return when < retention_ends

    async def report_assessment(
        self,
        assessed_system_id: str,
        assessed_task_id: str,
        dimension: AssessmentDimension,
        assessment: str,
        assessed_at: datetime,
        assessor_task_id: str | None = None,
        *,
        evidence: Any = None,
        evidence_hash: str | None = None,
    ) -> AssessmentRecord | None:
        """
        Report a trust assessment verdict to the ATP Exchange.

        Phase 1: ``challenge()`` calls this automatically for integrity assessments.
        Quality and compliance assessments can be submitted directly by authorized
        third-party evaluators.

        Args:
            assessed_system_id: System ID of the agent whose task is being assessed
            assessed_task_id: Task ID being assessed
            dimension: Assessment dimension (integrity / quality / compliance)
            assessment: Verdict string consistent with the dimension
                - integrity:  'verified' | 'compromised'
                - quality:    'passed'   | 'failed'
                - compliance: 'compliant'| 'non-compliant'
            assessed_at: When the assessment was performed
            assessor_task_id: Optional: the assessor's own ATP task_id (links the
                assessment to a challengeable proof of the assessment act itself)
            evidence: Optional: the record examined (for Integrity, the Proof the
                Challenge returned, as received); its hash is sent as ``evidence_hash``
            evidence_hash: Optional: that hash, when the record is not at hand

        The request is signed with the registered key (``assessor_signature``, spec
        §9.3): ``"atp-assess|"`` + the canonical JSON of the request without it.

        Returns:
            AssessmentRecord on success, None if the Exchange returned 409 (duplicate)

        Raises:
            ATPQueryError: If submission fails with a non-409 error
            ATPNetworkError: If network communication fails
            RuntimeError: If no system has been registered
        """
        if not self._registered_systems:
            raise RuntimeError(
                "Cannot report assessment — no system registered. Call register_system() first."
            )

        assessor_name = list(self._registered_systems.keys())[0]
        assessor_system_id = self._registered_systems[assessor_name]

        client = self._get_client()

        # Use getattr so both plain str and str-Enum values serialize correctly.
        payload: dict[str, Any] = {
            "assessor_system_id": assessor_system_id,
            "assessed_system_id": assessed_system_id,
            "assessed_task_id": assessed_task_id,
            "dimension": getattr(dimension, "value", dimension),
            "assessment": getattr(assessment, "value", assessment),
            "assessed_at": canonical_timestamp(assessed_at),
        }
        if assessor_task_id is not None:
            payload["assessor_task_id"] = assessor_task_id
        if evidence is not None:
            computed = hash_evidence(evidence)
            if evidence_hash is not None and evidence_hash != computed:
                raise ValueError("evidence_hash is not the hash of evidence")
            evidence_hash = computed
        if evidence_hash is not None:
            if not is_evidence_hash(evidence_hash):
                raise ValueError("evidence_hash is sha256: and 64 lowercase hex digits (§9.3)")
            payload["evidence_hash"] = evidence_hash
        key, did = self._signing_key, self.did
        if key is None or did is None:
            raise RuntimeError(
                "An assessment is signed with the assessor's registered key (spec §9.3): "
                "configure ATPConfig(signing_key=...) and register first"
            )
        payload["assessor_signature"] = sign_assessment(key, did, payload)

        try:
            response = await client.post("/api/v1/assess", json=payload)

            # 409 = duplicate assessment for this dimension; treat as success
            if response.status_code == 409:
                logger.debug(
                    f"Assessment already exists for {assessed_system_id}/{assessed_task_id} "
                    f"dimension={dimension} — skipping."
                )
                return None

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            if response.status_code not in (200, 201):
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Assessment submission failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            dim_value = getattr(dimension, "value", dimension)
            return AssessmentRecord(
                assessment_id=data["assessment_id"],
                assessor_system_id=assessor_system_id,
                assessor_task_id=assessor_task_id,
                assessed_system_id=assessed_system_id,
                assessed_task_id=assessed_task_id,
                dimension=AssessmentDimension(dim_value),
                assessment=getattr(assessment, "value", assessment),
                assessed_at=assessed_at,
                created_at=parse_timestamp(data["recorded_at"]),
                recorded_at=parse_timestamp(data["recorded_at"]),
                evidence_hash=evidence_hash,
                assessor_signature=payload["assessor_signature"],
                signed_request={k: v for k, v in payload.items() if k != "assessor_signature"},
            )

        except httpx.RequestError as e:
            raise _network_error(f"Network error reporting assessment: {e}", e) from e

    async def verify_assessment(self, record: AssessmentRecord) -> bool:
        """
        Verify a read assessment's ``assessor_signature`` over its ``signed_request``
        (returned verbatim, spec §9.3) against the assessor's key history: the key
        its ``kid`` names, of the assessor's DID, valid at ``recorded_at`` (receipt).

        Returns ``False`` for an unsigned record or a signature that does not verify.

        Raises:
            ATPError: If the assessor's key history cannot be fetched
        """
        if record.assessor_signature is None or record.signed_request is None:
            return False
        if record.recorded_at is None:
            return False
        if record.signed_request.get("assessor_system_id") != record.assessor_system_id:
            return False  # the record must be the request the assessor signed
        did = self.target_did(record.assessor_system_id)
        keys = await self.get_key_history(record.assessor_system_id)
        return verify_assessment_signature(
            record.signed_request, record.assessor_signature, keys, record.recorded_at, did=did
        )

    async def get_assessments(
        self,
        system_id: str,
        task_id: str,
    ) -> AssessmentsResponse:
        """
        Get all trust assessment records for a specific system+task pair.

        Args:
            system_id: System identifier
            task_id: Task identifier (UUID string)

        Returns:
            AssessmentsResponse with all assessment records (may be empty list)

        Raises:
            ATPQueryError: If query fails
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails
        """
        client = self._get_client()

        try:
            response = await client.get(f"/api/v1/systems/{system_id}/tasks/{task_id}/assessments")

            if response.status_code == 401:
                raise ATPAuthError("Invalid API key")

            if response.status_code != 200:
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Assessment query failed with status {response.status_code}: {error_detail}"
                )

            data = _json(response)
            return AssessmentsResponse.from_api_response(data)

        except httpx.RequestError as e:
            raise _network_error(f"Network error querying assessments: {e}", e) from e
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid response from backend: {e}")

    async def _verify(self, proof: dict[str, Any]) -> tuple[dict[str, Any], bool, str]:
        """
        Internal: verify a received full Proof (raw JSON) against the Exchange.

        Returns:
            tuple: (proof, verified, message)
        """
        verified, message, _ = await self._verify_raw(proof)
        return proof, verified, message

    async def _verify_raw(self, proof: Any) -> tuple[bool, str, bool]:
        """
        Spec §9.2 integrity check of a received Proof, hashed exactly as received.

        Step 1 — the received invocation, outcome, and dependencies must match the
        Proof's own hashes (no network round-trip).
        Step 2 — those hashes must match the Proof Sketch committed at the Exchange.
        Step 3 — the commit must be confirmed.

        Returns:
            ``(verified, message, definite)`` — ``definite`` is False when the
            Exchange could not be consulted, so no verdict should be recorded.
        """
        ok, message = check_proof_hashes(proof)
        if not ok:
            return False, message, True
        try:
            meta = proof["atp_metadata"]
            task_id = meta["task_id"]
            # e.g. "https://exchange.example.com/systems/sys_abc123" → "sys_abc123"
            system_id = meta["system_uri"].rstrip("/").rsplit("/", 1)[-1]
        except (KeyError, TypeError, AttributeError) as e:
            return False, f"Invalid proof structure: {e}", True

        try:
            commit = await self.get_commit_by_system_and_task(system_id, task_id)
        except Exception as e:
            logger.error(f"Exchange verification exception: {e}")
            return False, f"Failed to verify with ATP Exchange: {e}", False

        ok, message = compare_with_sketch(proof, commit.proof_sketch)
        if not ok:
            return False, message, True
        try:
            ok, message = await self.check_token_call_listing(proof)
        except ATPError as e:
            return False, f"Failed to verify with ATP Exchange: {e}", False
        if not ok:
            return False, message, True

        status = commit.status.value
        if status == "confirmed":
            return True, "✅ Verified and confirmed", True
        return False, f"Commit in unexpected state: {status}", False

    async def get_key_history(self, system_id: str) -> list[RegisteredKey]:
        """
        Get the key history of a system (spec §4.6, ``GET /systems/{id}/keys``):
        every key it registered, with ``valid_from``, ``valid_until``, and
        ``compromised_since`` times (a JWK Set), read with this client's API key
        (an Exchange may require its credential for it, §4.6).

        Raises:
            ATPCredentialRequiredError: If the Exchange refuses the API key (401)
            ATPNotFoundError: If the system is not registered
            ATPQueryError: If the query fails or a key is malformed
            ATPNetworkError: If network communication fails
        """
        data = await self._get_json(f"/api/v1/systems/{system_id}/keys", f"System {system_id}")
        try:
            return parse_key_list(data)
        except ValueError as e:
            raise ATPQueryError(f"Invalid key history from backend: {e}")

    async def get_public_system(self, system_uri: str) -> System:
        """
        Get a system's metadata, including its ``type``, from ``GET {system_uri}``
        without a credential, as an Exchange that does not require its credential for
        it serves it (spec §4.6, §12.1: an Exchange MAY require one, and then it is
        read with ``get_system``); public reads between Exchanges belong to §16.
        ``ExchangeResolver`` does not use it.

        Raises:
            ATPCredentialRequiredError: If the Exchange requires a credential (401, 403)
            ATPNotFoundError: If the system is not registered there
            ATPQueryError: If the query fails or the record is malformed
            ATPNetworkError: If network communication fails
        """
        url = system_uri.rstrip("/")
        try:
            async with httpx.AsyncClient(
                timeout=self.config.commit_timeout, verify=self.tls_verify(url)
            ) as public:
                response = await public.get(url)
        except httpx.RequestError as e:
            raise _network_error(f"Network error querying {url}: {e}", e) from e
        if response.status_code in (401, 403):
            raise _credential_required(url)
        if response.status_code == 404:
            raise ATPNotFoundError(f"{system_uri} not found")
        if response.status_code != 200:
            raise ATPQueryError(f"Query {url} failed with status {response.status_code}")
        try:
            return System.from_api_response(_json(response))
        except (KeyError, ValueError) as e:
            raise ATPQueryError(f"Invalid system record from {url}: {e}")

    async def get_public_key_history(self, system_uri: str) -> list[RegisteredKey]:
        """
        Get the key history of a system from ``{system_uri}/keys`` without a
        credential, as an Exchange that does not require its credential for it serves
        it (spec §4.6: an Exchange MAY require one, and then it is read with
        ``get_key_history``); public reads between Exchanges belong to §16.
        ``ExchangeResolver`` does not use it.

        Raises:
            ATPCredentialRequiredError: If the Exchange requires a credential (401, 403)
            ATPNotFoundError: If the system is not registered there
            ATPQueryError: If the query fails or a key is malformed
            ATPNetworkError: If network communication fails
        """
        url = system_uri.rstrip("/") + "/keys"
        try:
            async with httpx.AsyncClient(
                timeout=self.config.commit_timeout, verify=self.tls_verify(url)
            ) as public:
                response = await public.get(url)
        except httpx.RequestError as e:
            raise _network_error(f"Network error querying {url}: {e}", e) from e
        if response.status_code in (401, 403):
            raise _credential_required(url)
        if response.status_code == 404:
            raise ATPNotFoundError(f"{system_uri} not found")
        if response.status_code != 200:
            raise ATPQueryError(f"Query {url} failed with status {response.status_code}")
        try:
            return parse_key_list(_json(response))
        except ValueError as e:
            raise ATPQueryError(f"Invalid key history from {url}: {e}")

    async def get_did_document(self, system_id: str) -> dict[str, Any]:
        """
        Get the DID document of a system (spec §4.6, ``GET /systems/{id}/did.json``),
        which lists the keys currently valid, read with this client's API key (an
        Exchange may require its credential for it, §4.6). Parse its keys with
        ``atp.core.identity.parse_did_document``.

        Raises:
            ATPCredentialRequiredError: If the Exchange refuses the API key (401)
        """
        data = await self._get_json(f"/api/v1/systems/{system_id}/did.json", f"System {system_id}")
        if not isinstance(data, dict):
            raise ATPQueryError("Invalid DID document from backend")
        return data

    async def change_keys(
        self,
        *,
        add: list[Signer] | None = None,
        retire: dict[str, datetime] | None = None,
        signed_by: Signer | None = None,
        system_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """
        Change the system's keys (spec §4.6, ``POST /systems/{id}/keys``)::

            {"iat": …, "keys": [{kid, alg, public_key}], "retire": [{kid, valid_until}],
             "key_proof": [{kid, sig}, …]}

        ``key_proof`` carries a signature by a currently valid key (``signed_by``,
        default the current signing key), authorizing the change, and one by each new
        key, showing possession; each signs ``"atp-key-proof|"`` + the canonical JSON of
        the request without ``key_proof``. When a new key is added, the first one
        becomes this client's signing key.

        Args:
            add: Keys to register.
            retire: ``kid`` → ``valid_until`` for keys to retire.

        Returns:
            The Exchange's response body

        Raises:
            ATPRegistrationError: If no current key is available, nothing changes,
                kids collide, or the Exchange refuses
            ATPNetworkError: If network communication fails
            ATPAuthError: If API key authentication fails
        """
        system_id = system_id or self.system_id
        current = signed_by or self._signing_key
        new_keys = list(add or [])
        if system_id is None or current is None:
            raise ATPRegistrationError(
                "Changing keys needs a registered system and a currently valid key"
            )
        if not new_keys and not retire:
            raise ATPRegistrationError("Nothing to change: add or retire a key")
        kids = [k.kid for k in new_keys]
        if len(set(kids)) != len(kids) or current.kid in kids:
            raise ATPRegistrationError(
                "New keys need kids distinct from each other and the current key"
            )
        payload: dict[str, Any] = {"iat": canonical_timestamp(now or datetime.now(UTC))}
        if new_keys:
            payload["keys"] = [registration_entry(k) for k in new_keys]
        if retire:
            payload["retire"] = [
                {"kid": kid, "valid_until": canonical_timestamp(until)}
                for kid, until in retire.items()
            ]
        payload["key_proof"] = sign_key_proof(payload, [current, *new_keys])
        client = self._get_client()
        try:
            response = await client.post(f"/api/v1/systems/{system_id}/keys", json=payload)
        except httpx.RequestError as e:
            raise _network_error(f"Network error changing keys: {e}", e) from e
        if response.status_code == 401:
            raise ATPAuthError("Invalid API key")
        if response.status_code not in (200, 201):
            raise ATPRegistrationError(
                f"Changing keys failed with status {response.status_code}: {response.text}"
            )
        if new_keys:
            self._signing_key = new_keys[0]
        try:
            data = _json(response) if response.content else {}
        except ValueError:
            data = {}
        return data if isinstance(data, dict) else {"keys": data}

    async def add_key(
        self,
        new_key: Signer,
        *,
        retire_current_at: datetime | None = None,
        signed_by: Signer | None = None,
        system_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Register an additional key (rotation), optionally retiring the current key at
        ``retire_current_at`` (see ``change_keys``).
        """
        current = signed_by or self._signing_key
        retire = {current.kid: retire_current_at} if current and retire_current_at else None
        return await self.change_keys(
            add=[new_key], retire=retire, signed_by=signed_by, system_id=system_id
        )

    async def retire_key(
        self,
        kid: str,
        valid_until: datetime,
        *,
        signed_by: Signer | None = None,
        system_id: str | None = None,
    ) -> dict[str, Any]:
        """Retire a key by setting its ``valid_until`` (see ``change_keys``)."""
        return await self.change_keys(
            retire={kid: valid_until}, signed_by=signed_by, system_id=system_id
        )

    async def _get_json(self, path: str, what: str) -> Any:
        client = self._get_client()
        try:
            response = await client.get(path)
        except httpx.RequestError as e:
            raise _network_error(f"Network error querying {path}: {e}", e) from e
        if response.status_code == 401:
            raise _credential_refused(what)
        if response.status_code == 404:
            raise ATPNotFoundError(f"{what} not found")
        if response.status_code != 200:
            raise ATPQueryError(f"Query {path} failed with status {response.status_code}")
        try:
            return _json(response)
        except ValueError as e:
            raise ATPQueryError(f"Invalid response from backend: {e}")

    async def get_exchange_keys(self) -> list[RegisteredKey]:
        """
        Get the Exchange's countersignature keys (spec §11.4, ``GET /exchange/keys``),
        read with this client's API key (an Exchange may require its credential for
        them, §4.6, §11.4).

        Returns:
            The keys, each with its algorithm and validity period

        Raises:
            ATPCredentialRequiredError: If the Exchange refuses the API key (401)
            ATPQueryError: If the query fails or a key is malformed
            ATPNetworkError: If network communication fails
        """
        client = self._get_client()

        try:
            logger.debug("Fetching exchange countersignature keys...")
            response = await client.get("/api/v1/exchange/keys")

            if response.status_code == 401:
                raise _credential_refused("the Exchange's countersignature keys")
            if response.status_code != 200:
                error_detail = (
                    response.json().get("error", response.text)
                    if response.text
                    else "Unknown error"
                )
                raise ATPQueryError(
                    f"Failed to fetch exchange keys with status {response.status_code}: "
                    f"{error_detail}"
                )
            return parse_key_list(_json(response))

        except httpx.RequestError as e:
            raise _network_error(f"Network error fetching exchange keys: {e}", e) from e
        except ValueError as e:
            raise ATPQueryError(f"Invalid exchange keys from backend: {e}")

    def verify_signature(
        self,
        commit: Commit | CommitResponse,
        exchange_keys: list[RegisteredKey],
    ) -> bool:
        """
        Verify a commit's Exchange countersignature (spec §11.4).

        The signed message is
        ``commit_id|task_id|system_id|proof_hash|cataloged_at``, where
        ``cataloged_at`` is the exact string the Exchange returned and
        ``proof_hash`` is recomputed from the committed Proof Sketch (for a
        ``Commit``) or taken from the receipt (for a ``CommitResponse`` returned
        by ``create_commit``). The signature is ML-DSA-65 by the key ``kid`` of
        ``exchange_keys``, which must have been valid at ``cataloged_at``.

        Args:
            commit: ``Commit`` (from ``get_commit``) or ``CommitResponse`` (from
                ``create_commit``) carrying a signature
            exchange_keys: The Exchange's countersignature keys, as returned by
                ``get_exchange_keys()``

        Returns:
            True if the signature is valid, False otherwise

        Raises:
            ValueError: If the commit has no signature, cataloged_at, or proof_hash

        Example:
            ```python
            commit = await client.create_commit(system_id, task_id, proof)
            keys = await client.get_exchange_keys()
            if client.verify_signature(commit, keys):
                print("Commit countersigned by the Exchange")
            ```
        """
        if not commit.signature:
            raise ValueError("Commit has no signature")
        if not commit.cataloged_at_raw and not commit.cataloged_at:
            raise ValueError("Commit has no cataloged_at time")

        if isinstance(commit, Commit):
            commit_id = str(commit.id)
            task_id = str(commit.task_id)
            # Recompute proof_hash from the committed Proof Sketch, with the formula
            # its spec_version selects (spec §5.5). A sketch for which there is none
            # — or a v0.3 sketch without classification_hash — is not what the
            # Exchange countersigned.
            try:
                proof_hash = compute_proof_hash(commit.proof_sketch)
            except ValueError as e:
                logger.warning(f"Countersignature verification failed for commit {commit.id}: {e}")
                return False
        else:
            if not commit.proof_hash:
                raise ValueError(
                    "CommitResponse carries no proof_hash; use the receipt returned by "
                    "create_commit() or fetch the full Commit with get_commit()"
                )
            commit_id = commit.commit_id
            task_id = commit.task_id
            proof_hash = commit.proof_hash

        # The countersignature covers cataloged_at exactly as the Exchange returned it.
        # Fall back to the canonical form only when the raw string was not retained.
        cataloged_at = commit.cataloged_at_raw or canonical_timestamp(
            commit.cataloged_at  # type: ignore[arg-type]
        )

        valid = verify_countersignature(
            commit_id=commit_id,
            task_id=task_id,
            system_id=commit.system_id,
            proof_hash=proof_hash,
            cataloged_at=cataloged_at,
            signature=commit.signature,
            exchange_keys=exchange_keys,
        )
        if valid:
            logger.info(f"Countersignature verified for commit {commit_id}")
        else:
            logger.warning(f"Countersignature verification failed for commit {commit_id}")
        return valid

    async def close(self):
        """Close the HTTP client."""
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None
