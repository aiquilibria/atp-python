"""
The Construct runtime — spec v0.3 §4.3, §5.6, §7.6, §8.5, §9.5

A Construct acts for its operator. It opens a Task ``R``, grants capabilities to
the agent it invokes by signing delegations, serves those capabilities to the
holders of a valid chain while ``R`` is open, records each use as a Task, and
closes ``R`` when the agent returns:

========  ========================================================================
Open      start ``R``, sign one delegation per grant (``root_task_id`` and
          ``issuer_task_id`` ``R``, optional ``max_depth``, ``exp`` no later than
          the deadline), invoke the agent with ``caller_task_id: R`` and the
          delegations (``open_task``, ``run_task``)
Serve     verify the signed request and its chain (§7.5, §9.4), check that ``R``
          is open and unexpired and that the root delegation is a grant of ``R``,
          claim the chain head with a conditional write, forward (proxy or link,
          §4.3), record the use ``U_k`` with dependencies ``[R, U_(k-1)]``, store
          its Proof, commit it, and only then return the response with
          ``responder_task_id: U_k`` (``serve``)
Close     on the agent's result: verify its outcome against the committed sketch
          (§8.2), run the omission check (§9.5), draw the challenge coin, and
          commit ``R`` last with dependencies ``[A, U_last]`` (``close_task``)
========  ========================================================================

``R``'s record in the key-value store holds its state, deadline, grants, the use
chain and its head. Every change to it is a conditional write, so concurrent calls
are serialized (the atomic chain head of §8.5) and no use is served once ``R`` is
closed. A commit the Exchange does not accept is retried for ``hold_seconds``;
then the response is released with ``atp_metadata.commit_pending: true`` and the
commit is retried in the background until the Exchange accepts it.

The Construct's Tasks use the methods of §5.4: ``R``'s invocation has
``trigger.source: "construct"`` and carries the delegations and the request to the
agent as content parts; each use has ``trigger.source: "agent"`` and carries the
signed request, the delegations of its chain, and the request as received; its
outcome records the response returned to the caller (§5.6).
"""

import asyncio
import json
import logging
import random
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from atp.construct.forward import (
    ForwardContext,
    Forwarded,
    Forwarder,
    HttpProxy,
    Link,
    McpProxy,
    command_path,
    join_command,
    sub_path,
)
from atp.construct.openapi import OpenApiProxy
from atp.construct.ports import (
    ConditionFailedError,
    KeyValueStore,
    ObjectStore,
    Scheduler,
    SecretStore,
)
from atp.construct.stores import PROOF_PREFIX, KVReplayCache, ObjectProofStore
from atp.core.client import ATPClient
from atp.core.dagcbor import DagCborError
from atp.core.exceptions import ATPChallengeError, ATPCommitError, ATPError, ATPNotFoundError
from atp.core.identity import (
    ExchangeResolver,
    did_from_system_uri,
    same_principal,
    split_did_url,
    system_uri_from_did,
)
from atp.core.keys import Signer
from atp.core.models import (
    AssessmentDimension,
    Capability,
    Commit,
    Dependency,
    DependencyEvaluation,
    IntegrityAssessment,
    Proof,
    SystemRegistration,
)
from atp.core.parts import (
    a2a_message_part,
    delegation_part,
    http_request_part,
    invocation_part,
    validate_parts,
)
from atp.core.proof import (
    build_outcome,
    build_proof,
    build_request_context,
    new_task_id,
    response_context_of,
)
from atp.core.signed_requests import (
    DELEGATED_CALL_REFUSED,
    HTTP_PROOFS_HEADER,
    META_PROOFS_KEY,
    RequestVerifier,
    SignedEnvelopes,
    delegate,
    verify_chain,
)
from atp.core.transport import transport_security_error
from atp.core.ucan import (
    Delegation,
    UCANError,
    command_covers,
    decode_delegation,
    validate_command,
)

logger = logging.getLogger(__name__)

TASK_PREFIX = "task:"
COMMIT_PREFIX = "commit:"

OPEN = "open"
CLOSED = "closed"
COMMITTED = "committed"
PENDING = "pending"

EVENT = "atp_construct"  # the member naming a scheduled event's kind

# JSON-RPC codes for refused served calls (§7.5, §12.2): -32006 for checks 1-5 and the
# resolution codes come from the signed request checks; a call whose chain, command,
# policy, depth, or Task state does not permit it is refused with -32007.
DENIED = DELEGATED_CALL_REFUSED
BUSY = -32603


# ---------------------------------------------------------------------------
# Configuration and results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Grant:
    """
    A capability the Construct grants the agent (§7.6): ``cmd`` under ``pol`` (the
    operator's constraints on ``args``), optionally ``max_depth`` and an ``exp``
    earlier than the deadline.
    """

    cmd: str
    pol: list[Any] = field(default_factory=list)
    max_depth: int | None = None
    exp: int | None = None


@dataclass(frozen=True)
class AgentTarget:
    """
    The agent the Construct invokes: its DID (the ``aud`` of the delegations), the
    URL that takes its requests, and the transport, ``"http"`` (a JSON body with the
    request context of §7.2, delegations in ``ATP-Proofs``) or ``"a2a"``
    (``message/send``, request context and delegations in the message ``metadata``).
    """

    did: str
    url: str
    transport: str = "http"


@dataclass(frozen=True)
class Route:
    """
    A served capability: calls within ``cmd`` are forwarded by ``forward``;
    ``description`` is shown to holders that list their capabilities (MCP
    ``tools/list``) when the backend gives none.
    """

    cmd: str
    forward: Forwarder
    description: str | None = None

    def serves(self, cmd: str) -> bool:
        """
        Whether the route serves ``cmd``: ``cmd`` is within the route's command and,
        for a whole-server route, the path below it names a tool.
        """
        if not command_covers(self.cmd, cmd):
            return False
        serves = getattr(self.forward, "serves", None)
        return serves is None or bool(serves(sub_path(self.cmd, cmd)))


def routes_from_config(entries: Iterable[dict[str, Any]]) -> list[Route]:
    """
    Routes from configuration, each ``{"cmd": …}`` (and optionally
    ``"description"``) with one of:

    ==========================================  ==========================================
    ``"proxy": {"url", "method", "secret"}``    ``HttpProxy``: every call within ``cmd`` is
                                                one request to ``url``
    ``"proxy": {"openapi", "url", "secret"}``   ``OpenApiProxy``: the HTTP API the OpenAPI
                                                3.x document ``openapi`` (a URL or file
                                                path) describes; each operation a tool at
                                                ``<cmd>/<command_path(operationId)>``;
                                                ``url`` (the base URL) is optional
    ``"mcp": {"url", "tool", "secret"}``        ``McpProxy`` of one tool
    ``"mcp": {"url", "secret"}``                ``McpProxy`` of the whole MCP server: each
                                                upstream tool at
                                                ``<cmd>/<command_path(name)>``
    ``"link": {"url", "did", "transport",       ``Link`` to an ATP-compliant Toolbox or
    "tool"}``                                   Agent; ``transport`` ``http``, ``mcp``, or
                                                ``a2a``; over ``mcp`` without ``tool``, the
                                                whole Toolbox, as for ``mcp``
    ==========================================  ==========================================

    Every route takes ``timeout`` (seconds). However the backend is reached, the agent
    sees one interface, the Construct's MCP endpoint: ``tools/list`` lists the
    backend's own tools (name, description, ``inputSchema``) that its delegation
    chains cover — a delegation of ``cmd`` covers a whole server, a narrower one some
    of its tools — and every ``tools/call`` is a signed call, recorded as a use.
    """
    routes = []
    for entry in entries:
        kinds = {"proxy": HttpProxy, "mcp": McpProxy, "link": Link}
        found = [k for k in kinds if k in entry]
        if len(found) != 1:
            raise ValueError(f"a route names one of proxy, mcp, link: {entry!r}")
        spec = entry[found[0]]
        kind: Any = OpenApiProxy if found[0] == "proxy" and "openapi" in spec else kinds[found[0]]
        forwarder: Forwarder = kind(**spec)
        routes.append(Route(validate_command(entry["cmd"]), forwarder, entry.get("description")))
    return routes


@dataclass
class Settings:
    """
    Args:
        challenge_probability: Chance of challenging the agent's Task when its
            result arrives (a full §9.2 check, beyond the outcome check of §8.2).
        hold_seconds: How long a commit is retried before the response is released
            with ``commit_pending``, and how long ``R`` waits for uses in flight.
        retry_initial, retry_max: Backoff of commit retries, in seconds.
        claim_attempts: Conditional writes tried when calls race for the chain head.
        omission_recheck_seconds: When a caller's Task is not yet committed at close,
            the first interval before checking again; it doubles with each check, up
            to the end of the caller's registered retention window after the use, when
            a Task still uncommitted counts as omitting the use (§9.5).
        classification: The classification of the Construct's Tasks (default:
            ``unclassified``; classifying delegated work is on the roadmap, §16).
        listing_ttl_seconds: How long the tools a whole-server route's backend lists
            (and an OpenAPI document) are kept before they are fetched again; a
            listing that fails is not kept.
    """

    challenge_probability: float = 0.0
    hold_seconds: float = 5.0
    retry_initial: float = 0.1
    retry_max: float = 300.0
    claim_attempts: int = 64
    omission_recheck_seconds: float = 30.0
    classification: Capability | None = None
    listing_ttl_seconds: float = 300.0


class ServeError(ATPError):
    """A served call the Construct refuses; ``code`` is a JSON-RPC code."""

    code = DENIED
    http_status = 403


class ServeDeniedError(ServeError):
    """No open, unexpired Task issued this chain, or the command is not served."""


class ServeBusyError(ServeError):
    """The chain head stayed contended for every attempt."""

    code = BUSY
    http_status = 503


@dataclass
class OpenedTask:
    """An opened Task ``R`` and the request that invokes the agent."""

    task_id: str
    agent: AgentTarget
    delegations: list[Delegation]
    body: bytes
    headers: dict[str, str]
    deadline: datetime


@dataclass
class ServedUse:
    """A served call: its use Task, the recorded outcome, and the response context."""

    task_id: str
    previous: str | None
    outcome: dict[str, Any]
    context: dict[str, Any]

    @property
    def commit_pending(self) -> bool:
        return bool(self.context.get("commit_pending"))


@dataclass(frozen=True)
class PermittedCapability:
    """
    A capability a holder's chain permits: the command, the route that serves it,
    and the policies of the chain's delegations, root first (conjunctive, §7.6); for
    a tool its backend lists, the tool's ``description`` and ``input_schema``.
    """

    cmd: str
    route: Route
    pol: list[list[Any]]
    description: str | None = None
    input_schema: dict[str, Any] | None = None


@dataclass
class OmissionReport:
    """
    The omission check of §9.5: per caller Task, the uses its committed
    dependencies omit; and the caller Tasks not yet committed.
    """

    checked: list[str] = field(default_factory=list)
    omitted: dict[str, list[str]] = field(default_factory=dict)
    pending: list[str] = field(default_factory=list)


@dataclass
class ClosedTask:
    """A closed Task ``R``: the agent's Task, ``R``'s dependencies and outcome, findings."""

    task_id: str
    agent_task_id: str | None
    dependencies: list[Dependency]
    outcome: dict[str, Any]
    omissions: OmissionReport
    challenged: bool
    commit_pending: bool


def response_context(response: Any) -> dict[str, Any] | None:
    """
    The response context (§7.3) of an agent's response: ``atp_metadata`` and
    ``outcome`` at the top level of a JSON body, or under ``metadata["atp/response"]``
    of an A2A ``message/send`` result (§7.5, response binding).
    """
    return response_context_of(response)


def _forward_args(args: dict[str, Any] | None, body: bytes | None) -> dict[str, Any]:
    """The parameters to forward: ``args``, or a digest-bound body that is a JSON object."""
    if args is not None:
        return args
    try:
        parsed = json.loads(body) if body else {}
    except (ValueError, UnicodeDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _same_system(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    try:
        return same_principal(did_from_system_uri(a), did_from_system_uri(b))
    except ValueError:
        return False


def _set_integrity(dependency: Dependency, result: IntegrityAssessment) -> None:
    for evaluation in dependency.evaluations:
        if evaluation.evaluation_type == AssessmentDimension.INTEGRITY.value:
            evaluation.evaluation_result = result.value
            evaluation.evaluated_at = datetime.now(UTC)
            return
    dependency.evaluations.append(
        DependencyEvaluation(
            evaluation_type=AssessmentDimension.INTEGRITY.value,
            evaluation_result=result.value,
            evaluated_at=datetime.now(UTC),
        )
    )


# ---------------------------------------------------------------------------
# The Construct
# ---------------------------------------------------------------------------


class Construct:
    """
    The Construct runtime over its ports.

    Args:
        client: An ``ATPClient`` for the Exchange; its signing key is ``signer``.
        signer: The registered ML-DSA-65 key (a ``SigningKey`` or a key service).
        kv: Key-value store with conditional writes.
        objects: Object store with retention, for Proofs (their content; whether a
            Proof exists and when it expires is recorded in ``kv``).
        secrets: Credentials for proxied services.
        scheduler: Optional; without one, pending commits are retried by a task on
            the running event loop and an overdue ``R`` is refused at use but not
            closed until ``close_task`` or ``handle_event`` is called.
        routes: The capabilities the Construct serves.
        settings: See ``Settings``.
        recognized_exchanges: Further Exchanges whose systems may call.
        clock: Wall clock in seconds (for tests).
        rng: Random source of the challenge coin (for tests).
        proof_prefix: Object key prefix of the Proofs (``proofs/<construct-id>/``
            when the Constructs of an organization share a bucket).
    """

    def __init__(
        self,
        *,
        client: ATPClient,
        signer: Signer,
        kv: KeyValueStore,
        objects: ObjectStore,
        secrets: SecretStore | None = None,
        scheduler: Scheduler | None = None,
        routes: Iterable[Route] = (),
        settings: Settings | None = None,
        recognized_exchanges: Iterable[str] = (),
        clock: Any = time.time,
        rng: random.Random | None = None,
        proof_prefix: str = PROOF_PREFIX,
    ):
        self.client = client
        self.signer = signer
        self.kv = kv
        self.objects = objects
        self.secrets: SecretStore = secrets or _NoSecrets()
        self.scheduler = scheduler
        self.routes = list(routes)
        self.settings = settings or Settings()
        self.resolver = ExchangeResolver(client, recognized_exchanges=recognized_exchanges)
        self.proofs = ObjectProofStore(objects, kv, prefix=proof_prefix, clock=clock)
        self.replay_cache = KVReplayCache(kv)
        self._clock = clock
        self._rng = rng or random.SystemRandom()
        self._verifier: RequestVerifier | None = None
        self._background: set[asyncio.Task[Any]] = set()
        self._cache: dict[Any, tuple[float, Any]] = {}
        bind = getattr(scheduler, "bind", None)
        if callable(bind):
            bind(self.handle_event)

    # -- identity --------------------------------------------------------

    async def start(
        self, name: str, url: str | None = None, capabilities: list[dict] | None = None
    ) -> SystemRegistration:
        """Register (idempotently) as a ``construct`` whose key is ``signer``."""
        return await self.client.register_system(
            name, system_type="construct", url=url, capabilities=capabilities, keys=[self.signer]
        )

    def _registered(self, value: str | None) -> str:
        if value is None:
            raise RuntimeError("The Construct is not registered: call start() first")
        return value

    @property
    def system_id(self) -> str:
        return self._registered(self.client.system_id)

    @property
    def system_uri(self) -> str:
        return self._registered(self.client.system_uri)

    @property
    def did(self) -> str:
        return self._registered(self.client.did)

    @property
    def verifier(self) -> RequestVerifier:
        if self._verifier is None:
            self._verifier = RequestVerifier(
                self.resolver, self.did, replay_cache=self.replay_cache, clock=self._clock
            )
        return self._verifier

    def http(self, url: str, timeout: float) -> httpx.AsyncClient:
        """An HTTP client for ``url`` with ATP transport security (§7.7)."""
        return httpx.AsyncClient(timeout=timeout, verify=self.client.tls_verify(url))

    async def cached(self, key: Any, load: Any) -> Any:
        """
        ``await load()``, kept under ``key`` for ``Settings.listing_ttl_seconds`` in
        this process (upstream listings and documents); an exception is not kept.
        """
        now = self._clock()
        hit = self._cache.get(key)
        if hit is not None and now < hit[0]:
            return hit[1]
        value = await load()
        self._cache[key] = (now + self.settings.listing_ttl_seconds, value)
        return value

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), tz=UTC)

    def _ttl(self) -> int:
        return int(self.client.config.proof_ttl_seconds)

    def _spawn(self, coro: Any) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def drain(self) -> None:
        """Wait for background commits started without a scheduler."""
        while self._background:
            await asyncio.gather(*list(self._background), return_exceptions=True)

    # -- task records ----------------------------------------------------

    def task_record(self, task_id: str) -> dict[str, Any] | None:
        """The stored record of a Task ``R`` the Construct opened."""
        item = self.kv.get(TASK_PREFIX + task_id)
        return item.value if item is not None else None

    def _update_task(self, task_id: str, change: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """
        Apply ``change(record) -> new record`` with a conditional write, retrying on
        contention; returns ``(before, after)``. ``change`` raises to refuse.
        """
        key = TASK_PREFIX + task_id
        for _ in range(self.settings.claim_attempts):
            item = self.kv.get(key)
            if item is None:
                raise ServeDeniedError(f"no Task {task_id} was opened by this Construct")
            updated = change(item.value)
            try:
                self.kv.put(key, updated, expect=item.version)
            except ConditionFailedError:
                continue
            return item.value, updated
        raise ServeBusyError(f"the record of Task {task_id} stayed contended")

    def withdraw_grant(self, task_id: str, delegation: Delegation | str) -> None:
        """Stop serving chains rooted in a grant of ``R`` (§7.6)."""
        cid = delegation if isinstance(delegation, str) else str(delegation.cid)

        def change(record: dict[str, Any]) -> dict[str, Any]:
            return {**record, "grants": [g for g in record["grants"] if g != cid]}

        self._update_task(task_id, change)

    # -- open ------------------------------------------------------------

    async def open_task(
        self,
        agent: AgentTarget,
        request: Any,
        grants: Iterable[Grant],
        *,
        deadline: datetime,
    ) -> OpenedTask:
        """
        Open ``R``: sign the delegations, record ``R``'s invocation, and build the
        request to the agent (§8.5 step 1). Send it with ``invoke_agent``.
        """
        task_id = new_task_id()
        exp = int(deadline.timestamp())
        delegations = [
            delegate(
                self.signer,
                iss=self.did,
                aud=agent.did,
                cmd=g.cmd,
                pol=list(g.pol),
                exp=min(g.exp, exp) if g.exp is not None else exp,
                root_task_id=task_id,
                max_depth=g.max_depth,
            )
            for g in grants
        ]
        context = build_request_context(task_id, requester_system_uri=self.system_uri)
        proofs = [d.to_base64url() for d in delegations]
        # The delegations travel as ucan/delegation parts of the request, and also in
        # the proofs binding of the transport (§7.5, "Delegations without an invocation").
        granted = [delegation_part(d) for d in delegations]
        headers = {"content-type": "application/json"}
        if agent.transport == "a2a":
            message = self._a2a_message(request)
            message["parts"] = [*message["parts"], *({"kind": "data", "data": g} for g in granted)]
            message["metadata"] = {**message.get("metadata", {}), **context}
            if proofs:
                message["metadata"][META_PROOFS_KEY] = proofs
            payload: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": task_id,
                "method": "message/send",
                "params": {"message": message},
            }
            body = json.dumps(payload).encode()
            request_part = a2a_message_part(message)
        elif agent.transport == "http":
            payload = {**request} if isinstance(request, dict) else {"query": request}
            if granted:
                payload["parts"] = [*payload.get("parts", []), *granted]
            payload.update(context)
            body = json.dumps(payload).encode()
            if proofs:
                headers[HTTP_PROOFS_HEADER] = ",".join(proofs)
            request_part = http_request_part(
                "POST", agent.url, {"content-type": "application/json"}, body
            )
        else:
            raise ValueError(f"unknown agent transport {agent.transport!r}")
        parts = [*granted, request_part]
        validate_parts(parts)
        invocation = {
            "method": "query",
            "trigger": {"source": "construct"},
            "input": {"parts": parts},
        }
        record = {
            "task_id": task_id,
            "state": OPEN,
            "opened_at": self._clock(),
            "deadline": deadline.timestamp(),
            "agent": asdict(agent),
            "grants": [str(d.cid) for d in delegations],
            "invocation": invocation,
            "uses": [],
            "head": None,
        }
        self.kv.put(TASK_PREFIX + task_id, record, expect=None)
        if self.scheduler is not None:
            self.scheduler.schedule(
                f"deadline-{task_id}", deadline, {EVENT: "deadline", "task_id": task_id}
            )
        return OpenedTask(task_id, agent, delegations, body, headers, deadline)

    @staticmethod
    def _a2a_message(request: Any) -> dict[str, Any]:
        if isinstance(request, dict) and "parts" in request:
            message = json.loads(json.dumps(request))
        elif isinstance(request, dict):
            message = {"parts": [{"kind": "data", "data": request}]}
        else:
            message = {"parts": [{"kind": "text", "text": str(request)}]}
        message.setdefault("kind", "message")
        message.setdefault("role", "user")
        message.setdefault("messageId", str(uuid.uuid4()))
        return dict(message)

    async def invoke_agent(self, opened: OpenedTask) -> Any:
        """Send the request to the agent and return its JSON response."""
        timeout = max(1.0, opened.deadline.timestamp() - self._clock())
        async with self.http(opened.agent.url, timeout) as http:
            response = await http.post(
                opened.agent.url, content=opened.body, headers=opened.headers
            )
        if not response.is_success:
            raise ATPError(f"the agent answered {response.status_code}")
        return response.json()

    async def run_task(
        self,
        agent: AgentTarget,
        request: Any,
        grants: Iterable[Grant],
        *,
        deadline: datetime,
    ) -> ClosedTask:
        """Open ``R``, invoke the agent, and close ``R`` on its result."""
        opened = await self.open_task(agent, request, grants, deadline=deadline)
        try:
            response = await self.invoke_agent(opened)
        except (httpx.HTTPError, ValueError, ATPError) as e:
            reason = transport_security_error(e, opened.agent.url) or e
            return await self.close_task(
                opened.task_id, None, error={"code": "agent_unavailable", "message": str(reason)}
            )
        return await self.close_task(opened.task_id, response)

    # -- serve -----------------------------------------------------------

    def route_for(self, cmd: str) -> Route | None:
        """The served capability whose command covers ``cmd`` most narrowly."""
        matches = [r for r in self.routes if command_covers(r.cmd, cmd)]
        return max(matches, key=lambda r: len(r.cmd)) if matches else None

    def _claim(self, task_id: str, use: dict[str, Any], root: Delegation) -> str | None:
        """
        Claim the chain head of ``R`` for a use (§8.5): one conditional write that
        checks ``R`` is open, unexpired, and issued the chain's root delegation, and
        appends the use. Returns the previous head.
        """
        now = self._clock()
        cid = str(root.cid)

        def change(record: dict[str, Any]) -> dict[str, Any]:
            if record["state"] != OPEN:
                raise ServeDeniedError(f"Task {task_id} is closed")
            if now >= record["deadline"]:
                raise ServeDeniedError(f"Task {task_id} is past its deadline")
            if cid not in record["grants"]:
                raise ServeDeniedError("the chain is not rooted in a grant of this Task")
            claimed = {**use, "prev": record["head"]}
            return {**record, "head": use["task_id"], "uses": [*record["uses"], claimed]}

        before, _ = self._update_task(task_id, change)
        previous: str | None = before["head"]
        return previous

    async def serve(
        self,
        signed: SignedEnvelopes,
        *,
        received: dict[str, Any],
        args: dict[str, Any] | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
    ) -> ServedUse:
        """
        Serve a call that exercises a delegated capability (§8.5 steps 3–4).

        Args:
            signed: The signed request and its delegations, as the transport carried them.
            received: The request as received, as a content part (§5.6).
            args: The request parameters the invocation's ``args`` must equal, or
            body: the transport body its ``args`` binds by digest.

        Raises:
            SignedRequestError: a check of §7.5 or §9.4 failed.
            ServeError: ``R`` is unknown, closed, or past its deadline; the chain is
                not rooted in a grant of ``R``; or the command is not served.
        """
        verified = await self.verifier.verify(signed, args=args, body=body)
        invocation, chain = verified.invocation, verified.chain
        if not chain:
            raise ServeDeniedError("a delegated capability needs a delegation chain (§9.4)")
        if not same_principal(chain[0].iss, self.did):
            raise ServeDeniedError("the chain is not rooted in this Construct")
        route = self.route_for(invocation.cmd)
        if route is None or not route.serves(invocation.cmd):
            raise ServeDeniedError(f"{invocation.cmd} is not served by this Construct")
        task_id = verified.root_task_id or ""
        use_id = new_task_id()
        caller = {
            "task_id": use_id,
            "iss": split_did_url(invocation.iss)[0],
            "caller_task_id": verified.caller_task_id,
            "used_at": self._clock(),
        }
        previous = self._claim(task_id, caller, chain[0])

        context = ForwardContext(
            self, invocation, _forward_args(args, body), use_id, body, content_type, route.cmd
        )
        try:
            forwarded = await route.forward.forward(context)
        except (httpx.HTTPError, ATPError, KeyError, ValueError) as e:
            reason = transport_security_error(e) or e
            logger.warning(f"Forwarding {invocation.cmd} for use {use_id} failed: {reason}")
            forwarded = Forwarded(None, "error", {"code": "forward_failed", "message": str(reason)})

        recorded_invocation = {
            "method": "query",
            "trigger": {
                "source": "agent",
                "requester_system_uri": system_uri_from_did(invocation.iss),
                "authenticated": True,
            },
            "input": {
                "parts": [
                    invocation_part(invocation),
                    *(delegation_part(d) for d in chain),
                    received,
                ]
            },
        }
        dependencies = [Dependency(system_uri=self.system_uri, task_id=task_id)]
        if previous is not None:
            dependencies.append(Dependency(system_uri=self.system_uri, task_id=previous))
        dependencies.extend(forwarded.dependencies)
        proof = self._build(
            use_id,
            recorded_invocation,
            build_outcome(forwarded.response, status=forwarded.status, error=forwarded.error),
            dependencies,
        )
        await self.proofs.save(proof)
        committed = await self._commit_held(proof)
        meta: dict[str, Any] = {
            "responder_system_uri": self.system_uri,
            "responder_task_id": use_id,
        }
        if not committed:
            meta["commit_pending"] = True
        return ServedUse(use_id, previous, proof.outcome, meta)

    async def permitted(
        self, proofs: Iterable[Delegation | bytes | str]
    ) -> list[PermittedCapability]:
        """
        The capabilities the delegation chains in a listing's proofs binding permit
        for their holder (§7.5, capability listings; MCP ``tools/list``).

        For a whole-server route, the commands are those of the tools its backend
        lists (``Forwarder.list_tools``, kept for ``Settings.listing_ttl_seconds``),
        each with the tool's description and input schema; a chain lists the ones its
        command covers. A route that is not whole-server, or whose listing fails, is
        listed by its own command when the chain covers it, and a chain narrower than
        the route by the chain's command, if the route serves it.

        A listing carries no invocation, is not a use, and is not recorded. ``proofs``
        holds one or more chains, each root first; a chain starts at each delegation
        whose ``iss`` is its ``sub`` (the Construct). Each chain is verified as on
        receipt (§9.4, every step but the policy step, which has no call parameters
        to test) for the holder its last delegation names — the same holder for every
        chain — and ``R`` must be open and unexpired and must have issued its root, as
        for a use. A chain that fails lists nothing; listed commands carry the
        policies of the chain that permits them.
        """
        try:
            delegations = _decode_proofs(proofs)
        except ATPError:
            return []
        chains: list[list[Delegation]] = []
        for d in delegations:
            if not chains or (d.sub is not None and same_principal(d.iss, d.sub)):
                chains.append([d])
            else:
                chains[-1].append(d)
        holder = chains[0][-1].aud if chains else None
        permitting = [
            chain
            for chain in chains
            if holder is not None
            and same_principal(chain[-1].aud, holder)
            and await self._chain_permits(chain, holder)
        ]
        scopes = [chain[-1].cmd for chain in permitting]
        listed = [
            r
            for r in self.routes
            if any(command_covers(s, r.cmd) or command_covers(r.cmd, s) for s in scopes)
        ]
        tools = dict(
            zip(
                (id(r) for r in listed),
                await asyncio.gather(*(self._route_tools(r) for r in listed)),
                strict=True,
            )
        )
        found: dict[str, PermittedCapability] = {}
        for chain, scope in zip(permitting, scopes, strict=True):
            pol = [list(d.pol) for d in chain]
            # command -> (the route whose backend listed it, the tool), or (None, None)
            candidates: dict[str, tuple[Route | None, dict[str, Any] | None]] = {}
            for route in listed:
                if not (command_covers(scope, route.cmd) or command_covers(route.cmd, scope)):
                    continue
                route_tools = tools[id(route)]
                if route_tools:
                    for cmd, listed_tool in route_tools.items():
                        candidates.setdefault(cmd, (route, listed_tool))
                elif command_covers(scope, route.cmd):
                    candidates.setdefault(route.cmd, (None, None))
            narrowed = self.route_for(scope)
            if narrowed is not None and not tools.get(id(narrowed)):
                candidates.setdefault(scope, (None, None))
            for cmd in sorted(candidates):
                served = self.route_for(cmd)
                if (
                    served is None
                    or cmd in found
                    or not command_covers(scope, cmd)
                    or not served.serves(cmd)
                ):
                    continue
                lister, tool = candidates[cmd]
                if lister is not served:
                    tool = None  # a narrower route serves the command
                found[cmd] = PermittedCapability(
                    cmd,
                    served,
                    pol,
                    tool.get("description") if tool else None,
                    tool.get("inputSchema") if tool else None,
                )
        return [found[cmd] for cmd in sorted(found)]

    async def _route_tools(self, route: Route) -> dict[str, dict[str, Any]] | None:
        """
        The tools a whole-server route's backend lists, by command (``None`` for any
        other route, or when the listing fails: one backend that cannot be listed
        does not keep the others from being listed).
        """
        list_tools = getattr(route.forward, "list_tools", None)
        if list_tools is None:
            return None

        async def load() -> dict[str, dict[str, Any]] | None:
            listed = await list_tools(self)
            if listed is None:
                return None
            commands: dict[str, dict[str, Any]] = {}
            for tool in listed:
                name = tool.get("name")
                try:
                    cmd = join_command(route.cmd, command_path(name))
                except ValueError:
                    logger.warning(f"The tool {name!r} under {route.cmd} has no command")
                    continue
                schema = tool.get("inputSchema")
                description = tool.get("description")
                commands.setdefault(
                    cmd,
                    {
                        "description": description if isinstance(description, str) else None,
                        "inputSchema": schema if isinstance(schema, dict) else None,
                    },
                )
            return commands

        try:
            result: dict[str, dict[str, Any]] | None = await self.cached(("tools", id(route)), load)
        except Exception as e:  # a listing never fails the others
            logger.warning(f"Listing the tools under {route.cmd} failed: {e}")
            return None
        return result

    async def _chain_permits(self, chain: list[Delegation], holder: str) -> bool:
        """A listed chain: valid now for ``holder`` (§9.4 on receipt) within an open ``R``."""
        if not same_principal(chain[0].iss, self.did):
            return False
        try:
            await verify_chain(self.resolver, chain, at=int(self._clock()), holder=holder)
        except ATPError as e:
            logger.info(f"A listed chain does not verify: {e}")
            return False
        task_id = chain[0].atp_meta.get("root_task_id")
        record = self.task_record(task_id) if isinstance(task_id, str) else None
        return (
            record is not None
            and record["state"] == OPEN
            and self._clock() < record["deadline"]
            and str(chain[0].cid) in record["grants"]
        )

    # -- close -----------------------------------------------------------

    async def close_task(
        self,
        task_id: str,
        response: Any,
        *,
        error: dict[str, str] | None = None,
    ) -> ClosedTask:
        """
        Close ``R`` on the agent's result (§8.5 step 6), or with ``error`` when the
        agent failed or never returned: no use is served afterward; the agent's
        outcome is verified (§8.2); the omission check runs (§9.5); the challenge
        coin is drawn; and ``R`` is committed after its uses with ``[A, U_last]``.
        """
        closed_at = self._clock()

        def change(record: dict[str, Any]) -> dict[str, Any]:
            if record["state"] != OPEN:
                raise ServeDeniedError(f"Task {task_id} is already closed")
            return {**record, "state": CLOSED, "closed_at": closed_at}

        _, record = self._update_task(task_id, change)
        if self.scheduler is not None:
            self.scheduler.cancel(f"deadline-{task_id}")
        agent = AgentTarget(**record["agent"])

        agent_dependency: Dependency | None = None
        if response is not None and error is None:
            context = response_context(response)
            if context is None:
                error = {"code": "no_response_context", "message": "the agent named no Task"}
            else:
                verified, message, agent_dependency = await self.client.verify_response_context(
                    context
                )
                meta = context["atp_metadata"]
                if agent_dependency is None and isinstance(meta.get("responder_task_id"), str):
                    # No verdict (Exchange unreachable): A is still declared (§8.4).
                    logger.warning(f"Task {task_id}: agent outcome not checked: {message}")
                    agent_dependency = Dependency(
                        system_uri=meta.get("responder_system_uri"),
                        task_id=meta["responder_task_id"],
                    )
                if agent_dependency is not None and not same_principal(
                    did_from_system_uri(agent_dependency.system_uri or ""), agent.did
                ):
                    logger.warning(f"Task {task_id}: the response names another system")
                    _set_integrity(agent_dependency, IntegrityAssessment.COMPROMISED)
                elif not verified:
                    logger.warning(f"Task {task_id}: agent outcome not verified: {message}")

        omissions = await self.check_omissions(task_id, record["uses"])
        if agent_dependency is not None and agent_dependency.task_id in omissions.omitted:
            _set_integrity(agent_dependency, IntegrityAssessment.COMPROMISED)

        challenged = False
        if agent_dependency is not None and (
            self._rng.random() < self.settings.challenge_probability
        ):
            challenged = await self._challenge(agent.did, agent_dependency, task_id)

        await self._await_uses_committed(record["uses"])
        dependencies = [agent_dependency] if agent_dependency is not None else []
        if record["head"] is not None:
            dependencies.append(Dependency(system_uri=self.system_uri, task_id=record["head"]))
        if error is None:
            outcome = build_outcome(response)
        else:
            outcome = build_outcome(response, status="error", error=error)
        proof = self._build(task_id, record["invocation"], outcome, dependencies)
        await self.proofs.save(proof)
        committed = await self._commit_held(proof)
        return ClosedTask(
            task_id,
            agent_dependency.task_id if agent_dependency is not None else None,
            dependencies,
            proof.outcome,
            omissions,
            challenged,
            not committed,
        )

    async def _caller_commit(self, iss: str, caller_task_id: str) -> Commit | None:
        """
        The commit of a caller's Task, from public data where available: through this
        Construct's Exchange, or ``GET {System URI}/tasks/{task_id}/commit`` at another
        recognized Exchange. ``None`` when not committed (yet).

        Raises:
            _UnverifiableError: the caller's Exchange is not recognized, or does not serve
                its commits without authentication.
            ATPError: the Exchange could not be reached.
        """
        try:
            system_id, here = self.resolver.locate(iss)
        except ATPError as e:
            raise _UnverifiableError(str(e)) from e
        if here:
            try:
                return await self.client.get_commit_by_system_and_task(system_id, caller_task_id)
            except ATPNotFoundError:
                return None
        url = f"{system_uri_from_did(iss)}/tasks/{caller_task_id}/commit"
        try:
            async with self.http(url, 30.0) as http:
                response = await http.get(url)
        except httpx.HTTPError as e:
            raise (
                transport_security_error(e, url) or ATPError(f"could not reach {url}: {e}")
            ) from e
        if response.status_code == 404:
            return None
        if response.status_code in (401, 403):
            raise _UnverifiableError(f"{url} is not served without authentication")
        if response.status_code != 200:
            raise ATPError(f"{url} answered {response.status_code}")
        try:
            return Commit.from_api_response(response.json())
        except (KeyError, ValueError) as e:
            raise ATPError(f"malformed commit from {url}: {e}") from e

    async def _retention_end(self, iss: str, used_at: float) -> float | None:
        """The end of the caller's registered retention window after a use (§9.5)."""
        try:
            system = await self.resolver.system(iss)
        except ATPError as e:
            logger.warning(f"Cannot read the registered retention of {iss}: {e}")
            return None
        ttl = getattr(system, "proof_ttl_seconds", None)
        return used_at + ttl if isinstance(ttl, int) else None

    async def check_omissions(
        self,
        task_id: str,
        uses: list[dict[str, Any]],
        *,
        attempt: int = 0,
        only: Iterable[str] | None = None,
    ) -> OmissionReport:
        """
        The omission check (§9.5): for each caller Task named by a use of ``R``, once
        its Proof Sketch is committed, check that its public dependencies list every
        use it caused. A caller Task with no commit by the end of the caller's
        registered retention window (``proof_ttl_seconds`` after the use) counts as
        omitting it. A missing listing is reported as Integrity ``compromised``
        through the Assessment API. Caller Tasks not yet committed are checked again
        by the scheduler, at doubling intervals up to that end.

        Callers registered at another Exchange are checked from its public data when
        it serves commits without authentication; otherwise the check is not possible
        for the Construct and is logged.
        """
        report = OmissionReport()
        wanted = set(only) if only is not None else None
        callers: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for use in uses:
            caller_task_id = use.get("caller_task_id")
            if caller_task_id and (wanted is None or caller_task_id in wanted):
                callers.setdefault((use["iss"], caller_task_id), []).append(use)
        now = self._clock()
        next_check: float | None = None
        for (iss, caller_task_id), caller_uses in callers.items():
            use_ids = [u["task_id"] for u in caller_uses]
            try:
                commit = await self._caller_commit(iss, caller_task_id)
            except _UnverifiableError as e:
                logger.info(f"Omission check of {caller_task_id} of {iss} not possible: {e}")
                continue
            except ATPError as e:
                logger.warning(f"Omission check of {caller_task_id} deferred: {e}")
                commit, unreachable = None, True
            else:
                unreachable = False
            if commit is None:
                used_at = min(float(u.get("used_at", now)) for u in caller_uses)
                end = await self._retention_end(iss, used_at)
                if not unreachable and end is not None and now >= end:
                    missing = use_ids  # uncommitted by the end of retention (§9.5)
                else:
                    report.pending.append(caller_task_id)
                    due = now + self.settings.omission_recheck_seconds * 2**attempt
                    due = min(due, end) if end is not None else due
                    next_check = due if next_check is None else min(next_check, due)
                    continue
            else:
                listed = {
                    d.task_id
                    for d in commit.proof_sketch.dependencies
                    if _same_system(d.system_uri, self.system_uri)
                }
                missing = [u for u in use_ids if u not in listed]
            report.checked.append(caller_task_id)
            if missing:
                report.omitted[caller_task_id] = missing
                logger.warning(f"Task {caller_task_id} of {iss} omits uses {missing} (§9.5)")
                await self._report_omission(iss, caller_task_id, task_id)
        if next_check is not None and self.scheduler is not None:
            self.scheduler.schedule(
                f"omission-{task_id}",
                datetime.fromtimestamp(next_check, tz=UTC),
                {
                    EVENT: "omission",
                    "task_id": task_id,
                    "attempt": attempt + 1,
                    "pending": report.pending,
                },
            )
        return report

    async def _report_omission(self, iss: str, caller_task_id: str, task_id: str) -> None:
        try:
            system_id, here = self.resolver.locate(iss)
        except ATPError:
            return
        if not here:
            logger.warning(
                f"Omission by {caller_task_id} of {iss}: the Assessment API of its Exchange "
                "is not reachable with this Construct's API key; not reported"
            )
            return
        try:
            await self.client.report_assessment(
                assessed_system_id=system_id,
                assessed_task_id=caller_task_id,
                dimension=AssessmentDimension.INTEGRITY,
                assessment=IntegrityAssessment.COMPROMISED,
                assessed_at=self._now(),
                assessor_task_id=task_id,
            )
        except ATPError as e:
            logger.error(f"Reporting the omission by {caller_task_id} failed: {e}")

    async def _challenge(self, agent_did: str, dependency: Dependency, task_id: str) -> bool:
        """Challenge the agent's Task (§8.3); a failed check marks it compromised."""
        try:
            system = await self.resolver.system(agent_did)
            system_id = self.resolver.system_id(agent_did)
        except ATPError as e:
            logger.warning(f"Cannot challenge {agent_did}: {e}")
            return False
        if not system.url:
            logger.warning(f"Cannot challenge {agent_did}: no registered url")
            return False
        try:
            _, verified, message = await self.client.challenge(
                system.url,
                dependency.task_id,
                assessor_task_id=task_id,
                target_system_id=system_id,
                target_did=agent_did,
            )
        except ATPChallengeError as e:
            if e.unproducible:
                _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
            logger.warning(f"Challenge of {dependency.task_id} failed: {e}")
            return True
        except ATPError as e:
            logger.warning(f"Challenge of {dependency.task_id} failed: {e}")
            return False
        if not verified:
            logger.warning(f"Challenge of {dependency.task_id}: {message}")
            _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
        return True

    async def _await_uses_committed(self, uses: list[dict[str, Any]]) -> None:
        """Wait, bounded, until every use of ``R`` is committed, so ``R`` commits last."""
        until = self._clock() + self.settings.hold_seconds
        while True:
            waiting = [u["task_id"] for u in uses if not self.is_committed(u["task_id"])]
            if not waiting:
                return
            if self._clock() >= until:
                logger.warning(f"Committing before uses {waiting} (still pending)")
                return
            await asyncio.sleep(self.settings.retry_initial)

    # -- proofs and commits ---------------------------------------------

    def _build(
        self,
        task_id: str,
        invocation: dict[str, Any],
        outcome: dict[str, Any],
        dependencies: list[Dependency],
    ) -> Proof:
        return build_proof(
            system_uri=self.system_uri,
            task_id=task_id,
            invocation=invocation,
            outcome=outcome,
            ttl_seconds=self._ttl(),
            system_type="construct",
            classification=self.settings.classification,
            dependencies=dependencies,
            timestamp=self._now(),
        )

    def commit_state(self, task_id: str) -> dict[str, Any] | None:
        item = self.kv.get(COMMIT_PREFIX + task_id)
        return item.value if item is not None else None

    def is_committed(self, task_id: str) -> bool:
        state = self.commit_state(task_id)
        return state is not None and state.get("state") == COMMITTED

    def _set_commit_state(self, task_id: str, value: dict[str, Any]) -> None:
        key = COMMIT_PREFIX + task_id
        for _ in range(self.settings.claim_attempts):
            item = self.kv.get(key)
            if item is not None and item.value.get("state") == COMMITTED:
                return
            try:
                self.kv.put(key, value, expect=item.version if item is not None else None)
                return
            except ConditionFailedError:
                continue

    async def _commit(self, proof: Proof) -> None:
        """Commit a Proof Sketch with the system signature (§5.5, §11.6); a repeat is success."""
        try:
            receipt = await self.client.create_commit(
                self.system_id, proof.task_id, proof.to_sketch()
            )
            cataloged_at = receipt.cataloged_at_raw
        except ATPCommitError as e:
            if "status 409" not in str(e):
                raise
            cataloged_at = None
        self._set_commit_state(
            proof.task_id,
            {"state": COMMITTED, "committed_at": self._clock(), "cataloged_at": cataloged_at},
        )

    async def _commit_held(self, proof: Proof) -> bool:
        """
        Commit, retrying for ``hold_seconds`` (§8.5 hold and release). Returns
        ``False`` when the bound expires; the commit then continues in the
        background until the Exchange accepts it.
        """
        started = self._clock()
        delay = self.settings.retry_initial
        while True:
            try:
                await self._commit(proof)
                return True
            except ATPError as e:
                last = e
            if self._clock() - started + delay > self.settings.hold_seconds:
                break
            await asyncio.sleep(delay)
            delay = min(delay * 2, self.settings.retry_max)
        logger.warning(f"Commit of {proof.task_id} pending: {last}")
        self._set_commit_state(proof.task_id, {"state": PENDING, "error": str(last)})
        self._schedule_commit(proof.task_id, delay)
        return False

    def _schedule_commit(self, task_id: str, delay: float) -> None:
        if self.scheduler is not None:
            self.scheduler.schedule(
                f"commit-{task_id}",
                datetime.fromtimestamp(self._clock() + delay, tz=UTC),
                {EVENT: "commit", "task_id": task_id, "delay": delay},
            )
        else:
            self._spawn(self._retry_after(task_id, delay))

    async def _retry_after(self, task_id: str, delay: float) -> None:
        await asyncio.sleep(delay)
        await self.retry_commit(task_id, delay)

    async def retry_commit(self, task_id: str, delay: float | None = None) -> bool:
        """Commit a pending Task from its stored Proof; reschedules on failure."""
        if self.is_committed(task_id):
            return True
        proof = await self.proofs.get(task_id)
        if proof is None:
            logger.error(f"Pending commit of {task_id}: its Proof is not stored")
            return False
        try:
            await self._commit(proof)
            return True
        except ATPError as e:
            delay = min((delay or self.settings.retry_initial) * 2, self.settings.retry_max)
            logger.warning(f"Commit of {task_id} still pending, retry in {delay}s: {e}")
            self._schedule_commit(task_id, delay)
            return False

    # -- scheduled events -------------------------------------------------

    async def handle_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """
        Handle a scheduled event: ``deadline`` (close an ``R`` whose agent never
        returned), ``commit`` (retry a pending commit), ``omission`` (check again
        the caller Tasks not yet committed), or ``run_task`` (open, invoke, close).
        """
        kind = event.get(EVENT)
        task_id = str(event.get("task_id", ""))
        if kind == "deadline":
            record = self.task_record(task_id)
            if record is None or record["state"] != OPEN:
                return {"closed": False}
            try:
                closed = await self.close_task(
                    task_id,
                    None,
                    error={
                        "code": "deadline_exceeded",
                        "message": "the agent did not return by the deadline",
                    },
                )
            except ServeDeniedError:
                return {"closed": False}
            return {"closed": True, "commit_pending": closed.commit_pending}
        if kind == "commit":
            return {"committed": await self.retry_commit(task_id, event.get("delay"))}
        if kind == "omission":
            record = self.task_record(task_id)
            if record is None:
                return {}
            report = await self.check_omissions(
                task_id,
                record["uses"],
                attempt=int(event.get("attempt", 1)),
                only=event.get("pending"),
            )
            return {"omitted": report.omitted, "pending": report.pending}
        if kind == "run_task":
            agent = AgentTarget(**event["agent"])
            grants = [Grant(**g) for g in event.get("grants", [])]
            deadline = datetime.fromtimestamp(
                self._clock() + float(event.get("deadline_seconds", 300)), tz=UTC
            )
            closed = await self.run_task(agent, event.get("request"), grants, deadline=deadline)
            return {
                "task_id": closed.task_id,
                "agent_task_id": closed.agent_task_id,
                "outcome": closed.outcome,
                "omitted": closed.omissions.omitted,
                "commit_pending": closed.commit_pending,
            }
        raise ValueError(f"unknown event {kind!r}")


def _decode_proofs(proofs: Iterable[Delegation | bytes | str]) -> list[Delegation]:
    try:
        return [p if isinstance(p, Delegation) else decode_delegation(p) for p in proofs]
    except (UCANError, DagCborError) as e:
        raise ATPError(f"malformed delegation: {e}") from e


class _UnverifiableError(ATPError):
    """The omission check cannot read a caller's commits."""


class _NoSecrets:
    def get(self, name: str) -> str:
        raise KeyError(name)


__all__ = [
    "AgentTarget",
    "ClosedTask",
    "Construct",
    "Grant",
    "OmissionReport",
    "OpenedTask",
    "Route",
    "ServeBusyError",
    "ServeDeniedError",
    "ServeError",
    "ServedUse",
    "Settings",
    "response_context",
    "routes_from_config",
]
