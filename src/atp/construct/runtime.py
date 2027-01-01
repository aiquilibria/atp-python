"""
The Construct runtime — spec v0.3 §4.3, §5.6, §7.5, §7.6, §8.5, §9.5

A Construct acts for its principal, the party that invokes it. For each request of its
principal it opens one Task ``R``, gives the agent it invokes access to its attached
servers, serves those servers to the agent (and to the holders of a valid chain) while
``R`` is open, records each call it serves as a Task of its own, and commits ``R`` when
the agent's answer is verified: nothing stays open after it.

========  ========================================================================
Open      start ``R`` (with ``continues``, the Task of the earlier request it
          continues, which it relies on); for an ATP agent (identified by its DID), sign one
          UCAN delegation per server the agent may use (``root_task_id`` and
          ``issuer_task_id`` ``R``, optional ``max_depth``, ``exp`` no later than
          the deadline); for an agent that is not ATP-compliant and has token
          access, issue one bearer token instead (below); invoke the agent with
          ``caller_task_id: R`` (``open_task``, ``run_task``)
Serve     verify the signed request and its chain (§7.5, §9.4) or the token,
          check with a conditional write on ``R``'s record that ``R`` is open and
          unexpired and that the chain or token is ``R``'s, and note the call there;
          forward (proxy or link, §4.3); record the call as a Task whose context
          names the caller's Task (``invoked_by``: the signed invocation's ``iss``
          and ``meta.atp.caller_task_id``; for a token call, ``R``) and whose only
          dependency is the Task of the linked system it forwarded to, if any;
          store its Proof, commit it, and only then return the response with its
          ``responder_task_id`` (``serve``, ``serve_token``)
Close     on the agent's answer: for an ATP agent, verify it against the committed
          sketch, its context included (§8.2), run the omission check (§9.5), and
          draw the challenge coin; an answer whose commit cannot be read within
          ``Settings.agent_commit_seconds`` (300) is recorded as received and the
          agent's Task listed with Integrity ``compromised`` (§8.2); commit ``R`` with
          its context ``{}``, its outcome the agent's answer as received, and its
          dependencies ``[R_prev?, A]`` — for an agent with token access, which has no
          Task, ``[R_prev?, U_1, …]``: every Task recorded for its calls, whose
          context names ``R`` (§8.5) (``close_task``)
========  ========================================================================

**Servers.** Each ``Route`` is one attached server at one command (``/crm``), served
at the MCP endpoint ``/mcp<cmd>`` under the exact tool names of its backend
(``atp.construct.forward``). A UCAN delegation's ``cmd`` names a server or, with ``/``,
every server; narrowing to tools or arguments is done with policies on the MCP
binding's ``args`` (``[["==", ".name", "getContact"]]``).

**Token access** (§7.5). An agent that is registered at an Exchange signs; it is never
issued a token. For an agent that is not ATP-compliant, the principal may choose token
access (``AgentTarget(token=TokenAccess(label, lenient))``): ``open_task`` issues an
opaque bearer token of 256 random bits, stored only as its hash (``TokenStore``), bound
to ``R``, carrying the permitted ``[{cmd, pol}]`` (the shape of the UCAN delegations
it replaces), expiring at ``R``'s deadline and invalid as soon as ``R`` is committed. The agent
presents it as ``Authorization: Bearer <token>`` on the MCP endpoints. Each call is
checked (cmd, every policy, ``R`` open, expiry), recorded, and committed as a signed
call is, except that it carries no signed invocation: its input records the agent's
label and the permitted ``cmd``/``pol``, never the token, and its context names ``R``,
which stands for the agent and lists it among its dependencies. The §9.4 chain checks
and the §9.5 omission check do not apply (there is no caller Task).

**Lenient address** (§7.5). A Construct may be reached on a second hostname that also
accepts classical key exchange (``Settings.lenient_hosts``). There it serves only token
callers whose token was issued with ``lenient=True``, and refuses every signed request
and every other token. Post-quantum caveat: on the lenient address, a client that does
not offer ML-KEM sends its token, requests, and responses under classical key exchange;
recorded traffic could be decrypted later by a quantum-capable adversary. The principal
accepts this per invocation. Records are unaffected: signatures and commits remain
ML-DSA, and the strict address is unchanged.

``R``'s record in the key-value store holds its state, deadline, the CIDs of its UCAN
delegations (or its token's hash), the Task it continues, and the calls it served.
Every change to it is a conditional write, so that no call is served once ``R`` is
closed and ``R`` knows every call it served before it commits. A commit the Exchange
does not accept is
retried for ``hold_seconds``; then the response is released with
``atp_metadata.commit_pending: true`` and the commit is retried in the background until
the Exchange accepts it.

**Local servers.** A route of kind ``stdio`` is an MCP server the Construct starts as
a child process, one per Task ``R`` and route, with only the environment configured for
it, and ends with its whole process group when ``R`` closes (``atp.construct.stdio``).

**Store, then commit.** With a ``ProofReplica`` (``Construct(replica=…)``), every
Proof — each call's and ``R``'s — is stored in the replica after it is written to the
Construct's own store and before its Proof Sketch is committed, so that no committed
Task lacks a replicated Proof. A failed ``put`` is retried for ``hold_seconds``; if it
still fails, nothing is committed, the call fails with ``ProofNotReplicatedError`` (JSON-RPC ``-32603``, HTTP 503; a call's result is not
returned), and the ``put`` and then the commit are retried in the background, as a
pending commit is. ``close_task`` may be called again for an ``R`` left that way.

**Evidence restarts retention** (spec v0.3 §5.1). A finding the Construct files by one
of its Tasks with evidence (an omission, §9.5; an answer without a commit, §8.2; a
stream that does not match, §7.8) cites that Task's Proof: it is kept at least
``proof_ttl_seconds`` from the assessment's ``recorded_at`` (the time the response
arrived when the Exchange answers ``409`` or the time cannot be read), in the
Construct's own store (``ObjectProofStore.retain``) and in its replica
(``ProofReplica.retain``), the stored Proof unchanged. A replica that cannot be
reached is asked again (event ``retain``). A finding that becomes due when a retention
window ends reads its evidence from the bytes still stored, so it is filed before the
store's lifecycle removes them.

**The evidence is kept until the omission check is settled** (spec v0.3 §9.5). The
Proof of a Task recorded for a call is the evidence of a finding that becomes due only
when the caller's registered retention window ends, which can be after the Construct's
own. While the check of the caller's Task is not settled, that Proof is held, by the
same ``retain`` in the store and the replica, in steps: when the call is recorded,
until ``R``'s deadline (its close runs the check), and each time the check finds the
caller's Task not committed, until its next run (``omission_recheck_seconds``,
doubling), never past the end of the caller's window, each plus
``omission_hold_margin_seconds``. Once the check is settled without a finding, nothing
more is held. A caller whose ``proof_ttl_seconds`` cannot be read holds nothing: its
window is never counted, the record is read again at each check, and the check of an
uncommitted caller Task ends without a finding (``OmissionReport.unreadable``) once the
Proof's own window ends. Calls made with a token name no caller Task and hold nothing.

The Construct's Tasks use the methods of §5.4: ``R``'s invocation has
``trigger.source: "construct"`` and carries the UCAN delegations (or the token's label
and permitted ``cmd``/``pol``) and the request to the agent as content parts; each call
has ``trigger.source: "agent"`` and carries the signed request, the delegations of its
chain, and the request as received; its outcome records the response returned to the
caller (§5.6). Every Task carries ``atp_metadata.context`` (§5.1).
"""

import asyncio
import contextlib
import json
import logging
import random
import time
import uuid
from asyncio import FIRST_COMPLETED
from collections.abc import AsyncGenerator, AsyncIterator, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from atp.construct.forward import (
    ForwardContext,
    Forwarded,
    Forwarder,
    HttpProxy,
    Link,
    McpProxy,
    a2a_exchange,
    http_exchange,
    last_segment,
)
from atp.construct.openapi import OpenApiProxy
from atp.construct.ports import (
    ConditionFailedError,
    KeyValueStore,
    ObjectStore,
    ProofReplica,
    ReplicaError,
    Scheduler,
    SecretStore,
)
from atp.construct.stdio import (
    LocalServerLimit,
    LocalServers,
    StdioServer,
    StdioSession,
)
from atp.construct.stores import (
    PROOF_PREFIX,
    KVReplayCache,
    ObjectProofStore,
    StreamStore,
    TokenStore,
)
from atp.construct.streams import (
    STREAM_INTERRUPTED,
    StreamInterruptedError,
    StreamSink,
    UseStream,
    relay,
)
from atp.core.client import ATPClient
from atp.core.dagcbor import DagCborError
from atp.core.exceptions import (
    ATPChallengeError,
    ATPCommitError,
    ATPError,
    ATPNetworkError,
    ATPNotFoundError,
    ATPProofExpiredError,
    ATPStorageError,
)
from atp.core.hashing import parse_json
from atp.core.identity import (
    ExchangeResolver,
    did_from_system_uri,
    same_principal,
    same_system,
    split_did_url,
    system_uri_from_did,
)
from atp.core.keys import Signer
from atp.core.models import (
    TOOL_USE_CLASSIFICATION,
    AssessmentDimension,
    Capability,
    Commit,
    Dependency,
    DependencyEvaluation,
    IntegrityAssessment,
    Proof,
    SystemRegistration,
    check_classification,
    classification_of,
)
from atp.core.parts import (
    a2a_message_part,
    delegation_part,
    http_request_part,
    invocation_part,
    validate_parts,
)
from atp.core.policy import PolicyError, evaluate, evaluate_name, validate_policy
from atp.core.proof import (
    build_context,
    build_outcome,
    build_proof,
    build_request_context,
    new_task_id,
    require_valid_task_id,
    response_context_of,
)
from atp.core.signed_requests import (
    DELEGATED_CALL_REFUSED,
    HTTP_PROOFS_HEADER,
    META_PROOFS_KEY,
    RequestVerifier,
    SignedEnvelopes,
    delegate,
    mcp_args,
    verify_chain,
)
from atp.core.silence import Silence
from atp.core.transport import transport_security_error
from atp.core.ucan import (
    Delegation,
    UCANError,
    command_covers,
    decode_delegation,
    validate_command,
)
from atp.core.verification import check_answer_context, verify_outcome

logger = logging.getLogger(__name__)

TASK_PREFIX = "task:"
COMMIT_PREFIX = "commit:"
REPLICATED_PREFIX = "replicated:"

OPEN = "open"
CLOSED = "closed"
COMMITTED = "committed"
PENDING = "pending"

EVENT = "atp_construct"  # the member naming a scheduled event's kind

# JSON-RPC codes for refused served calls (§7.5, §12.2): -32006 for checks 1-5 and the
# resolution codes come from the signed request checks; a call whose chain, command,
# policy, depth, or Task state does not permit it is refused with -32007.
# A token call is refused with -32007 too: HTTP 401 for an unknown, expired, or
# invalidated token, 403 for a call outside its permitted cmd/pol or a call the lenient
# address refuses. An MCP call of a tool the server does not have is -32602.
DENIED = DELEGATED_CALL_REFUSED
BUSY = -32603
INVALID_PARAMS = -32602


# ---------------------------------------------------------------------------
# Configuration and results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Grant:
    """
    Access the Construct gives the agent to one command (§7.6): ``cmd`` names an
    attached server (``/crm``) or every server (``/``), under ``pol`` (the principal's
    constraints on ``args``; for the MCP binding, on ``.name`` and ``.arguments``),
    optionally ``max_depth`` and an ``exp`` earlier than the deadline. For an ATP agent
    it becomes one UCAN delegation; for an agent with token access, one permitted
    ``{cmd, pol}`` of its token.
    """

    cmd: str
    pol: list[Any] = field(default_factory=list)
    max_depth: int | None = None
    exp: int | None = None


@dataclass(frozen=True)
class TokenAccess:
    """
    Token access for an agent that is not ATP-compliant: the principal's ``label``
    for the agent (recorded with each use), and whether the token is also valid on the
    lenient address (``lenient``; see the module docstring for the caveat).
    """

    label: str
    lenient: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("token access names the agent with a label")
        if not isinstance(self.lenient, bool):
            raise ValueError("token access: lenient is true or false")


@dataclass(frozen=True)
class AgentTarget:
    """
    The agent the Construct invokes: either an ATP agent, by its DID ``did`` (the
    ``aud`` of the UCAN delegations; it signs its calls), or an agent that is not
    ATP-compliant, with ``token`` access (never both: a registered agent MUST sign);
    the URL that takes its requests (needed to invoke it, ``invoke_agent``); and the
    transport, ``"http"`` (a JSON body with the request context of §7.2, delegations
    in ``ATP-Proofs``) or ``"a2a"`` (``message/send``, request context and delegations
    in the message ``metadata``).

    An agent with token access receives, beside the request, ``mcp_servers``: one
    ``{"type": "url", "name", "url", "authorization_token"}`` per server it may use
    (the lenient address's endpoints for a lenient token), in the JSON body (HTTP) or
    the message ``metadata`` (A2A).
    """

    did: str | None = None
    url: str | None = None
    transport: str = "http"
    token: TokenAccess | None = None

    def __post_init__(self) -> None:
        if isinstance(self.token, dict):
            object.__setattr__(self, "token", TokenAccess(**self.token))
        if self.did is not None and self.token is not None:
            raise ValueError(
                "an agent identified by its DID signs its calls; it is never issued a token"
            )
        if self.did is None and self.token is None:
            raise ValueError("an agent is identified by its DID, or given token access")


@dataclass(frozen=True)
class Route:
    """
    An attached server at the command ``cmd``, forwarded by ``forward``.
    ``description`` describes a single-tool server's tool in listings (MCP
    ``tools/list``) when the backend gives none. ``classification``, when set,
    classifies the uses of this server with a more specific identifier than
    ``tool-use`` (spec §6.2); it must be valid (``check_classification``).
    """

    cmd: str
    forward: Forwarder
    description: str | None = None
    classification: Capability | None = None

    def __post_init__(self) -> None:
        if self.classification is not None:
            ok, reason = check_classification(self.classification)
            if not ok:
                raise ValueError(f"{self.cmd}: the server's classification: {reason}")

    @property
    def single_tool(self) -> str | None:
        """
        The tool of a single-tool server (``None`` for a whole server): the
        forwarder's ``single_tool``, else the last segment of the command.
        """
        single = getattr(self.forward, "single_tool", None)
        if single is None:
            return last_segment(self.cmd)
        name: str | None = single(self.cmd)
        return name

    @property
    def endpoint(self) -> str:
        """The path of the server's MCP endpoint: ``/mcp`` and the command."""
        return MCP_PATH + self.cmd


MCP_PATH = "/mcp"


def routes_from_config(
    entries: Iterable[dict[str, Any]], *, local_servers: bool = True
) -> list[Route]:
    """
    Routes from configuration, each ``{"cmd": …}`` (and optionally
    ``"description"``) with one of:

    ==========================================  ==========================================
    ``"proxy": {"url", "method", "secret",      ``HttpProxy``: a single-tool server, one
    "name"}``                                   request to ``url`` per call; its tool is
                                                ``name`` (default: the last segment of
                                                ``cmd``)
    ``"proxy": {"openapi", "url", "secret"}``   ``OpenApiProxy``: the HTTP API the OpenAPI
                                                3.x document ``openapi`` (a URL or file
                                                path) describes; one tool per operation,
                                                named by its ``operationId``; ``url``
                                                (the base URL) is optional
    ``"mcp": {"url", "tool", "secret"}``        ``McpProxy`` of one tool
    ``"mcp": {"url", "secret"}``                ``McpProxy`` of the whole MCP server
    ``"link": {"url", "did", "transport",       ``Link`` to an ATP-compliant Toolbox or
    "tool"}``                                   Agent; ``transport`` ``http``, ``mcp``, or
                                                ``a2a``; over ``mcp`` without ``tool``, the
                                                whole Toolbox, as for ``mcp``
    ``"stdio": {"command", "args", "cwd",       ``StdioServer``: a local MCP server over
    "env", "timeout"}``                         stdio, one process per Task, started in
                                                ``cwd`` with exactly the variables of
                                                ``env``; the whole server, as for ``mcp``
    ``"local": "shell"`` or ``"files"``, with   a built-in local server
    ``"cwd"``, ``"env"``, ``"timeout"`` beside  (``atp.construct.servers``), run with the
    it                                          current Python interpreter
    ==========================================  ==========================================

    Local servers (``stdio``, ``local``) run only where the Construct's principal
    works: with ``local_servers=False`` (a Construct that runs where no such process
    may be started) such a route is refused with ``ValueError``.

    Every route takes ``timeout`` (seconds) and may take ``classification``: the
    classification of the server's uses when a more specific identifier than
    ``tool-use`` applies (spec §6.2), as a list of capability identifiers (recorded
    under the earliest ontology version in which all are valid, ``classification_of``)
    or as a classification object (``description``, ``ontology``). Without it, the
    uses are classified as ``Settings`` says. However the backend is reached, the agent
    sees one interface: the server's MCP endpoint ``/mcp<cmd>``, whose ``tools/list``
    lists the backend's own tools (exact name, description, ``inputSchema``) that its
    access permits, and every ``tools/call`` of which is recorded as a use.
    """
    routes = []
    for entry in entries:
        kinds = {"proxy": HttpProxy, "mcp": McpProxy, "link": Link, "stdio": StdioServer}
        found = [k for k in (*kinds, "local") if k in entry]
        if len(found) != 1:
            raise ValueError(f"a route names one of proxy, mcp, link, stdio, local: {entry!r}")
        cmd = validate_command(entry["cmd"])
        forwarder: Forwarder
        if found[0] in LOCAL_KINDS:
            if not local_servers:
                raise ValueError(
                    f"{cmd}: a local server ({found[0]}) runs on its principal's computer; "
                    "this Construct does not start local servers"
                )
            if found[0] == "local":
                options = {k: entry[k] for k in ("cwd", "env", "timeout") if k in entry}
                if "cwd" not in options:
                    raise ValueError(f"{cmd}: a local server names the folder it starts in (cwd)")
                forwarder = StdioServer.local(entry["local"], **options)
            else:
                forwarder = StdioServer(**entry["stdio"])
        else:
            spec = entry[found[0]]
            proxied = found[0] == "proxy" and "openapi" in spec
            kind: Any = OpenApiProxy if proxied else kinds[found[0]]
            forwarder = kind(**spec)
        routes.append(Route(cmd, forwarder, entry.get("description"), route_classification(entry)))
    return routes


LOCAL_KINDS = ("stdio", "local")


def route_classification(entry: dict[str, Any]) -> Capability | None:
    """The ``classification`` of a route entry (see ``routes_from_config``), or ``None``."""
    value = entry.get("classification")
    if value is None:
        return None
    if isinstance(value, list) and value and all(isinstance(c, str) for c in value):
        return classification_of(value)
    if isinstance(value, dict):
        return Capability.model_validate(value)
    raise ValueError(
        f"{entry.get('cmd')}: classification is a list of capability identifiers or a "
        "classification object"
    )


def local_server_entries(entries: Iterable[dict[str, Any]]) -> list[str]:
    """The commands of the route entries that are local servers (``stdio``, ``local``)."""
    return [str(e.get("cmd")) for e in entries if any(k in e for k in LOCAL_KINDS)]


def normalize_host(host: str | None) -> str:
    """A hostname as compared with ``Settings.lenient_hosts``: lowercase, no port or dot."""
    if not host:
        return ""
    host = host.strip().lower()
    if host.startswith("["):  # an IPv6 literal
        return host.split("]")[0] + "]"
    return host.rsplit(":", 1)[0].rstrip(".") if ":" in host else host.rstrip(".")


# The longest a Construct reads again the commit of an ATP agent's answered Task (§8.2,
# "An answer whose commit cannot be read"): the lifetime of a signed request (§7.5) and
# the Exchange's tolerance for a commit's timestamp (§11.5).
AGENT_COMMIT_SECONDS = 300.0

# What the Construct reports when an ATP agent answered without committing its Task.
ANSWERED_WITHOUT_COMMIT = "an answer without a commit"

# The error of an ``R`` whose answer the principal stopped (``stop_task``).
STOPPED = "stopped"
STOPPED_MESSAGE = "stopped by the principal"


@dataclass
class Settings:
    """
    Args:
        challenge_probability: Chance of challenging the agent's Task when its
            result arrives (a full §9.2 check, beyond the outcome check of §8.2).
        hold_seconds: How long a commit is retried before the response is released
            with ``commit_pending``, and how long ``R`` waits for the calls it served to
            be committed.
        retry_initial, retry_max: Backoff of commit retries, in seconds.
        claim_attempts: Conditional writes tried when calls race to update ``R``'s record.
        omission_recheck_seconds: When a caller's Task is not yet committed at close,
            the first interval before checking again; it doubles with each check, up
            to the end of the caller's registered retention window after the call, when
            a Task still uncommitted counts as omitting the call (§9.5).
        omission_hold_margin_seconds: How long beyond the next run of the omission
            check the Proof of a Task recorded for a call is held while that check is
            not settled (§9.5): time for the run to complete.
        classification: The classification of the Construct's own Task ``R``
            (default: ``unclassified``), and, when set, of the Tasks for its calls too (a
            more specific identifier than ``tool-use``).
        use_classification: The classification of the Tasks for calls the Construct records
            (spec §6.2): a route's own ``classification`` first, else this, else
            ``classification`` when set, else ``TOOL_USE_CLASSIFICATION``
            (``tool-use``, ontology v0.3.0). Finer classes of delegated work are on
            the roadmap (§16).
        listing_ttl_seconds: How long the tools a server's backend lists (and an
            OpenAPI document) are kept before they are fetched again; a listing that
            fails is not kept.
        lenient_hosts: The hostnames of the Construct's lenient address (environment
            ``ATP_CONSTRUCT_LENIENT_HOSTS``, comma-separated); empty: none. A request
            that arrives on one of them is served only to a token issued with
            ``lenient=True``; issuing such a token needs at least one.
        stream_lease_seconds: The longest a stream forwarded to a caller may run
            (§7.8); then it is interrupted and its Task committed. A stream left open
            longer belongs to a Construct that stopped: ``recover_streams`` commits
            it. Keep it below any limit that the server in front of the Construct
            sets on a streamed response.
        stream_heartbeat_seconds: After this many seconds without a message, a
            streamed response sends an SSE comment (``: keep-alive``), which is not a
            message: a proxy in front may close a response that stays silent (some
            after five minutes); ``0``: none.
        max_local_servers: The most local server processes (``atp.construct.stdio``)
            held at once, over all open Tasks; a call that would need one more is
            refused (``LocalServerLimitError``).
        local_server_grace_seconds: How long a local server's process group is given
            after ``SIGTERM`` before it is sent ``SIGKILL``.
        poll_seconds: How often a request under way reads ``R``'s record for a stop
            asked from another request or instance (``stop_task``).
        agent_commit_seconds: How long, from the receipt of an ATP agent's complete
            answer, the commit of the Task it names is read again while it cannot be
            read (§8.2, "An answer whose commit cannot be read"): 300 by default, never
            more (a larger value is taken as 300). Then ``R`` records the answer as
            received, lists the Task with Integrity ``compromised``, reports it, and
            is committed all the same.
    """

    challenge_probability: float = 0.0
    hold_seconds: float = 5.0
    retry_initial: float = 0.1
    retry_max: float = 300.0
    claim_attempts: int = 64
    omission_recheck_seconds: float = 30.0
    omission_hold_margin_seconds: float = 60.0
    classification: Capability | None = None
    use_classification: Capability | None = None
    listing_ttl_seconds: float = 300.0
    lenient_hosts: tuple[str, ...] = ()
    stream_lease_seconds: float = 900.0
    stream_heartbeat_seconds: float = 30.0
    max_local_servers: int = 8
    local_server_grace_seconds: float = 5.0
    poll_seconds: float = 0.25
    agent_commit_seconds: float = AGENT_COMMIT_SECONDS

    def __post_init__(self) -> None:
        self.agent_commit_seconds = max(0.0, min(self.agent_commit_seconds, AGENT_COMMIT_SECONDS))
        hosts = self.lenient_hosts
        if isinstance(hosts, str):
            hosts = tuple(h for h in hosts.split(","))
        self.lenient_hosts = tuple(h for h in (normalize_host(h) for h in hosts) if h)

    def is_lenient(self, host: str | None) -> bool:
        """Whether a request that arrived on ``host`` arrived on the lenient address."""
        return bool(self.lenient_hosts) and normalize_host(host) in self.lenient_hosts


class ServeError(ATPError):
    """A served call the Construct refuses; ``code`` is a JSON-RPC code."""

    code = DENIED
    http_status = 403


class ServeDeniedError(ServeError):
    """No open, unexpired Task issued this chain or token, or the call is not permitted."""


class ServeBusyError(ServeError):
    """``R``'s record stayed contended for every attempt."""

    code = BUSY
    http_status = 503


class LocalServerLimitError(ServeBusyError):
    """
    A call or listing that would start one local server more than
    ``Settings.max_local_servers``; nothing is recorded, and it may be tried again
    when a Task has been committed.
    """


class ProofNotReplicatedError(ServeError):
    """
    The Proof of a Task could not be stored in the Construct's replica, so nothing
    was committed for it ("store, then commit") and no result is returned as
    committed. The ``put``, then the commit, are retried in the background;
    ``task_id`` names the Task. Retryable: HTTP 503.
    """

    code = BUSY
    http_status = 503

    def __init__(self, message: str, task_id: str | None = None):
        super().__init__(message)
        self.task_id = task_id


class UnknownToolError(ServeError):
    """The server has no tool by the name called (MCP: invalid params)."""

    code = INVALID_PARAMS


class TokenInvalidError(ServeError):
    """
    An unknown or expired token, or one whose Task ``R`` is closed or past its
    deadline (§7.5, token access): HTTP 401.
    """

    http_status = 401


class LenientAddressError(ServeError):
    """
    A request the lenient address refuses: a signed request, or a token not issued
    with ``lenient=True`` (§7.5, strict and lenient addresses): HTTP 403.
    """


@dataclass(frozen=True)
class IssuedToken:
    """
    A token issued to an agent with token access, returned once by ``open_task``
    (``OpenedTask.access``) and never stored: the ``token``, the agent's ``label``,
    ``lenient``, its expiry (``expires_at``, seconds; ``R``'s deadline), and the MCP
    endpoint of each server it may use, by command, on the strict address
    (``endpoints``) and, for a lenient token, on the lenient address
    (``lenient_endpoints``).
    """

    token: str
    label: str
    lenient: bool
    expires_at: int
    endpoints: dict[str, str]
    lenient_endpoints: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class OpenedTask:
    """
    An opened Task ``R`` and the request that invokes the agent: the UCAN delegations
    signed for an ATP agent, or ``access``, the token issued to an agent with token
    access.
    """

    task_id: str
    agent: AgentTarget
    delegations: list[Delegation]
    body: bytes
    headers: dict[str, str]
    deadline: datetime
    access: IssuedToken | None = None


@dataclass
class ServedUse:
    """A served call: the Task recorded for it, the recorded outcome, and the response
    context. (The class keeps its name, ``ServedUse``, for compatibility.)"""

    task_id: str
    outcome: dict[str, Any]
    context: dict[str, Any]

    @property
    def commit_pending(self) -> bool:
        return bool(self.context.get("commit_pending"))


@dataclass
class OmissionReport:
    """
    The omission check of §9.5: per caller Task, the Tasks recorded for its calls
    that its committed dependencies omit; the caller Tasks not yet committed; and those
    whose check ended without a finding because the caller's ``proof_ttl_seconds``
    could not be read before the Proofs that would back a finding reached the end of
    their own window (``unreadable``).
    """

    checked: list[str] = field(default_factory=list)
    omitted: dict[str, list[str]] = field(default_factory=dict)
    pending: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


@dataclass
class ClosedTask:
    """A Task ``R`` closed and committed (or its commit pending): the agent's Task,
    ``R``'s dependencies and outcome, findings, and the Tasks recorded for its calls."""

    task_id: str
    agent_task_id: str | None
    dependencies: list[Dependency]
    outcome: dict[str, Any]
    omissions: OmissionReport
    challenged: bool
    commit_pending: bool
    stream: dict[str, Any] | None = None
    stream_mismatch: str | None = None
    # The agent answered and its Task's commit could not be read within
    # ``Settings.agent_commit_seconds``: ``R`` lists it with Integrity compromised (§8.2).
    agent_uncommitted: bool = False
    # The Tasks recorded for the calls served within ``R``, in the order served.
    calls: list[str] = field(default_factory=list)
    # The agent's answer as received (``None`` when it gave none).
    response: Any = None
    # The Task ``R`` continues (its first dependency), if any.
    continues: str | None = None
    # The agent's Integrity, as ``R`` records it: "verified", "compromised", or None.
    integrity: str | None = None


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
        parsed = parse_json(body) if body else {}
    except ValueError, UnicodeDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


_TOOL_MEMBERS = ("title", "description", "outputSchema", "annotations")


def _tool(tool: Any) -> dict[str, Any] | None:
    """
    An MCP ``Tool`` as listed: the backend's exact ``name`` and its ``title``,
    ``description``, ``inputSchema`` (default ``{"type": "object"}``), ``outputSchema``,
    and ``annotations``; ``None`` for an entry without a name.
    """
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
        return None
    listed: dict[str, Any] = {"name": tool["name"]}
    for member in _TOOL_MEMBERS:
        if member in tool and tool[member] is not None:
            listed[member] = tool[member]
    schema = tool.get("inputSchema")
    listed["inputSchema"] = schema if isinstance(schema, dict) else {"type": "object"}
    return listed


def _same_system(a: str | None, b: str | None) -> bool:
    """System URIs compared by the system they identify (§5.1, ``same_system``)."""
    return same_system(a, b)


def _integrity_of(dependency: Dependency | None) -> str | None:
    """The Integrity evaluation a dependency entry carries, if any."""
    if dependency is None:
        return None
    for evaluation in dependency.evaluations:
        if evaluation.evaluation_type == AssessmentDimension.INTEGRITY.value:
            return evaluation.evaluation_result
    return None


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
        secrets: Credentials the Construct holds for its principal's proxied services.
        scheduler: Optional; without one, pending commits are retried by a task on
            the running event loop and an overdue ``R`` is refused at use but not
            closed until ``close_task`` or ``handle_event`` is called.
        routes: The attached servers, one command each.
        settings: See ``Settings``.
        recognized_exchanges: Further Exchanges whose systems may call.
        clock: Wall clock in seconds (for tests).
        rng: Random source of the challenge coin (for tests).
        proof_prefix: Object key prefix of the Proofs (``proofs/<construct-id>/``
            when several Constructs share one object store).
        replica: Optional ``ProofReplica``: every Proof is stored in it before its
            Proof Sketch is committed (module docstring, "Store, then commit").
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
        replica: ProofReplica | None = None,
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
        self.tokens = TokenStore(kv, clock=clock)
        self.streams = StreamStore(kv, clock=clock)
        self.replica = replica
        self.local_servers = LocalServers(
            limit=self.settings.max_local_servers,
            grace=self.settings.local_server_grace_seconds,
        )
        self.url: str | None = None
        self._clock = clock
        self._rng = rng or random.SystemRandom()
        self._verifier: RequestVerifier | None = None
        self._background: set[asyncio.Task[Any]] = set()
        self._cache: dict[Any, tuple[float, Any]] = {}
        self._listeners: dict[str, set[asyncio.Event]] = {}
        bind = getattr(scheduler, "bind", None)
        if callable(bind):
            bind(self.handle_event)

    # -- identity --------------------------------------------------------

    async def start(
        self, name: str, url: str | None = None, capabilities: list[dict] | None = None
    ) -> SystemRegistration:
        """
        Register (idempotently) as a ``construct`` whose key is ``signer``. ``url`` is
        REQUIRED (spec §4.5): the registered endpoint at which the Construct's
        Challenges are answered, and the base of the MCP endpoints a token names.
        Without it the registration is refused (``ATPRegistrationError``).
        """
        registration = await self.client.register_system(
            name, system_type="construct", url=url, capabilities=capabilities, keys=[self.signer]
        )
        self.url = url or registration.url
        return registration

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

    def clock(self) -> float:
        """The Construct's wall clock, in seconds since the epoch (the ``clock`` it was
        given): the time its records and retention ends are computed from."""
        return float(self._clock())

    @property
    def proof_ttl_seconds(self) -> int:
        """The retention of the Construct's Proofs, as it registers it (spec §4.5, §5.1)."""
        return self._ttl()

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

    async def close(self) -> None:
        """
        Shut down: end every local server process (their Tasks stay as they are; a
        Task still open is closed by its deadline when the Construct runs again).
        """
        await self.local_servers.close()

    def local_session(self, task_id: str, cmd: str) -> StdioSession | None:
        """
        The local server session of ``(task_id, cmd)``, reserved if new: ``None``
        when the route is not a local server or ``R`` is not open and unexpired (the
        call is then refused for that).

        Raises:
            LocalServerLimitError: the Construct already holds
                ``Settings.max_local_servers`` processes.
        """
        route = self.route_for(cmd)
        if route is None or not isinstance(route.forward, StdioServer):
            return None
        record = self.task_record(task_id)
        now = self._clock()
        if record is None or record["state"] != OPEN or now >= record["deadline"]:
            return None
        try:
            return self.local_servers.reserve(task_id, cmd, route.forward, record["deadline"] - now)
        except LocalServerLimit as e:
            raise LocalServerLimitError(str(e)) from None

    # -- task records ----------------------------------------------------

    def listen(self, task_id: str) -> asyncio.Event:
        """
        An event set, in this process, whenever a use of ``task_id`` is claimed or
        committed (``notify``); ``unlisten`` it when done. Other instances learn of
        changes from the key-value store only.
        """
        event = asyncio.Event()
        self._listeners.setdefault(task_id, set()).add(event)
        return event

    def unlisten(self, task_id: str, event: asyncio.Event) -> None:
        listeners = self._listeners.get(task_id)
        if listeners is not None:
            listeners.discard(event)
            if not listeners:
                self._listeners.pop(task_id, None)

    def notify(self, task_id: str) -> None:
        """Wake the listeners of ``task_id`` in this process (see ``listen``)."""
        for event in self._listeners.get(task_id, ()):
            event.set()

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
        """Stop serving chains rooted in one of ``R``'s UCAN delegations (§7.6)."""
        cid = delegation if isinstance(delegation, str) else str(delegation.cid)

        def change(record: dict[str, Any]) -> dict[str, Any]:
            return {**record, "grants": [g for g in record["grants"] if g != cid]}

        self._update_task(task_id, change)

    # -- open ------------------------------------------------------------

    def endpoint_urls(self, cmds: Iterable[str], *, lenient: bool = False) -> dict[str, str]:
        """
        The MCP endpoint of each attached server within ``cmds``, by command: the
        Construct's ``url`` and ``/mcp<cmd>`` (on the first of ``lenient_hosts`` with
        ``lenient``; a bare path when the Construct has no ``url``).
        """
        scopes = list(cmds)
        base = (self.url or "").rstrip("/")
        if lenient and base:
            parts = urlsplit(base)
            port = f":{parts.port}" if parts.port else ""
            base = urlunsplit(parts._replace(netloc=self.settings.lenient_hosts[0] + port))
        return {
            r.cmd: base + r.endpoint
            for r in self.routes
            if any(command_covers(scope, r.cmd) for scope in scopes)
        }

    def _issue_token(
        self, task_id: str, access: TokenAccess, grants: list[Grant], exp: int
    ) -> tuple[IssuedToken, str, list[dict[str, Any]]]:
        """Issue ``R``'s token; returns it, its hash, and its permitted ``[{cmd, pol}]``."""
        if access.lenient and not self.settings.lenient_hosts:
            raise ValueError("a lenient token needs a lenient address (Settings.lenient_hosts)")
        permitted: list[dict[str, Any]] = []
        for g in grants:
            validate_command(g.cmd)
            validate_policy(list(g.pol))
            entry: dict[str, Any] = {"cmd": g.cmd, "pol": list(g.pol)}
            if g.exp is not None and g.exp < exp:
                entry["exp"] = g.exp
            permitted.append(entry)
        token, digest = self.tokens.issue(
            task_id=task_id,
            permitted=permitted,
            label=access.label,
            lenient=access.lenient,
            expires_at=exp,
        )
        cmds = [g.cmd for g in grants]
        issued = IssuedToken(
            token,
            access.label,
            access.lenient,
            exp,
            self.endpoint_urls(cmds),
            self.endpoint_urls(cmds, lenient=True) if access.lenient else {},
        )
        return issued, digest, permitted

    @staticmethod
    def _mcp_servers(issued: IssuedToken, *, with_token: bool) -> list[dict[str, Any]]:
        """The servers an agent with token access is told of (the token left out to record)."""
        endpoints = issued.lenient_endpoints if issued.lenient else issued.endpoints
        servers = []
        for cmd, url in endpoints.items():
            server = {"type": "url", "name": cmd.strip("/").replace("/", "-") or "root", "url": url}
            if with_token:
                server["authorization_token"] = issued.token
            servers.append(server)
        return servers

    async def open_task(
        self,
        agent: AgentTarget,
        request: Any,
        grants: Iterable[Grant],
        *,
        deadline: datetime,
        continues: str | None = None,
        classification: Capability | None = None,
        principal: str | None = None,
    ) -> OpenedTask:
        """
        Open ``R`` for one request of the principal and build the request to the agent
        (§8.5 step 1): for an ATP agent, sign one UCAN delegation per ``Grant``; for an
        agent with token access, issue its token (``OpenedTask.access``, returned only
        here). Record ``R``'s invocation, and send the request with ``invoke_agent``.

        ``continues``: the earlier Task of this Construct that this request continues
        (the previous request in a series of requests, §8.5): ``R`` relies on it and lists it
        first among its dependencies. It must be a Task this Construct opened and has
        closed. ``classification``: ``R``'s (default ``Settings.classification``).
        ``principal``: who made the request (kept in ``R``'s record, not in the Proof).

        Raises:
            ValueError: a lenient token without a lenient address configured, a
                ``continues`` that is not a closed Task of this Construct, or a
                classification that is not valid.
        """
        if continues is not None:
            require_valid_task_id(continues)
            earlier = self.task_record(continues)
            if earlier is None or earlier.get("state") != CLOSED:
                raise ValueError(f"{continues} is not a closed Task of this Construct")
        if classification is not None:
            valid, reason = check_classification(classification)
            if not valid:
                raise ValueError(f"the classification is not valid: {reason}")
        task_id = new_task_id()
        exp = int(deadline.timestamp())
        grants = list(grants)
        issued: IssuedToken | None = None
        digest: str | None = None
        permitted: list[dict[str, Any]] = []
        delegations: list[Delegation] = []
        if agent.token is not None:
            issued, digest, permitted = self._issue_token(task_id, agent.token, grants, exp)
        else:
            assert agent.did is not None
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
        body, headers, signed_parts, request_part = self._agent_request(
            task_id, agent, request, delegations, issued
        )
        parts = [*signed_parts, request_part]
        validate_parts(parts)
        invocation_input: dict[str, Any] = {"parts": parts}
        if issued is not None:
            invocation_input = {"label": issued.label, "permitted": permitted, "parts": parts}
        invocation = {
            "method": "query",
            "trigger": {"source": "construct"},
            "input": invocation_input,
        }
        record = {
            "task_id": task_id,
            "state": OPEN,
            "opened_at": self._clock(),
            "deadline": deadline.timestamp(),
            "agent": asdict(agent),
            "grants": [str(d.cid) for d in delegations],
            "token": digest,
            "invocation": invocation,
            "uses": [],
            "continues": continues,
            "classification": (
                classification.model_dump(mode="json") if classification is not None else None
            ),
            "principal": principal,
            "stop": False,
        }
        self.kv.put(TASK_PREFIX + task_id, record, expect=None)
        if self.scheduler is not None:
            self.scheduler.schedule(
                f"deadline-{task_id}", deadline, {EVENT: "deadline", "task_id": task_id}
            )
        return OpenedTask(task_id, agent, delegations, body, headers, deadline, issued)

    def _agent_request(
        self,
        task_id: str,
        agent: AgentTarget,
        request: Any,
        delegations: list[Delegation],
        issued: IssuedToken | None,
        *,
        context_id: str | None = None,
    ) -> tuple[bytes, dict[str, str], list[dict[str, Any]], dict[str, Any]]:
        """
        The request that invokes the agent within ``task_id`` (``R``): its body and
        headers, the ``ucan/delegation`` parts of ``delegations``, and the request as
        ``R`` records it (a content part, §5.6; a token left out). ``context_id`` is
        the A2A ``contextId`` of the message, if one is to be set.
        """
        context = build_request_context(task_id, requester_system_uri=self.system_uri)
        proofs = [d.to_base64url() for d in delegations]
        # The UCAN delegations travel as ucan/delegation parts of the request, and also
        # in the proofs binding of the transport (§7.5, "Delegations without an
        # invocation"). A token travels only in the request sent; R records the request
        # without it.
        signed_parts = [delegation_part(d) for d in delegations]
        headers = {"content-type": "application/json"}
        url = agent.url or "about:blank"  # no URL: the principal delivers the request
        if agent.transport == "a2a":
            message = self._a2a_message(request)
            message["parts"] = [
                *message["parts"],
                *({"kind": "data", "data": g} for g in signed_parts),
            ]
            message["metadata"] = {**message.get("metadata", {}), **context}
            if context_id is not None:
                message.setdefault("contextId", context_id)
            if proofs:
                message["metadata"][META_PROOFS_KEY] = proofs
            recorded_message = message
            if issued is not None:
                recorded_message = json.loads(json.dumps(message))
                recorded_message["metadata"]["mcp_servers"] = self._mcp_servers(
                    issued, with_token=False
                )
                message["metadata"]["mcp_servers"] = self._mcp_servers(issued, with_token=True)
            payload: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": task_id,
                "method": "message/send",
                "params": {"message": message},
            }
            body = json.dumps(payload).encode()
            request_part = a2a_message_part(recorded_message)
        elif agent.transport == "http":
            payload = {**request} if isinstance(request, dict) else {"query": request}
            if signed_parts:
                payload["parts"] = [*payload.get("parts", []), *signed_parts]
            payload.update(context)
            recorded_body = None
            if issued is not None:
                recorded = {**payload, "mcp_servers": self._mcp_servers(issued, with_token=False)}
                recorded_body = json.dumps(recorded).encode()
                payload["mcp_servers"] = self._mcp_servers(issued, with_token=True)
            body = json.dumps(payload).encode()
            if proofs:
                headers[HTTP_PROOFS_HEADER] = ",".join(proofs)
            request_part = http_request_part(
                "POST", url, {"content-type": "application/json"}, recorded_body or body
            )
        else:
            raise ValueError(f"unknown agent transport {agent.transport!r}")
        return body, headers, signed_parts, request_part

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

    async def invoke_agent(self, opened: OpenedTask, *, stream: UseStream | None = None) -> Any:
        """
        Send the request to the agent and return its response (for A2A, the JSON-RPC
        response). An answer the agent streams is recorded in ``stream`` (§7.8); with
        a caller to forward it to (``stream.sink``), an A2A agent is sent
        ``message/stream`` and an HTTP agent is asked for server-sent events.
        """
        if not opened.agent.url:
            raise ValueError("the agent has no url to invoke")
        recorder = stream if stream is not None else UseStream(opened.task_id)
        content, headers = opened.body, dict(opened.headers)
        streaming = recorder.sink is not None
        if streaming and opened.agent.transport == "a2a":
            payload = json.loads(content)
            payload["method"] = "message/stream"
            content = json.dumps(payload).encode()
        if streaming:
            headers["accept"] = "text/event-stream, application/json"
        timeout = max(1.0, opened.deadline.timestamp() - self._clock())
        async with self.http(opened.agent.url, timeout) as http:
            if opened.agent.transport == "a2a":
                response, body = await a2a_exchange(
                    recorder, http, opened.agent.url, content, headers
                )
            else:
                response, body = await http_exchange(
                    recorder, http, "POST", opened.agent.url, content=content, headers=headers
                )
        if not response.is_success:
            raise ATPError(f"the agent answered {response.status_code}")
        if isinstance(body, str):
            raise ValueError("the agent's answer is not JSON")
        return body

    async def run_task(
        self,
        agent: AgentTarget,
        request: Any,
        grants: Iterable[Grant],
        *,
        deadline: datetime,
        continues: str | None = None,
        classification: Capability | None = None,
    ) -> ClosedTask:
        """
        One request of the principal (§8.5): open ``R`` (continuing ``continues``, if
        given), invoke the agent, and close and commit ``R`` on its answer.
        """
        opened = await self.open_task(
            agent,
            request,
            grants,
            deadline=deadline,
            continues=continues,
            classification=classification,
        )
        stream = UseStream(opened.task_id)
        try:
            response = await self.invoke_agent(opened, stream=stream)
        except (httpx.HTTPError, ValueError, ATPError) as e:
            return await self.close_task(
                opened.task_id, None, error=self._agent_error(e, opened, stream), stream=stream
            )
        return await self.close_task(opened.task_id, response, stream=stream)

    @staticmethod
    def _agent_error(e: Exception, opened: OpenedTask, stream: UseStream) -> dict[str, str]:
        reason = transport_security_error(e, opened.agent.url) or e
        broken = isinstance(e, StreamInterruptedError) or stream.received_any
        code = STREAM_INTERRUPTED if broken else "agent_unavailable"
        return {"code": code, "message": str(reason)}

    async def run_task_stream(
        self,
        agent: AgentTarget,
        request: Any,
        grants: Iterable[Grant],
        *,
        deadline: datetime,
        continues: str | None = None,
        classification: Capability | None = None,
        principal: str | None = None,
        on_open: Any = None,
    ) -> AsyncGenerator[dict[str, Any]]:
        """
        ``run_task`` with the agent's answer streamed to the principal (§7.8): yields
        ``{"opened": {"task_id", "deadline"}}``, then ``{"message": m}`` for each
        message of the agent's answer as forwarded (stored first; ``atp/stream`` in
        the event's ``metadata`` for an A2A agent, at the top level of the event's
        JSON for an HTTP agent; ``T`` is ``R``), then, once ``R`` is committed, the
        final ``{"atp_metadata": {…, "stream": {"count", "chain"}}, "outcome": …,
        "task_id", "agent_task_id", "omitted", "commit_pending", "stream_mismatch"}``
        (``stream_mismatch``: why the agent's stream does not match its record, or
        ``null``). Closing the iterator early (the principal went away) interrupts the
        answer; ``R`` is committed with what was received. A stop asked with
        ``stop_task`` (from any request or instance: ``R``'s record is read every
        ``Settings.poll_seconds``) ends the answer the same way, with the error code
        ``stopped``. ``on_open(opened)`` is called once ``R`` is open, before the agent is
        invoked.
        """
        opened = await self.open_task(
            agent,
            request,
            grants,
            deadline=deadline,
            continues=continues,
            classification=classification,
            principal=principal,
        )
        if on_open is not None:
            on_open(opened)
        task_id = opened.task_id
        sink = StreamSink("a2a" if agent.transport == "a2a" else "http")
        lease_until = opened.deadline.timestamp()
        stream = UseStream(task_id, sink=sink, store=self.streams, lease_until=lease_until)
        self._begin_stream(task_id, {"kind": "task", "task_id": task_id}, lease_until)

        async def watch_stop() -> None:
            while True:
                await asyncio.sleep(self.settings.poll_seconds)
                record = self.task_record(task_id)
                if record is None or record.get("stop"):
                    return

        async def answer() -> ClosedTask:
            invoked = asyncio.ensure_future(self.invoke_agent(opened, stream=stream))
            aborted = asyncio.ensure_future(sink.aborted.wait())
            stopped = asyncio.ensure_future(watch_stop())
            try:
                await asyncio.wait({invoked, aborted, stopped}, return_when=FIRST_COMPLETED)
            finally:
                aborted.cancel()
                stopped.cancel()
            if not invoked.done():
                invoked.cancel()
                await asyncio.gather(invoked, return_exceptions=True)
                if sink.aborted.is_set():
                    error = {"code": STREAM_INTERRUPTED, "message": sink.abort_reason}
                else:
                    error = {"code": STOPPED, "message": STOPPED_MESSAGE}
                return await self.close_task(task_id, None, error=error, stream=stream)
            try:
                response = invoked.result()
            except (httpx.HTTPError, ValueError, ATPError) as e:
                error = self._agent_error(e, opened, stream)
                return await self.close_task(task_id, None, error=error, stream=stream)
            return await self.close_task(task_id, response, stream=stream)

        work = asyncio.ensure_future(answer())
        frames = relay(work, sink)
        try:
            yield {"opened": {"task_id": task_id, "deadline": int(lease_until)}}
            async for kind, value in frames:
                if kind == "message":
                    yield {"message": value}
                elif kind == "final":
                    yield self._final_line(value)
                else:
                    yield {"error": {"code": "construct_error", "message": str(value)}}
        finally:
            if not work.done():
                sink.abort("the principal disconnected")
            await frames.aclose()
            await asyncio.wait({work})

    def _final_line(self, closed: ClosedTask) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "responder_system_uri": self.system_uri,
            "responder_task_id": closed.task_id,
            "stream": closed.stream,
        }
        if closed.commit_pending:
            meta["commit_pending"] = True
        return {"atp_metadata": meta, **_closed_summary(closed)}

    # -- serve -----------------------------------------------------------

    def route_for(self, cmd: str) -> Route | None:
        """The attached server whose command is ``cmd``."""
        return next((r for r in self.routes if r.cmd == cmd), None)

    def _admit(
        self,
        task_id: str,
        call: dict[str, Any],
        *,
        root: Delegation | None = None,
        token: str | None = None,
    ) -> None:
        """
        Admit a call within ``R`` (§8.5 step 3): one conditional write that checks
        ``R`` is open (not yet committed), unexpired, and issued the chain's root
        delegation (or the token with hash ``token``), and notes the call in ``R``'s
        record, so that ``R`` waits for it and, for a token agent, lists it.
        """
        now = self._clock()
        refused: type[ServeError] = TokenInvalidError if token is not None else ServeDeniedError

        def change(record: dict[str, Any]) -> dict[str, Any]:
            if record["state"] != OPEN:
                raise refused(f"Task {task_id} is committed")
            if now >= record["deadline"]:
                raise refused(f"Task {task_id} is past its deadline")
            if root is not None and str(root.cid) not in record["grants"]:
                raise ServeDeniedError("the chain is not rooted in a UCAN delegation of this Task")
            if token is not None and record.get("token") != token:
                raise TokenInvalidError("the token was not issued for this Task")
            return {**record, "uses": [*record["uses"], call]}

        self._update_task(task_id, change)
        self.notify(task_id)

    def _caller_system_uri(self, did: str) -> str:
        """
        The System URI of a caller's DID (§5.1): as this Construct's Exchange names its
        own systems (``{base}/systems/{id}``), else the URL the did:web DID names.
        """
        try:
            system_id, here = self.resolver.locate(did)
        except ATPError:
            here = False
        if here:
            return f"{self.client.exchange_base_uri()}/systems/{system_id}"
        return system_uri_from_did(did)

    @staticmethod
    def _tool_call(route: Route, args: dict[str, Any], *, mcp: bool) -> tuple[str, dict[str, Any]]:
        """
        The tool called and its arguments. An MCP call (``args`` the MCP binding's
        ``{"name", "arguments"}``) names a tool of the server: the single tool of a
        single-tool server. Over HTTP or A2A, a single-tool server's ``args`` are the
        tool's arguments, and a whole server's are ``{"name", "arguments"}``.
        """
        single = route.single_tool
        if mcp or single is None:
            name, arguments = args.get("name"), args.get("arguments", {})
            if not isinstance(name, str) or not name or not isinstance(arguments, dict):
                raise UnknownToolError(
                    f"a call of the server {route.cmd} names a tool: "
                    '{"name": …, "arguments": {…}}'
                )
            if single is not None and name != single:
                raise UnknownToolError(f"the server {route.cmd} has no tool {name!r}")
            return name, arguments
        return single, args

    async def serve(
        self,
        signed: SignedEnvelopes,
        *,
        received: dict[str, Any],
        args: dict[str, Any] | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
        route: Route | None = None,
        sink: StreamSink | None = None,
        progress_token: Any = None,
    ) -> ServedUse:
        """
        Serve a signed call under a UCAN delegation chain (§8.5 steps 3–4).

        Args:
            signed: The signed request and its delegations, as the transport carried them.
            received: The request as received, as a content part (§5.6).
            args: The request parameters the invocation's ``args`` must equal, or
            body: the transport body its ``args`` binds by digest.
            route: The server whose MCP endpoint was called: ``args`` are then the MCP
                binding's ``{"name", "arguments"}`` and the invocation's ``cmd`` must
                be the server's command (§7.5, MCP binding). ``None`` for the HTTP and
                A2A bindings, whose invocation's ``cmd`` names the server.
            sink: A caller that accepts a stream (§7.8): the server's messages are
                forwarded to it as they arrive, each stored first, and the use is
                committed before this returns the final response.
            progress_token: The caller's MCP progress token, passed to the server.

        Raises:
            SignedRequestError: a check of §7.5 or §9.4 failed.
            ServeError: ``R`` is unknown, closed, or past its deadline; the chain is
                not rooted in a UCAN delegation of ``R``; the command names no server;
                or the server has no such tool.
        """
        verified = await self.verifier.verify(
            signed, args=args, body=body, cmd=route.cmd if route is not None else None
        )
        invocation, chain = verified.invocation, verified.chain
        if not chain:
            raise ServeDeniedError("a call to a Construct's server needs a delegation chain")
        if not same_principal(chain[0].iss, self.did):
            raise ServeDeniedError("the chain is not rooted in this Construct")
        served = route if route is not None else self.route_for(invocation.cmd)
        if served is None:
            raise ServeDeniedError(f"{invocation.cmd} is not served by this Construct")
        tool, arguments = self._tool_call(served, _forward_args(args, body), mcp=route is not None)
        use_id = new_task_id()
        iss = split_did_url(invocation.iss)[0]
        caller = {
            "task_id": use_id,
            "iss": iss,
            "caller_task_id": verified.caller_task_id,
            "used_at": self._clock(),
            "cmd": served.cmd,
            "tool": tool,
        }
        task_id = verified.root_task_id or ""
        self.local_session(task_id, served.cmd)  # a local server: within the limit
        self._admit(task_id, caller, root=chain[0])
        # §5.1: the Task names the caller's Task the signed invocation identifies.
        task_context = build_context(self._caller_system_uri(iss), verified.caller_task_id)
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
        context = ForwardContext(
            self,
            served.cmd,
            tool,
            arguments,
            use_id,
            invocation=invocation,
            body=body,
            content_type=content_type,
            progress_token=progress_token,
            root_task_id=task_id,
        )
        result = await self._use(task_id, served, context, recorded_invocation, task_context, sink)
        await self._hold_for_check(task_id, caller)
        return result

    async def _hold_for_check(self, task_id: str, call: dict[str, Any]) -> None:
        """
        Hold the Proof of the Task recorded for a call until the omission check of its
        caller's Task can have run (spec v0.3 §9.5), when the caller's registered
        retention window ends after the Proof's own: ``R``'s close runs the check, by
        ``R``'s deadline, so until the earlier of that deadline and the end of the
        caller's window, plus ``omission_hold_margin_seconds``. A caller whose
        ``proof_ttl_seconds`` cannot be read holds nothing.
        """
        if not call.get("caller_task_id"):
            return
        end = await self._retention_end(call["iss"], float(call["used_at"]))
        if end is None:
            return
        record = self.task_record(task_id)
        step = end if record is None else min(end, float(record["deadline"]))
        await self._hold(call["task_id"], step + self.settings.omission_hold_margin_seconds, end)

    async def _hold(self, task_id: str, until: float, window_end: float) -> None:
        """
        Keep the Proof of ``task_id``, recorded for a call, until ``until`` (seconds), a
        step of §9.5, when the caller's window (``window_end``) ends after the Proof's
        own end of retention and ``until`` is later than that: in the store and the
        replica (``_keep``). A caller window that ends with the Proof's own needs no
        hold: the finding then due reads the bytes still stored (``_report_omission``).
        """
        data = self.proofs.stored_bytes(task_id)
        if data is not None:
            try:
                own = datetime.fromisoformat(
                    json.loads(data)["storage"]["expires_at"].replace("Z", "+00:00")
                ).timestamp()
            except KeyError, TypeError, ValueError:
                own = 0.0
            if window_end <= own or until <= own:
                return
        await self._keep(task_id, datetime.fromtimestamp(until, tz=UTC))

    def _token(self, token: str, *, lenient: bool) -> tuple[str, dict[str, Any]]:
        """
        The hash and record of a token that is known and unexpired, whose ``R`` is open
        and unexpired, and that the address it arrived on accepts.
        """
        found = self.tokens.lookup(token)
        if found is None:
            raise TokenInvalidError("unknown or expired token")
        digest, record = found
        task = self.task_record(record["task_id"])
        if task is None or task.get("token") != digest:
            raise TokenInvalidError("unknown or expired token")
        if task["state"] != OPEN or self._clock() >= task["deadline"]:
            raise TokenInvalidError(f"Task {record['task_id']} is committed")
        if lenient and not record.get("lenient"):
            raise LenientAddressError(
                "this address serves only tokens issued for it; use the standard address"
            )
        return digest, record

    def _permitted(self, record: dict[str, Any], cmd: str) -> list[list[Any]]:
        """The policies of each of a token's permitted entries that covers ``cmd``, now."""
        now = self._clock()
        return [
            list(p.get("pol") or [])
            for p in record.get("permitted") or []
            if command_covers(str(p.get("cmd")), cmd) and now <= float(p.get("exp", now))
        ]

    async def serve_token(
        self,
        token: str,
        route: Route,
        params: dict[str, Any],
        *,
        received: dict[str, Any],
        lenient: bool = False,
        sink: StreamSink | None = None,
        progress_token: Any = None,
    ) -> ServedUse:
        """
        Serve an MCP ``tools/call`` of ``route`` made with a bearer token (§7.5, token
        access): the token is known and unexpired, its ``R`` open and unexpired, the
        address accepts it (``lenient``: the call arrived on the lenient address), and
        some permitted ``{cmd, pol}`` covers the server's command with a ``pol`` that
        the MCP binding's ``args`` satisfy. The use is recorded and committed as a
        signed call's is; its input records the agent's label and the token's permitted
        ``cmd``/``pol``, never the token.

        Raises:
            TokenInvalidError: an unknown, expired, or invalidated token (HTTP 401).
            LenientAddressError: a token the lenient address refuses (HTTP 403).
            ServeDeniedError: a call outside the permitted cmd/pol (HTTP 403).
            UnknownToolError: the server has no such tool.
        """
        digest, record = self._token(token, lenient=lenient)
        name, arguments = params.get("name"), params.get("arguments")
        if not isinstance(name, str) or not name:
            raise UnknownToolError("tools/call names a tool")
        if arguments is not None and not isinstance(arguments, dict):
            raise UnknownToolError("tools/call arguments must be an object")
        args = mcp_args(name, arguments)
        policies = self._permitted(record, route.cmd)
        try:
            allowed = any(evaluate(pol, args) for pol in policies)
        except PolicyError as e:
            raise ServeDeniedError(f"a permitted policy is malformed: {e}") from e
        if not allowed:
            raise ServeDeniedError(f"the token does not permit this call of {route.cmd}")
        tool, arguments = self._tool_call(route, args, mcp=True)
        use_id = new_task_id()
        use = {
            "task_id": use_id,
            "token": record["label"],
            "used_at": self._clock(),
            "cmd": route.cmd,
            "tool": tool,
        }
        task_id = record["task_id"]
        self.local_session(task_id, route.cmd)  # a local server: within the limit
        self._admit(task_id, use, token=digest)
        # §8.5: R stands for the agent, which has no Task; R lists this Task.
        task_context = build_context(self.system_uri, task_id)
        recorded_invocation = {
            "method": "query",
            "trigger": {"source": "agent", "authenticated": True},
            "input": {
                "label": record["label"],
                "permitted": record["permitted"],
                "parts": [received],
            },
        }
        context = ForwardContext(
            self,
            route.cmd,
            tool,
            arguments,
            use_id,
            progress_token=progress_token,
            root_task_id=task_id,
        )
        return await self._use(task_id, route, context, recorded_invocation, task_context, sink)

    async def _use(
        self,
        task_id: str,
        route: Route,
        context: ForwardContext,
        recorded_invocation: dict[str, Any],
        task_context: dict[str, Any],
        sink: StreamSink | None = None,
    ) -> ServedUse:
        """
        Forward an admitted call and record it as a Task (§8.5 step 4): its context
        ``task_context`` names the caller's Task, its dependencies are only the Task of
        the linked system it forwarded to, if any; commit it. With a ``sink``, the
        call's stream is stored message by message and forwarded (§7.8); the caller
        going away or the stream lease ending interrupts it, and the Task is committed
        with what was received.
        """
        use_id = context.use_task_id
        classification = self.use_classification(route)
        # A call is served only while R is open (§8.5): its stream ends by R's deadline.
        lease_until = self._clock() + self.settings.stream_lease_seconds
        record = self.task_record(task_id)
        if record is not None:
            lease_until = min(lease_until, float(record["deadline"]))
        if sink is not None:
            context.stream = UseStream(
                use_id, sink=sink, store=self.streams, lease_until=lease_until
            )
            self._begin_stream(
                use_id,
                {
                    "kind": "use",
                    "task_id": task_id,
                    "invocation": recorded_invocation,
                    "context": task_context,
                    "cmd": route.cmd,
                },
                lease_until,
            )
            sink.started.set()
            forwarded = await self._until_interrupted(
                self._forward(route, context), sink, lease_until
            )
        else:
            forwarded = await self._forward(route, context)
        dependencies = list(forwarded.dependencies)
        outcome = context.recorder.outcome(
            build_outcome(forwarded.response, status=forwarded.status, error=forwarded.error)
        )
        if forwarded.process is not None:
            outcome = {**outcome, "process": forwarded.process}
        if forwarded.received:
            outcome = {**outcome, "received": list(forwarded.received)}
        proof = self._build(
            use_id,
            recorded_invocation,
            outcome,
            dependencies,
            classification,
            context=task_context,
        )
        try:
            committed = await self._store_and_commit(proof)
        except ProofNotReplicatedError:
            # Not committed: nothing is returned. The stored stream is closed; the
            # put and the commit are retried from the stored Proof.
            if sink is not None:
                self._finish_stream(use_id)
            raise
        self.notify(task_id)
        meta: dict[str, Any] = {
            "responder_system_uri": self.system_uri,
            "responder_task_id": use_id,
        }
        if not committed:
            meta["commit_pending"] = True
        if sink is not None:
            meta["stream"] = context.recorder.meta()
            self._finish_stream(use_id)
        return ServedUse(use_id, proof.outcome, meta)

    async def _forward(self, route: Route, context: ForwardContext) -> Forwarded:
        """Forward a call; a failure is the error outcome of the call's Task."""
        try:
            return await route.forward.forward(context)
        except (httpx.HTTPError, ATPError, KeyError, ValueError) as e:
            reason = transport_security_error(e) or e
            logger.warning(
                f"Forwarding {context.tool} of {route.cmd} for {context.use_task_id} "
                f"failed: {reason}"
            )
            # A stream that broke off is recorded with every message received (§7.8).
            broken = isinstance(e, StreamInterruptedError) or context.recorder.received_any
            code = STREAM_INTERRUPTED if broken else "forward_failed"
            return Forwarded(None, "error", {"code": code, "message": str(reason)})

    async def _until_interrupted(
        self, work: Any, sink: StreamSink, lease_until: float
    ) -> Forwarded:
        """
        Run ``work`` (a forward) until it returns, the caller goes away
        (``sink.aborted``), or the stream's lease ends; then it is cancelled and the
        stream is interrupted.
        """
        task = asyncio.ensure_future(work)
        aborted = asyncio.ensure_future(sink.aborted.wait())
        timeout = max(0.0, lease_until - self._clock())
        try:
            await asyncio.wait({task, aborted}, timeout=timeout, return_when=FIRST_COMPLETED)
        finally:
            aborted.cancel()
        if task.done():
            result: Forwarded = task.result()
            return result
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        reason = (
            sink.abort_reason
            if sink.aborted.is_set()
            else "the stream reached the Construct's time limit"
        )
        return Forwarded(None, "error", {"code": STREAM_INTERRUPTED, "message": reason})

    def _begin_stream(self, task_id: str, header: dict[str, Any], lease_until: float) -> None:
        """Open a stored stream; a recovery is scheduled for when its lease ends."""
        self.streams.begin(task_id, header, lease_until)
        if self.scheduler is not None:
            self.scheduler.schedule(
                f"stream-{task_id}",
                datetime.fromtimestamp(lease_until + 1, tz=UTC),
                {EVENT: "stream", "task_id": task_id},
            )

    def _finish_stream(self, task_id: str) -> None:
        try:
            self.streams.finish(task_id)
            if self.scheduler is not None:
                self.scheduler.cancel(f"stream-{task_id}")
        except Exception as e:  # the stream's Task is committed; recovery finds it so
            logger.warning(f"Closing the stored stream of {task_id} failed: {e}")

    async def recover_streams(self, *, orphaned: bool = False) -> list[str]:
        """
        Commit the Tasks whose streams a Construct that stopped left open (§7.8,
        broken streams): each whose lease has ended is committed with
        ``stream_interrupted`` and its stored entries (a call's Task with the context
        it was given; ``R`` closed with the agent's answer as far as it was received).
        A stream whose lease has not ended may still be running; with a scheduler its
        recovery is scheduled. ``orphaned``: this process alone serves the Construct's
        state (a local host at startup), so every stream still open was left by a
        process that stopped, and is committed now. Returns the Tasks committed.
        """
        recovered = []
        now = self._clock()
        for task_id, lease_until in self.streams.open().items():
            if lease_until < now or orphaned:
                if await self.recover_stream(task_id):
                    recovered.append(task_id)
            elif self.scheduler is not None:
                self.scheduler.schedule(
                    f"stream-{task_id}",
                    datetime.fromtimestamp(lease_until + 1, tz=UTC),
                    {EVENT: "stream", "task_id": task_id},
                )
        return recovered

    async def recover_stream(self, task_id: str) -> bool:
        """Commit one stored stream's Task as interrupted (see ``recover_streams``)."""
        if task_id not in self.streams.open():
            return False
        header = self.streams.header(task_id)
        if header is None:
            self.streams.finish(task_id)
            return False
        stream = UseStream.restored(task_id, self.streams.entries(task_id))
        error = {
            "code": STREAM_INTERRUPTED,
            "message": "the Construct stopped during the stream",
        }
        if header.get("kind") == "task":
            record = self.task_record(task_id)
            if record is not None and record["state"] == OPEN:
                try:
                    await self.close_task(task_id, None, error=error, stream=stream)
                except ProofNotReplicatedError as e:  # retried in the background
                    logger.warning(str(e))
            self._finish_stream(task_id)
            return True
        if not self.is_committed(task_id):
            if await self.proofs.get(task_id) is not None:
                await self.retry_commit(task_id)
            else:
                # What it forwarded to answered nothing whole: no dependency (§8.5).
                route = next((r for r in self.routes if r.cmd == header.get("cmd")), None)
                proof = self._build(
                    task_id,
                    header["invocation"],
                    stream.outcome(build_outcome(None, status="error", error=error)),
                    [],
                    self.use_classification(route),
                    context=header.get("context") or {},
                )
                try:
                    await self._store_and_commit(proof)
                except ProofNotReplicatedError as e:
                    logger.warning(str(e))
        self._finish_stream(task_id)
        return True

    # -- listings ----------------------------------------------------------

    async def tools(
        self,
        route: Route,
        *,
        proofs: Iterable[Delegation | bytes | str] = (),
        token: str | None = None,
        lenient: bool = False,
    ) -> list[dict[str, Any]]:
        """
        The tools of ``route`` its caller may use (§7.5, capability listings; MCP
        ``tools/list`` on the server's endpoint), as MCP ``Tool`` objects with the
        backend's exact name, description, and ``inputSchema``.

        With ``proofs`` (the listing's proofs binding: one or more chains, each root
        first, a chain starting at each delegation whose ``iss`` is its ``sub``), each
        chain is verified as on receipt (§9.4, every step but the policy step) for the
        holder its last delegation names — the same holder for every chain — and ``R``
        must be open and unexpired and must have issued its root; a chain that fails,
        or whose command does not cover the server's, is disregarded. With ``token``,
        its permitted ``{cmd, pol}`` that cover the server's command take the chains'
        place (an invalid token raises ``TokenInvalidError``; one the lenient address
        refuses, ``LenientAddressError``).

        Each remaining chain's policies (or entry's) are evaluated against each tool
        with only ``.name`` known (``atp.core.policy.evaluate_name``): a tool is listed
        when, for some chain, no policy is false for its name. A listing carries no
        invocation, is not a use, and is not recorded.
        """
        alternatives: list[list[list[Any]]] = []
        task_id: str | None = None  # the caller's Task R (a local server runs per Task)
        if token is not None:
            _, record = self._token(token, lenient=lenient)
            alternatives = [[pol] for pol in self._permitted(record, route.cmd)]
            task_id = record["task_id"]
        else:
            for chain in await self._permitting_chains(proofs):
                if command_covers(chain[-1].cmd, route.cmd):
                    alternatives.append([list(d.pol) for d in chain])
                    task_id = task_id or chain[0].atp_meta.get("root_task_id")
        if not alternatives:
            return []
        listed = []
        for tool in await self._route_tools(route, task_id):
            name = tool["name"]
            try:
                if any(
                    all(evaluate_name(pol, name) is not False for pol in policies)
                    for policies in alternatives
                ):
                    listed.append(tool)
            except PolicyError as e:
                logger.info(f"A malformed policy lists nothing: {e}")
        return listed

    async def _permitting_chains(
        self, proofs: Iterable[Delegation | bytes | str]
    ) -> list[list[Delegation]]:
        """The chains of a listing's proofs that verify for their (one) holder."""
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
        return [
            chain
            for chain in chains
            if holder is not None
            and same_principal(chain[-1].aud, holder)
            and await self._chain_permits(chain, holder)
        ]

    async def _route_tools(self, route: Route, task_id: str | None = None) -> list[dict[str, Any]]:
        """
        The server's tools, kept for ``Settings.listing_ttl_seconds``: a whole
        server's as its backend lists them (none when the listing fails: one backend
        that cannot be listed does not keep the others from being listed); a single
        tool as its backend lists it, else named and described by the route. A local
        server's are listed by the process of the caller's Task ``task_id`` (started
        if need be) and kept for that Task.
        """
        single = route.single_tool
        list_tools = getattr(route.forward, "list_tools", None)
        key: Any = ("tools", id(route))
        if isinstance(route.forward, StdioServer):
            if task_id is None:
                return []
            server, task, key = route.forward, task_id, ("tools", id(route), task_id)

            async def list_tools(construct: Construct) -> list[dict[str, Any]]:
                return await server.list_tools_in(construct, task, route.cmd)

        listed: list[dict[str, Any]] = []
        if list_tools is not None:

            async def load() -> list[dict[str, Any]]:
                found = [_tool(t) for t in await list_tools(self)]
                return [t for t in found if t is not None]

            try:
                listed = await self.cached(key, load)
            except Exception as e:  # a listing never fails the others
                logger.warning(f"Listing the tools of {route.cmd} failed: {e}")
                listed = []
        if single is None:
            return listed
        for tool in listed:
            if tool["name"] == single:
                return [tool]
        return [
            {
                "name": single,
                "description": route.description or f"The server {route.cmd} (ATP Construct)",
                "inputSchema": {"type": "object"},
            }
        ]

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
        stream: UseStream | None = None,
    ) -> ClosedTask:
        """
        Close ``R`` on the agent's answer (§8.5 step 6), or with ``error`` when the
        agent failed or never returned: no call is served afterward (a token issued for
        ``R`` is invalid from now on); for an ATP agent, the answer is verified against
        its commit, its context included (§8.2 step 4), the omission check runs
        (§9.5), and the challenge coin is drawn; an answer whose commit cannot be read
        within ``Settings.agent_commit_seconds`` is listed with Integrity
        ``compromised`` and reported (§8.2). ``R``'s outcome records the answer as
        received; ``R`` is committed after the Tasks of its calls, with dependencies
        ``[R_prev?, A]``. For an agent with token access there is no agent Task: ``R``
        lists ``[R_prev?, U_1, …]``, every Task recorded for its calls.

        ``stream`` holds the messages of an answer the agent streamed (§7.8), recorded
        in ``R``'s ``outcome.stream`` (after a restart, the stored ones); an ATP
        agent's stream is checked against its committed record, and a mismatch marks
        its dependency entry ``compromised``, is reported with a signed assessment, and
        is told to the principal (``ClosedTask.stream_mismatch``).

        The local server processes of ``R`` are ended before ``R`` is committed
        (``atp.construct.stdio``).

        Raises:
            ProofNotReplicatedError: with a replica, ``R``'s Proof could not be
                stored there, so ``R`` is closed but not committed; the ``put`` and
                the commit are retried in the background, and ``close_task`` may be
                called again (it then only replicates and commits the stored Proof).
        """
        try:
            resumed = await self._resume_close(task_id)
            if resumed is not None:
                return resumed
            return await self._close_task(task_id, response, error=error, stream=stream)
        finally:
            await self._end_local_servers(task_id)

    async def _end_local_servers(self, task_id: str) -> None:
        """End the local server processes of a Task that closed (idempotent)."""
        for key in [k for k in self._cache if isinstance(k, tuple) and k[-1] == task_id]:
            self._cache.pop(key, None)
        await self.local_servers.close_task(task_id)

    async def _resume_close(self, task_id: str) -> ClosedTask | None:
        """
        For an ``R`` that is closed and whose Proof is stored but was not replicated
        (so not committed): replicate and commit it. ``None`` for any other Task.
        """
        record = self.task_record(task_id)
        if self.replica is None or record is None or record["state"] != CLOSED:
            return None
        if self.is_committed(task_id) or self._is_replicated(task_id):
            return None
        proof = await self.proofs.get(task_id)
        if proof is None:
            return None
        committed = await self._store_and_commit(proof, stored=True)
        agent = next(
            (d for d in proof.dependencies if not _same_system(d.system_uri, self.system_uri)),
            None,
        )
        return ClosedTask(
            task_id,
            agent.task_id if agent is not None else None,
            list(proof.dependencies),
            proof.outcome,
            OmissionReport(),
            False,
            not committed,
            calls=[u["task_id"] for u in record.get("uses") or []],
            response=(proof.outcome.get("result") or {}).get("response"),
            continues=record.get("continues"),
        )

    async def _close_task(
        self,
        task_id: str,
        response: Any,
        *,
        error: dict[str, str] | None = None,
        stream: UseStream | None = None,
    ) -> ClosedTask:
        closed_at = self._clock()
        if stream is None and task_id in self.streams.open():
            stream = UseStream.restored(task_id, self.streams.entries(task_id))
        mismatch: str | None = None

        def change(record: dict[str, Any]) -> dict[str, Any]:
            if record["state"] != OPEN:
                raise ServeDeniedError(f"Task {task_id} is already closed")
            return {**record, "state": CLOSED, "closed_at": closed_at}

        _, record = self._update_task(task_id, change)
        self.notify(task_id)
        if self.scheduler is not None:
            self.scheduler.cancel(f"deadline-{task_id}")
        agent = AgentTarget(**record["agent"])

        agent_dependency: Dependency | None = None
        uncommitted = False
        if response is not None and error is None and agent.did is not None:
            received_at = self._clock()
            context = response_context(response)
            if context is None:
                error = {"code": "no_response_context", "message": "the agent named no Task"}
            else:
                verified, message, agent_dependency = await self.client.verify_response_context(
                    context, caller_task_id=task_id, caller_system_uri=self.system_uri
                )
                meta = context["atp_metadata"]
                if agent_dependency is None and isinstance(meta.get("responder_task_id"), str):
                    # The commit cannot be read: read again for a bounded time (§8.2, "An
                    # answer whose commit cannot be read").
                    logger.warning(f"Task {task_id}: agent outcome not checked yet: {message}")
                    agent_dependency = Dependency(
                        system_uri=meta.get("responder_system_uri"),
                        task_id=meta["responder_task_id"],
                    )
                    commit = await self.read_agent_commit(
                        agent_dependency.system_uri or "",
                        agent_dependency.task_id,
                        until=received_at + self.settings.agent_commit_seconds,
                    )
                    if commit is not None:
                        verified, message = verify_outcome(
                            context.get("outcome"), commit.proof_sketch
                        )
                        if verified:
                            verified, message = check_answer_context(
                                commit.proof_sketch,
                                caller_system_uri=self.system_uri,
                                caller_task_id=task_id,
                            )
                        _set_integrity(
                            agent_dependency,
                            IntegrityAssessment.VERIFIED
                            if verified
                            else IntegrityAssessment.COMPROMISED,
                        )
                    else:
                        # R records the answer as received (its outcome, below), lists
                        # A with Integrity compromised, and reports it (§8.2).
                        uncommitted, verified = True, True
                        logger.warning(
                            f"Task {task_id}: the agent answered without committing "
                            f"{agent_dependency.task_id}"
                        )
                        _set_integrity(agent_dependency, IntegrityAssessment.COMPROMISED)
                        if same_principal(
                            did_from_system_uri(agent_dependency.system_uri or ""), agent.did
                        ):
                            await self.report_compromised(
                                agent.did,
                                agent_dependency.task_id,
                                task_id,
                                ANSWERED_WITHOUT_COMMIT,
                                evidence=context.get("outcome"),
                            )
                if agent_dependency is not None and not same_principal(
                    did_from_system_uri(agent_dependency.system_uri or ""), agent.did
                ):
                    logger.warning(f"Task {task_id}: the response names another system")
                    _set_integrity(agent_dependency, IntegrityAssessment.COMPROMISED)
                elif not verified:
                    logger.warning(f"Task {task_id}: agent outcome not verified: {message}")
                checked = (stream or UseStream(task_id)).check_upstream(context, agent.transport)
                if agent_dependency is not None and not checked.verified:
                    mismatch = checked.reason
                    logger.warning(f"Task {task_id}: the agent's stream: {mismatch}")
                    _set_integrity(agent_dependency, IntegrityAssessment.COMPROMISED)
                    await self.report_compromised(
                        agent.did,
                        agent_dependency.task_id,
                        task_id,
                        "a stream that does not match",
                    )

        omissions = await self.check_omissions(task_id, record["uses"])
        if agent_dependency is not None and agent_dependency.task_id in omissions.omitted:
            _set_integrity(agent_dependency, IntegrityAssessment.COMPROMISED)

        challenged = False
        if (
            agent_dependency is not None
            and agent.did is not None
            and not uncommitted
            and self._rng.random() < self.settings.challenge_probability
        ):
            challenged = await self._challenge(agent.did, agent_dependency, task_id)

        # Each Task is committed before any Task that lists it (§8.5): R waits, bounded,
        # for the Tasks of its calls; a commit still held is retried until accepted, and
        # R's own commit with it (the Exchange refuses a dependency on an uncommitted Task).
        # A call whose stream outlived its lease (its process stopped) is committed as
        # interrupted first, from what was stored.
        # A call whose commit is held (hold and release, §8.5) is tried again now, so that
        # R commits after it rather than be refused for naming an uncommitted Task.
        open_streams = self.streams.open()
        for use in record["uses"]:
            use_id = use["task_id"]
            if self.is_committed(use_id):
                continue
            if use_id in open_streams and open_streams[use_id] <= self._clock():
                await self.recover_stream(use_id)
            elif (self.commit_state(use_id) or {}).get("state") == PENDING:
                await self.retry_commit(use_id)
        await self._await_uses_committed(record["uses"])
        await self._end_local_servers(task_id)
        dependencies: list[Dependency] = []
        if record.get("continues"):
            dependencies.append(Dependency(system_uri=self.system_uri, task_id=record["continues"]))
        if agent_dependency is not None:
            dependencies.append(agent_dependency)
        if agent.token is not None:
            # §8.5: R stands for an agent with token access and lists every Task
            # recorded for its calls.
            dependencies.extend(
                Dependency(system_uri=self.system_uri, task_id=u["task_id"]) for u in record["uses"]
            )
        if error is None:
            outcome = build_outcome(response)
        else:
            outcome = build_outcome(response, status="error", error=error)
        if stream is not None:
            outcome = stream.outcome(outcome)
        classification = (
            Capability.model_validate(record["classification"])
            if record.get("classification")
            else None
        )
        proof = self._build(task_id, record["invocation"], outcome, dependencies, classification)
        try:
            committed = await self._store_and_commit(proof)
        finally:
            if task_id in self.streams.open():
                self._finish_stream(task_id)
        self.notify(task_id)
        return ClosedTask(
            task_id,
            agent_dependency.task_id if agent_dependency is not None else None,
            dependencies,
            proof.outcome,
            omissions,
            challenged,
            not committed,
            stream.meta() if stream is not None else None,
            mismatch,
            uncommitted,
            calls=[u["task_id"] for u in record["uses"]],
            response=response,
            continues=record.get("continues"),
            integrity=_integrity_of(agent_dependency),
        )

    async def read_agent_commit(self, system_uri: str, task_id: str, *, until: float) -> Any:
        """
        The commit of an agent's Task, read again with backoff while it cannot be read,
        until the clock reaches ``until`` (§8.5, "An agent Task that is not committed");
        ``None`` when it still cannot be read then, or cannot be read from here.
        """
        try:
            did = did_from_system_uri(system_uri)
        except ValueError:
            return None
        delay = self.settings.retry_initial
        while True:
            try:
                commit = await self._caller_commit(did, task_id)
            except _UnverifiableError as e:
                logger.warning(f"The commit of {task_id} cannot be read: {e}")
                return None
            except ATPError as e:
                logger.warning(f"Reading the commit of {task_id} failed: {e}")
                commit = None
            if commit is not None:
                return commit
            now = self._clock()
            if now >= until:
                return None
            await asyncio.sleep(min(delay, until - now))
            delay = min(delay * 2, self.settings.retry_max)

    async def _caller_commit(self, iss: str, caller_task_id: str) -> Commit | None:
        """
        The commit of a caller's Task, read through this Construct's Exchange with its
        API key. ``None`` when not committed (yet).

        Raises:
            _UnverifiableError: the caller is a system of another Exchange (recognized
                or not): this Construct holds no credential for it and reads only its
                own Exchange (reads between Exchanges belong to spec §16), so nothing
                is read there.
            ATPError: the Exchange could not be reached.
        """
        try:
            system_id, here = self.resolver.locate(iss)
        except ATPError as e:
            raise _UnverifiableError(str(e)) from e
        if not here:
            raise _UnverifiableError(
                f"{iss} is a system of another Exchange, for which this Construct holds no "
                "credential; reads between Exchanges belong to spec v0.3 §16"
            )
        try:
            return await self.client.get_commit_by_system_and_task(system_id, caller_task_id)
        except ATPNotFoundError:
            return None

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
        name: str | None = None,
    ) -> OmissionReport:
        """
        The omission check (§9.5), which a Construct runs for every call it serves under
        a UCAN delegation: for each caller Task a call within ``R`` names (the
        ``invoked_by`` of the Task recorded for the call), once it is committed, check
        that its dependencies list every Task recorded for the calls it made. A caller
        Task with no commit by the end of the caller's registered retention window
        (``proof_ttl_seconds`` after the call) counts as omitting them. A missing
        listing is a finding backed by the signed request: it is reported as Integrity
        ``compromised`` through the Assessment API, by the Task recorded for the call,
        with ``evidence_hash`` the hash of that Task's Proof, which records the signed
        request (§5.1). Calls made with a token name no caller Task and are not
        checked (``R`` lists them itself). Caller Tasks not yet committed are checked
        again by the scheduler, at doubling intervals up to that end.

        Callers registered at another Exchange cannot be checked: this Construct holds
        no credential for that Exchange and reads only its own (spec v0.3 §16), so the check is not
        possible and is logged as a warning. ``name`` names the scheduled recheck
        (default ``omission-<task_id>``).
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
                logger.warning(f"Omission check of {caller_task_id} of {iss} not possible: {e}")
                continue
            except ATPError as e:
                logger.warning(f"Omission check of {caller_task_id} deferred: {e}")
                commit, unreachable = None, True
            else:
                unreachable = False
            if commit is None:
                used_at = min(float(u.get("used_at", now)) for u in caller_uses)
                end = await self._retention_end(iss, used_at)
                margin = self.settings.omission_hold_margin_seconds
                # The last read of an unreadable window: before the Proofs' own end.
                last = used_at + self._ttl() - margin
                if end is None and not unreachable:
                    # The caller's window cannot be read (§9.5): never counted. Read
                    # again until the Proofs' own window is about to end; then the
                    # check ends without a finding, and nothing is held.
                    if now >= last:
                        logger.warning(
                            f"Omission check of {caller_task_id} of {iss}: its retention "
                            "window cannot be read and the Proofs that would back a finding "
                            "reach the end of their own; the check ends without a finding (§9.5)"
                        )
                        report.unreadable.append(caller_task_id)
                        continue
                if not unreachable and end is not None and now >= end:
                    missing = use_ids  # uncommitted by the end of retention (§9.5)
                else:
                    report.pending.append(caller_task_id)
                    due = now + self.settings.omission_recheck_seconds * 2**attempt
                    if end is not None:
                        due = min(due, max(end, now))
                        # Held until that next run has completed (§9.5).
                        for use_id in use_ids:
                            await self._hold(use_id, due + margin, end)
                    else:
                        due = min(due, max(last, now))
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
                logger.warning(f"Task {caller_task_id} of {iss} omits {missing} (§9.5)")
                await self._report_omission(iss, caller_task_id, missing[0])
        if next_check is not None and self.scheduler is not None:
            name = name or f"omission-{task_id}"
            self.scheduler.schedule(
                name,
                datetime.fromtimestamp(next_check, tz=UTC),
                {
                    EVENT: "omission",
                    "task_id": task_id,
                    "attempt": attempt + 1,
                    "pending": report.pending,
                    "name": name,
                },
            )
        return report

    async def _report_omission(self, iss: str, caller_task_id: str, call_task_id: str) -> None:
        """
        A finding of §9.5, by the Task recorded for the call, with its Proof (which
        holds the signed request) as evidence. Without that Proof there is no
        evidence, and no finding is filed.
        """
        try:
            evidence = await self.proofs.get_record(call_task_id)
        except ATPProofExpiredError:
            # Due when the window ends, the finding may run a moment after the Proof's
            # own retention ended: its bytes are still stored (the store's lifecycle
            # removes them later), and the finding restarts its retention (§5.1).
            data = self.proofs.stored_bytes(call_task_id)
            evidence = json.loads(data) if data is not None else None
        if evidence is None:
            logger.warning(
                f"Omission by {caller_task_id}: the Proof of {call_task_id} is not stored; "
                "without the signed request as evidence, no finding is filed (§9.5)"
            )
            return
        await self.report_compromised(
            iss, caller_task_id, call_task_id, "an omission", evidence=evidence
        )

    async def report_compromised(
        self,
        iss: str,
        assessed_task_id: str,
        task_id: str,
        what: str = "an omission",
        *,
        evidence: Any = None,
    ) -> None:
        """
        Submit a signed assessment, Integrity ``compromised``, of the Task
        ``assessed_task_id`` of ``iss`` (§9.3), by the Construct's Task ``task_id``:
        for an omission (§9.5, by the Task recorded for the call, ``evidence`` its
        Proof), an answer without a commit (§8.2, ``evidence`` the answer as received),
        or a stream that does not match its record (§7.8). ``evidence``, when given, is
        sent as ``evidence_hash``, and the Proof of ``task_id`` is then kept at least
        ``proof_ttl_seconds`` from the assessment's ``recorded_at`` (§5.1,
        ``retain_evidence``).
        """
        caller_task_id = assessed_task_id
        try:
            system_id, here = self.resolver.locate(iss)
        except ATPError:
            return
        if not here:
            logger.warning(
                f"Finding ({what}) on {caller_task_id} of {iss}: the Assessment API of its "
                "Exchange is not reachable with this Construct's API key; not reported"
            )
            return
        recorded_at: datetime | None = None
        try:
            record = await self.client.report_assessment(
                assessed_system_id=system_id,
                assessed_task_id=caller_task_id,
                dimension=AssessmentDimension.INTEGRITY,
                assessment=IntegrityAssessment.COMPROMISED,
                assessed_at=self._now(),
                assessor_task_id=task_id,
                evidence=evidence,
            )
            # None: a duplicate (409), recorded before; counted from the response.
            recorded_at = record.recorded_at if record is not None else None
            recorded_at = recorded_at or self._now()
        except ATPNetworkError as e:
            # The Exchange may have recorded it: keep the evidence as if it had.
            logger.error(f"Reporting {what} by {caller_task_id} failed: {e}")
            recorded_at = self._now()
        except ATPError as e:
            logger.error(f"Reporting {what} by {caller_task_id} failed: {e}")
        if evidence is not None and recorded_at is not None:
            await self.retain_evidence(task_id, recorded_at)

    async def retain_evidence(self, task_id: str, recorded_at: datetime) -> datetime:
        """
        Keep the Proof of the Construct's Task ``task_id``, cited as evidence by an
        assessment the Exchange recorded at ``recorded_at``, at least
        ``proof_ttl_seconds`` from then (spec v0.3 §5.1): in the Construct's store,
        and in its replica (a Proof replicated later is asked for when its ``put``
        succeeds, ``_replicate_once``). The Proof is not rewritten. Returns the
        end of retention asked for.
        """
        recorded_at = recorded_at if recorded_at.tzinfo else recorded_at.replace(tzinfo=UTC)
        until = datetime.fromtimestamp(recorded_at.timestamp() + self._ttl(), tz=UTC)
        await self._keep(task_id, until)
        return until

    async def _keep(self, task_id: str, until: datetime) -> None:
        """Keep the Proof of ``task_id`` at least until ``until``, in the store and the
        replica, unchanged (an earlier end changes nothing)."""
        try:
            await self.proofs.retain(task_id, until)
        except ATPStorageError as e:
            logger.error(f"Keeping the Proof of {task_id} until {until.isoformat()} failed: {e}")
        if self.replica is not None and self.proofs.stored_bytes(task_id) is not None:
            # Stored, so replicated or being replicated (store, then commit); a Proof
            # not replicated yet is asked for when its put succeeds (``_replicate_once``).
            await self._replica_retain(task_id, until.timestamp(), attempt=0)

    async def _replica_retain(self, task_id: str, until: float, *, attempt: int) -> bool:
        """Ask the replica to keep the Proof of ``task_id`` until ``until``; on a failure
        that may pass, ask again later (event ``retain``)."""
        retain = getattr(self.replica, "retain", None)
        if retain is None:
            if self.replica is not None:
                logger.error(
                    f"The replica cannot keep the Proof of {task_id} longer (no retain): "
                    "it must be kept until "
                    f"{datetime.fromtimestamp(until, tz=UTC).isoformat()} (spec §5.1)"
                )
            return False
        try:
            await retain(task_id, datetime.fromtimestamp(until, tz=UTC))
            return True
        except ReplicaError as e:
            error: Exception = e
            retryable = e.retryable
        except Exception as e:  # a replica's own failure may pass
            error, retryable = e, True
        logger.warning(f"The replica did not keep the Proof of {task_id} longer: {error}")
        if retryable:
            delay = min(self.settings.retry_initial * 2**attempt, self.settings.retry_max)
            event = {EVENT: "retain", "task_id": task_id, "until": until, "attempt": attempt + 1}
            if self.scheduler is not None:
                self.scheduler.schedule(
                    f"retain-{task_id}",
                    datetime.fromtimestamp(self._clock() + delay, tz=UTC),
                    event,
                )
            else:
                self._spawn(self._retain_after(task_id, until, attempt + 1, delay))
        return False

    async def _retain_after(self, task_id: str, until: float, attempt: int, delay: float) -> None:
        await asyncio.sleep(delay)
        await self._replica_retain(task_id, until, attempt=attempt)

    async def _challenge(self, agent_did: str, dependency: Dependency, task_id: str) -> bool:
        """
        Challenge the agent's Task (§8.3); a failed check marks it compromised.

        One attempt, so that the principal's answer never waits on the period of
        retries (§12.2): a Proof, or a ``-32001``/``-32002`` inside the window, is
        decisive and recorded in ``R``'s dependency entry. No answer establishes
        nothing: the entry stays as the commit's verification left it, and the
        Challenge continues in the background (``_continue_challenge``), journaled
        with the scheduler's events; silence that persists over the whole period
        inside the window is then reported as a signed assessment (``R`` is
        committed by then).
        """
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
                wait=False,
                clock=self._clock,
            )
        except ATPChallengeError as e:
            if e.unproducible:
                _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
            logger.warning(f"Challenge of {dependency.task_id} failed: {e}")
            return True
        except ATPNetworkError as e:
            logger.warning(f"Challenge of {dependency.task_id}: {e}")
            if e.silence is not None and not e.silence.established:
                self._continue_challenge(
                    {
                        EVENT: "challenge",
                        "task_id": task_id,
                        "agent_did": agent_did,
                        "agent_task_id": dependency.task_id,
                        "silence": e.silence.to_json(),
                    }
                )
            return False
        except ATPError as e:
            logger.warning(f"Challenge of {dependency.task_id} failed: {e}")
            return False
        if not verified:
            logger.warning(f"Challenge of {dependency.task_id}: {message}")
            _set_integrity(dependency, IntegrityAssessment.COMPROMISED)
        return True

    def _continue_challenge(self, event: dict[str, Any]) -> None:
        """
        Make the next attempt of a Challenge that got no answer when it is due (event
        ``challenge``, §12.2). With a scheduler the event carries the record of the
        attempts, so a restart resumes the period where it stood; without one it runs
        in this process.
        """
        silence = Silence.from_json(event["silence"])
        due = silence.next_at()
        if due is None:
            return
        if self.scheduler is not None:
            self.scheduler.schedule(
                f"challenge-{event['agent_task_id']}",
                datetime.fromtimestamp(due, tz=UTC),
                event,
            )
        else:
            self._spawn(self._challenge_after(event, max(0.0, due - self._clock())))

    async def _challenge_after(self, event: dict[str, Any], delay: float) -> None:
        await asyncio.sleep(delay)
        await self.continue_challenge(event)

    async def continue_challenge(self, event: dict[str, Any]) -> dict[str, Any]:
        """
        The next attempt of a Challenge of the agent's Task ``agent_task_id`` made
        within ``R`` (``task_id``) that got no answer (§12.2), from the record of its
        attempts (``silence``). An answer decides it at once: a Proof is verified and
        its assessment reported by the client; a ``-32001``/``-32002`` inside the
        window is reported as Integrity ``compromised``; any other code leaves it
        undetermined. No answer schedules the next attempt until the silence is
        established; silence over the whole period, every attempt inside the
        retention window, is reported as Integrity ``compromised``, with the times of
        the attempts logged as the Construct's evidence (no ``evidence_hash``: no
        Proof was produced).
        """
        task_id = str(event["task_id"])
        agent_did = str(event["agent_did"])
        agent_task_id = str(event["agent_task_id"])
        try:
            system = await self.resolver.system(agent_did)
            system_id = self.resolver.system_id(agent_did)
        except ATPError as e:
            logger.warning(f"Cannot challenge {agent_did}: {e}")
            return {"challenge": "undetermined"}
        if not system.url:
            return {"challenge": "undetermined"}
        try:
            _, verified, _ = await self.client.challenge(
                system.url,
                agent_task_id,
                assessor_task_id=task_id,
                target_system_id=system_id,
                target_did=agent_did,
                silence=Silence.from_json(event["silence"]),
                wait=False,
                clock=self._clock,
            )
        except ATPChallengeError as e:
            logger.warning(f"Challenge of {agent_task_id} failed: {e}")
            if e.unproducible:
                await self.report_compromised(
                    agent_did, agent_task_id, task_id, "a Proof it cannot produce"
                )
            return {"challenge": "answered", "code": e.code, "unproducible": e.unproducible}
        except ATPNetworkError as e:
            silence = e.silence
            if silence is not None and not silence.established:
                self._continue_challenge({**event, "silence": silence.to_json()})
                return {"challenge": "pending", "attempts": len(silence.attempts)}
            attempts = silence.attempts if silence is not None else []
            if e.unproducible and silence is not None:
                logger.warning(f"Challenge of {agent_task_id}: {silence.describe()}")
                await self.report_compromised(
                    agent_did,
                    agent_task_id,
                    task_id,
                    "no answer to any Challenge over the period",
                )
            return {"challenge": "silent", "unproducible": e.unproducible, "attempts": attempts}
        except ATPError as e:
            logger.warning(f"Challenge of {agent_task_id} failed: {e}")
            return {"challenge": "undetermined"}
        return {"challenge": "answered", "verified": verified}

    async def _await_uses_committed(self, uses: list[dict[str, Any]]) -> None:
        """Wait, bounded, until every Task recorded for a call within ``R`` is committed."""
        until = self._clock() + self.settings.hold_seconds
        while True:
            waiting = [u["task_id"] for u in uses if not self.is_committed(u["task_id"])]
            if not waiting:
                return
            if self._clock() >= until:
                logger.warning(f"Committing before the calls' Tasks {waiting} (still pending)")
                return
            await asyncio.sleep(self.settings.retry_initial)

    # -- proofs and commits ---------------------------------------------

    def _build(
        self,
        task_id: str,
        invocation: dict[str, Any],
        outcome: dict[str, Any],
        dependencies: list[Dependency],
        classification: Capability | None = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> Proof:
        """
        A Proof of the Construct: of a call's Task with ``classification``
        (``use_classification``) and ``context`` naming its caller's Task, of its own
        Task ``R`` with ``None`` (``Settings.classification``, else ``unclassified``)
        and the empty context: nothing ATP can name invoked it (§5.1).
        """
        return build_proof(
            context=context or {},
            system_uri=self.system_uri,
            task_id=task_id,
            invocation=invocation,
            outcome=outcome,
            ttl_seconds=self._ttl(),
            system_type="construct",
            classification=classification or self.settings.classification,
            dependencies=dependencies,
            timestamp=self._now(),
        )

    def use_classification(self, route: Route | None = None) -> Capability:
        """
        The classification of a use of ``route`` (spec §6.2): the route's own, else
        ``Settings.use_classification``, else ``Settings.classification``, else
        ``tool-use`` under ontology v0.3.0. A use is never ``unclassified`` by default.
        """
        if route is not None and route.classification is not None:
            return route.classification
        return (
            self.settings.use_classification
            or self.settings.classification
            or TOOL_USE_CLASSIFICATION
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
            except ConditionFailedError:
                continue
            if value.get("state") == COMMITTED:
                self.notify(task_id)  # a Task committed late (a listener waits for it)
            return

    def _is_replicated(self, task_id: str) -> bool:
        return self.kv.get(REPLICATED_PREFIX + task_id) is not None

    async def _replicate_once(self, task_id: str) -> None:
        """
        Store the stored Proof of ``task_id`` in the replica, exactly as stored,
        unless it is there already (or there is no replica).

        Raises:
            ReplicaError: it is not in the replica.
        """
        if self.replica is None or self._is_replicated(task_id):
            return
        data = self.proofs.stored_bytes(task_id)
        if data is None:
            raise ReplicaError(f"the Proof of {task_id} is not stored", retryable=False)
        try:
            await self.replica.put(task_id, data)
        except ReplicaError:
            raise
        except Exception as e:  # a replica's own failure is a failed put
            raise ReplicaError(f"{type(e).__name__}: {e}") from e
        with contextlib.suppress(ConditionFailedError):
            self.kv.put(
                REPLICATED_PREFIX + task_id,
                {"replicated_at": self._clock()},
                expect=None,
                expires_at=self._clock() + self._ttl(),
            )
        # A finding filed before the put restarted the Proof's retention (§5.1): the
        # replica keeps it as long as the Construct's own store does.
        later = await self.proofs.retained_until(task_id)
        if later is not None:
            await self._replica_retain(task_id, later.timestamp(), attempt=0)

    async def _replicate(self, task_id: str) -> None:
        """
        Store the Proof of ``task_id`` in the replica before it is committed,
        retrying a failure that may pass for ``hold_seconds``.

        Raises:
            ProofNotReplicatedError: the put failed. Nothing is committed for the
                Task; the put and then the commit are retried in the background.
        """
        started = self._clock()
        delay = self.settings.retry_initial
        while True:
            try:
                await self._replicate_once(task_id)
                return
            except ReplicaError as e:
                last = e
            if not last.retryable or self._clock() - started + delay > self.settings.hold_seconds:
                break
            await asyncio.sleep(delay)
            delay = min(delay * 2, self.settings.retry_max)
        logger.warning(f"Proof of {task_id} not replicated, so not committed: {last}")
        self._set_commit_state(
            task_id, {"state": PENDING, "error": f"proof replica: {last}", "replicated": False}
        )
        self._schedule_commit(task_id, delay)
        raise ProofNotReplicatedError(
            f"the Proof of Task {task_id} could not be stored in the Proof replica ({last}): "
            "nothing was committed, and no result is returned. It is being tried again; "
            "try again shortly.",
            task_id,
        )

    async def _store_and_commit(self, proof: Proof, *, stored: bool = False) -> bool:
        """
        Store a Proof, store it in the replica (if any), and only then commit its
        Proof Sketch (``_commit_held``, whose result is returned). ``stored``: the
        Proof is already in the Construct's store.

        Raises:
            ProofNotReplicatedError: the put failed; nothing is committed.
        """
        if not stored:
            await self.proofs.save(proof)
        await self._replicate(proof.task_id)
        waiting = self._own_dependencies_pending(proof)
        if waiting:
            # The Exchange refuses a dependency on an uncommitted Task (§8.5): wait for
            # the Construct's own Tasks it lists, whose commits are still held.
            self._defer_commit(proof.task_id, waiting, self.settings.retry_initial)
            return False
        return await self._commit_held(proof)

    def _own_dependencies_pending(self, proof: Proof) -> list[str]:
        """The Construct's own Tasks ``proof`` lists whose commits are still pending."""
        out = []
        for dependency in proof.dependencies:
            if not _same_system(dependency.system_uri, self.system_uri):
                continue
            state = self.commit_state(dependency.task_id)
            if state is not None and state.get("state") != COMMITTED:
                out.append(dependency.task_id)
        return out

    def _defer_commit(self, task_id: str, waiting: list[str], delay: float) -> None:
        logger.warning(f"Commit of {task_id} waits for the commits of {waiting}")
        self._set_commit_state(
            task_id, {"state": PENDING, "error": f"waiting for the commits of {waiting}"}
        )
        self._schedule_commit(task_id, delay)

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
        waiting = self._own_dependencies_pending(proof)
        if waiting:  # their own retries are scheduled: R commits after them
            next_delay = min((delay or self.settings.retry_initial) * 2, self.settings.retry_max)
            self._defer_commit(task_id, waiting, next_delay)
            return False
        try:
            await self._replicate_once(task_id)  # store, then commit
            await self._commit(proof)
            if self.scheduler is not None:
                self.scheduler.cancel(f"commit-{task_id}")  # nothing left pending
            return True
        except (ATPError, ReplicaError) as e:
            delay = min((delay or self.settings.retry_initial) * 2, self.settings.retry_max)
            logger.warning(f"Commit of {task_id} still pending, retry in {delay}s: {e}")
            self._schedule_commit(task_id, delay)
            return False

    # -- stop ---------------------------------------------------------------

    def stop_task(self, task_id: str) -> bool:
        """
        Ask the request under way in ``R`` to stop (from any request or instance): the
        flag is set in ``R``'s record, which ``run_task_stream`` reads every
        ``Settings.poll_seconds``; the answer is then ended and ``R`` committed with
        the error code ``stopped``. ``False`` when ``R`` is not open.
        """

        def change(record: dict[str, Any]) -> dict[str, Any]:
            if record["state"] != OPEN:
                raise ServeDeniedError(f"Task {task_id} is committed")
            return {**record, "stop": True}

        try:
            self._update_task(task_id, change)
        except ServeError:
            return False
        self.notify(task_id)
        return True

    # -- scheduled events -------------------------------------------------

    async def handle_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """
        Handle a scheduled event: ``deadline`` (close an ``R`` whose agent never
        returned), ``commit`` (retry a pending commit), ``omission`` (check again
        the caller Tasks not yet committed), ``retain`` (ask the replica again to keep
        a Proof cited as evidence until ``until``, §5.1), ``challenge`` (the next attempt
        of a Challenge that got no answer, §12.2), or an invocation by the principal:
        ``run_task`` (open, invoke, close), ``open_task`` (open ``R`` without invoking
        the agent; answers ``{task_id, deadline, delegations, access}``, ``access``
        the issued token and its endpoints for an agent with token access), and
        ``close_task`` (close ``R`` with the agent's ``response``, or an ``error``).
        ``agent`` is ``{"did", "url", "transport"}`` or ``{"token": {"label",
        "lenient"}, "url", "transport"}``; ``grants`` is a list of ``{"cmd", "pol",
        "max_depth", "exp"}``; ``deadline_seconds`` defaults to 300; ``continues``
        names the earlier Task the request continues (``run_task``, ``open_task``).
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
            except ProofNotReplicatedError:
                return {"closed": True, "commit_pending": True}
            return {"closed": True, "commit_pending": closed.commit_pending}
        if kind == "commit":
            return {"committed": await self.retry_commit(task_id, event.get("delay"))}
        if kind == "stream":
            return {"recovered": await self.recover_stream(task_id)}
        if kind == "retain":
            retained = await self._replica_retain(
                task_id, float(event["until"]), attempt=int(event.get("attempt", 1))
            )
            return {"retained": retained}
        if kind == "challenge":
            return await self.continue_challenge(event)
        if kind == "recover_streams":
            return {"recovered": await self.recover_streams()}
        if kind == "omission":
            record = self.task_record(task_id)
            if record is None:
                return {}
            report = await self.check_omissions(
                task_id,
                record["uses"],
                attempt=int(event.get("attempt", 1)),
                only=event.get("pending"),
                name=event.get("name"),
            )
            return {"omitted": report.omitted, "pending": report.pending}
        if kind in ("run_task", "open_task"):
            agent, grants, deadline = self._invocation(event)
            continues = event.get("continues")
            continues = continues if isinstance(continues, str) else None
            if kind == "open_task":
                opened = await self.open_task(
                    agent, event.get("request"), grants, deadline=deadline, continues=continues
                )
                return {
                    "task_id": opened.task_id,
                    "deadline": int(opened.deadline.timestamp()),
                    "delegations": [d.to_base64url() for d in opened.delegations],
                    "access": opened.access.to_json() if opened.access is not None else None,
                }
            closed = await self.run_task(
                agent, event.get("request"), grants, deadline=deadline, continues=continues
            )
            return _closed_summary(closed)
        if kind == "close_task":
            error = event.get("error")
            closed = await self.close_task(
                task_id,
                event.get("response"),
                error=dict(error) if isinstance(error, dict) else None,
            )
            return _closed_summary(closed)
        raise ValueError(f"unknown event {kind!r}")

    def _invocation(self, event: dict[str, Any]) -> tuple[AgentTarget, list[Grant], datetime]:
        agent = AgentTarget(**event["agent"])
        grants = [Grant(**g) for g in event.get("grants", [])]
        deadline = datetime.fromtimestamp(
            self._clock() + float(event.get("deadline_seconds", 300)), tz=UTC
        )
        return agent, grants, deadline

    def stream_event(self, event: dict[str, Any]) -> AsyncIterator[dict[str, Any]] | None:
        """
        The streamed answer to an event, or ``None`` for an event answered whole:
        ``run_task`` with ``"stream": true`` is answered by ``run_task_stream``, one
        JSON object per line.
        """
        if event.get(EVENT) != "run_task" or event.get("stream") is not True:
            return None
        agent, grants, deadline = self._invocation(event)
        continues = event.get("continues")
        return self.run_task_stream(
            agent,
            event.get("request"),
            grants,
            deadline=deadline,
            continues=continues if isinstance(continues, str) else None,
        )


def _closed_summary(closed: ClosedTask) -> dict[str, Any]:
    return {
        "task_id": closed.task_id,
        "agent_task_id": closed.agent_task_id,
        "outcome": closed.outcome,
        "omitted": closed.omissions.omitted,
        "commit_pending": closed.commit_pending,
        "stream_mismatch": closed.stream_mismatch,
        "agent_uncommitted": closed.agent_uncommitted,
        "calls": list(closed.calls),
        "continues": closed.continues,
        "dependencies": [d.to_proof_entry() for d in closed.dependencies],
    }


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
    "IssuedToken",
    "LOCAL_KINDS",
    "LenientAddressError",
    "LocalServerLimitError",
    "MCP_PATH",
    "OmissionReport",
    "OpenedTask",
    "ProofNotReplicatedError",
    "Route",
    "ServeBusyError",
    "ServeDeniedError",
    "ServeError",
    "ServedUse",
    "Settings",
    "TokenAccess",
    "TokenInvalidError",
    "UnknownToolError",
    "local_server_entries",
    "normalize_host",
    "response_context",
    "routes_from_config",
]
