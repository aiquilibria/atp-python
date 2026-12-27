"""
The conversation page of a hosted Construct and its API — the server side of the
contract ``conversation_ui/HOSTED.md`` (version 2), vendored from aiquilibria-desktop

A principal converses with a hosted Construct on a page the Construct serves at its own
address, never through the Exchange: the requests and the answers go only between the
principal's browser and the Construct, and between the Construct and the
organization's own storage. The Exchange says who the principal is (a conversation
grant, below) and holds the commits.

==========================================  ==============================================
``<aud>/conversation``                      308 to ``<aud>/conversation/``
``<aud>/conversation/``                     ``hosted.html``
``<aud>/conversation/<file>``               the page's files (``conversation_ui/``), and
                                            nothing else
``POST <aud>/conversation/api/session``     ``{"grant"}``: the platform's grant, verified
                                            (``verify_grant``); 204 with the page-session
                                            cookie ``atp_conversation``
``DELETE …/api/session``                    ends the page session
``GET …/api/state``                         the Construct, the principal's conversations,
                                            the console's addresses
``GET …/api/conversations/{id}?known=v``    the view; a long poll (20 s) while its
                                            ``version`` is ``v``
``POST …/api/turns``                        ``{"conversation_id", "text"}``: one request
                                            (one Task ``R``), streamed as
                                            ``text/event-stream`` views and ``end``
``POST …/api/conversations/{id}/stop``      stops the request in progress (202)
==========================================  ==============================================

The page connects to nothing but the Construct's own address: the Construct verifies
every record against what it reads from the Exchange, and the page shows its result.

**The grant** (the integrator's decision D3): ``base64url(claims_json) "."
base64url(signature)``, unpadded; the signature is ML-DSA-65 by the Exchange's key (its
``GET /api/v1/exchange/keys``, read with the Construct's API key, spec v0.3 §11.4) over
``"aiquilibria-conversation-grant/v1\\n"`` and ``claims_json``, itself the claims' canonical JSON. The Construct checks the signature,
``typ`` and ``v``, ``iss`` (the Exchange's public base URL), ``aud`` (its own address) and
``construct_id``, ``iat``/``exp`` (60 s of skew, a lifetime of at most 300 s), ``org``
(its organization) and ``sub`` (its owner, or any member for a shared Construct), and
that ``jti`` was not used before (a create-only item in the key-value store); then it
sets a page-session cookie of 256 random bits, of which it stores only the SHA-256,
for at most 8 hours and 1 hour idle. Every API call needs that cookie and the header
``X-Aiquilibria-Conversation: 1``, and an ``Origin``, when sent, of the Construct's own;
without a page session every call answers 401 (fail closed). Neither the grant nor the
cookie is ever logged.

**A conversation** is a sequence of requests of one principal to the Construct's agent:
each request is one Task ``R`` of the Construct (spec v0.3 §8.5), opened on the request
and committed once the agent's answer is verified; nothing stays open between requests.
The Task of each request after the first relies on the one before it and lists it first
among its dependencies (``continues``). The conversation's record
(``conversation:<id>``), the principal's list (``conversations-of:<sub>``), and the
view's version live in the key-value store; a request runs inside the ``POST turns``
request that streams it, and nothing is kept in memory between requests: any request
rebuilds the view from storage. A stop asked from another request (or instance) is
noted in ``R``'s record, which the running request reads (``Construct.stop_task``).

**What the page shows.** ``R`` records the agent's answer as received (its outcome);
the Construct also stores, per request, the text the principal sent and ``R``'s outcome
as an object in the organization's own object store beside its Proofs (``<proof
prefix>conversations/<id>/<n>.json``, retained as long as a Proof), with its SHA-256 in
the key-value store, since a request sent over HTTP is recorded only by its digest. Each
time it reads a request back, it verifies it: ``R``'s Proof against its commit, the
answer against the agent Task's ``outcome_hash`` (an ATP agent), the Integrity ``R``
records for the agent's Task, and each call's Proof against its commit. A record that
does not match turns the request's integrity red and flags the conversation.

**A request's icons and number.** A request in which the agent answered without
committing its Task (§8.2: ``R`` records the answer and lists the Task with Integrity
``compromised``) has ``uncommitted: true`` and a red integrity icon (the conversation is
not flagged for it). A request served for an agent with token access (§8.5) has
``integrity: "neutral"``: the Construct recorded it, its calls included, for an agent
outside ATP, so no other party can verify it (neither green nor amber, and not a
problem: the conversation is not flagged for it; a record that does not match is red
still). A request that ended before the agent answered has nothing of the
agent's to commit: both icons ``none``, final. ``turn`` is 1 when ``R`` lists the agent's
Task, else ``null`` (not shown). The view's ``status`` is ``idle`` or ``working`` (a request
in progress); there is nothing to close and no divider (no Task spans requests, and a
hosted Construct keeps nothing running for a conversation).
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import time
from collections.abc import AsyncGenerator, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib import resources
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

from atp.construct.ports import ConditionFailedError, HttpRequest, HttpResponse
from atp.construct.runtime import (
    CLOSED,
    COMMITTED,
    OPEN,
    PENDING,
    STOPPED,
    AgentTarget,
    Grant,
    ServeBusyError,
    ServeError,
    TokenAccess,
    response_context,
)
from atp.core.exceptions import ATPCredentialRequiredError, ATPError
from atp.core.hashing import canonical_json, hash_with_prefix, parse_json
from atp.core.identity import RegisteredKey, parse_key_list
from atp.core.keys import b64url_decode
from atp.core.models import classification_of
from atp.core.verification import verify_proof

if TYPE_CHECKING:
    from atp.construct.runtime import Construct

logger = logging.getLogger(__name__)

CONTRACT = 2
PATH = "/conversation"
API = "/api/"
COOKIE = "atp_conversation"
CSRF_HEADER = "x-aiquilibria-conversation"

GRANT_TYPE = "aiquilibria-conversation-grant"
GRANT_VERSION = 1
GRANT_PREFIX = b"aiquilibria-conversation-grant/v1\n"
GRANT_SKEW = 60
GRANT_MAX_LIFETIME = 300
GRANT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
JTI_PATTERN = re.compile(r"^[0-9a-f]{32}$")
ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

PAGE_ABSOLUTE_SECONDS = 8 * 3600
PAGE_IDLE_SECONDS = 3600
PAGE_RENEW_SECONDS = 60  # the idle time is renewed at most once a minute

MAX_TEXT = 100_000
MAX_BODY = 1_000_000
LONG_POLL_SECONDS = 20.0
POLL_SECONDS = 1.0  # a long poll reads storage at most once a second
VIEW_INTERVAL = 0.04  # at most one view per 40 ms
KEEPALIVE_SECONDS = 15.0
PREVIEW_INTERVAL = 0.25  # the preview of an answer is stored at most four times a second
PREVIEW_LIMIT = 60_000  # characters of a preview kept in the key-value store
LIST_LIMIT = 50
TITLE_LENGTH = 80

GRANT_KEY = "conversation-grant:"
PAGE_KEY = "conversation-page:"
CONVERSATION_KEY = "conversation:"
LIST_KEY = "conversations-of:"
TRANSCRIPT_KEY = "conversation-turn:"
TRANSCRIPT_DIR = "conversations/"

# The files of the page (HOSTED.md, "Files"); HOSTED.md and SOURCE are not served.
UI = "conversation_ui"
NOT_SERVED = {"HOSTED.md", "SOURCE"}
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}

# The page's words (HOSTED.md, "Errors").
MESSAGES = {
    "invalid": "The request could not be read.",
    "no_session": "Open this conversation from the platform.",
    "grant_invalid": "The link that opened this page is not valid.",
    "grant_expired": "The link that opened this page has expired.",
    "grant_replayed": "The link that opened this page was already used.",
    "grant_audience": "The link that opened this page is for another Construct.",
    "not_allowed": "You cannot converse with this Construct.",
    "csrf": "This request was refused.",
    "not_found": "There is no such conversation.",
    "busy": "The agent is working on this request. Wait for its answer, or stop it.",
    "too_long": "The request is too long.",
    "agent_unreachable": "The agent could not be reached.",
    "not_serving": "The Construct is not serving now.",
}
# How long after its deadline (or, before its Task was opened, after its start) a
# request left by a stopped process is ended by another request's reconcile.
RECOVERY_GRACE_SECONDS = 30.0

# The classification a conversation application gives the Construct's Task of each
# request (as aiquilibria-desktop does). Not a default: the SDK defaults to
# ``unclassified`` (spec §6.2).
CONVERSATION_CLASSIFICATION = classification_of(["conversational"])

TURN_STOPPED = "The request was stopped."
TURN_INTERRUPTED = "The request was interrupted before the agent answered."
TURN_UNREACHABLE = "The agent could not be reached."
TURN_FAILED = "The agent's answer could not be recorded."
TURN_NOT_KEPT = "This request's content is no longer kept; only its record remains."


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConversationAgent:
    """The agent a conversation is held with, as the principal knows it (``name``),
    and the capability each request gives it (``grants``)."""

    name: str
    target: AgentTarget
    grants: tuple[Grant, ...] = (Grant("/"),)

    @classmethod
    def from_json(cls, entry: Mapping[str, Any], *, lenient_allowed: bool) -> ConversationAgent:
        """
        ``{"did", "url", "transport"}`` (an ATP agent) or ``{"url", "transport",
        "token": {"label", "lenient"}}`` (an agent with token access), as the Exchange
        records a Construct's agents, with an optional ``"name"`` (default: the token's
        label, else "Agent") and ``"grants": [{"cmd", "pol", "max_depth"}]`` (default:
        every server, ``/``). A lenient token is kept only where the organization enabled the lenient
        address (``lenient_allowed``); otherwise the token is strict.
        """
        if not isinstance(entry, Mapping):
            raise ValueError("an agent is a JSON object")
        token = entry.get("token")
        access = None
        if token is not None:
            if not isinstance(token, Mapping):
                raise ValueError("token is an object {label, lenient}")
            lenient = token.get("lenient", False) is True
            if lenient and not lenient_allowed:
                logger.warning("A lenient token needs the lenient address: the token is strict")
                lenient = False
            access = TokenAccess(str(token.get("label") or entry.get("name") or "agent"), lenient)
        url = entry.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("an agent names the url that takes its requests")
        target = AgentTarget(
            did=entry.get("did") if access is None else None,
            url=url,
            transport=str(entry.get("transport") or "http"),
            token=access,
        )
        if target.transport not in ("http", "a2a"):
            raise ValueError(f"unknown agent transport {target.transport!r}")
        grants = entry.get("grants")
        if grants is None:
            parsed: tuple[Grant, ...] = (Grant("/"),)
        else:
            if not isinstance(grants, list) or not grants:
                raise ValueError("grants is a list of {cmd, pol}")
            parsed = tuple(
                Grant(str(g["cmd"]), list(g.get("pol") or []), max_depth=g.get("max_depth"))
                for g in grants
            )
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            name = access.label if access is not None else "Agent"
        return cls(name, target, parsed)


@dataclass(frozen=True)
class ConversationConfig:
    """
    Who the Construct is to its conversation page, and who may open it.

    Args:
        address: The Construct's ATP address (``https://<host>/<construct-id>``, no
            trailing slash): the grant's ``aud``.
        construct_id: The grant's ``construct_id``.
        organization_id: The grant's ``org``.
        owner_type: ``user`` (only ``owner_user_id`` converses) or ``shared`` (any
            member of the organization).
        owner_user_id: The member the Construct belongs to.
        exchange_url: The Exchange's public base URL (the grant's ``iss``).
        console_url: The web console's base URL (its addresses on the page).
        agents: The agents conversations are held with (the first is offered).
        name: The Construct's name on the page; ``organization_name`` optional.
        request_seconds: The deadline of one request (its delegations or token expire
            then; at most ``Settings.stream_lease_seconds``).
    """

    address: str
    construct_id: str
    organization_id: str
    owner_type: str
    owner_user_id: str
    exchange_url: str
    console_url: str = ""
    agents: tuple[ConversationAgent, ...] = ()
    name: str = ""
    organization_name: str = ""
    request_seconds: float = 600.0

    @property
    def cookie_path(self) -> str:
        path = urlsplit(self.address).path.rstrip("/")
        return path + "/"

    @property
    def origin(self) -> str:
        parts = urlsplit(self.address)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def csp(self) -> str:
        # The page connects to the Construct's own address only.
        return (
            "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'"
        )

    @classmethod
    def from_env(
        cls, env: Mapping[str, str], construct: Construct | None = None
    ) -> ConversationConfig | None:
        """
        The configuration from the environment, or ``None`` when the Construct serves no
        conversation page (no address or no organization):

        ===============================  =============================================
        ``ATP_CONSTRUCT_URL``            the address (else the Construct's ``url``)
        ``ATP_CONSTRUCT_ID``             the grant's ``construct_id`` (default: the
                                         address's last path segment)
        ``ATP_ORGANIZATION_ID``          the organization
        ``ATP_CONSTRUCT_OWNER_TYPE``     ``user`` (default) or ``shared``
        ``ATP_CONSTRUCT_OWNER_USER_ID``  the member it belongs to
        ``ATP_EXCHANGE_PUBLIC_URL``      the Exchange as grants name it (``iss``)
                                         (default ``ATP_EXCHANGE_URL``)
        ``ATP_CONSOLE_URL``              the web console
        ``ATP_CONSTRUCT_NAME``           the name shown
        ``ATP_ORGANIZATION_NAME``        optional
        ``ATP_CONSTRUCT_AGENTS``         JSON: an agent or a list of agents
                                         (``ConversationAgent.from_json``)
        ===============================  =============================================
        """
        address = env.get("ATP_CONSTRUCT_URL") or (construct.url if construct else "") or ""
        address = address.strip().rstrip("/")
        org = (env.get("ATP_ORGANIZATION_ID") or "").strip()
        if not address or not org:
            return None
        exchange = (
            env.get("ATP_EXCHANGE_PUBLIC_URL")
            or env.get("ATP_EXCHANGE_URL")
            or (construct.client.config.exchange_url if construct else "")
            or ""
        )
        lenient = bool(construct.settings.lenient_hosts) if construct else False
        agents: list[ConversationAgent] = []
        raw = env.get("ATP_CONSTRUCT_AGENTS") or ""
        if raw.strip():
            try:
                value = json.loads(raw)
            except ValueError:
                logger.error("ATP_CONSTRUCT_AGENTS is not JSON")
                value = []
            for i, entry in enumerate(value if isinstance(value, list) else [value]):
                # The Exchange's shape (did or token, url, transport; a local agent has
                # no url and is not offered here), with an optional name and grants.
                try:
                    agents.append(ConversationAgent.from_json(entry, lenient_allowed=lenient))
                except (ValueError, KeyError, TypeError) as e:
                    logger.warning(f"ATP_CONSTRUCT_AGENTS[{i}] is not offered: {e}")
        path = urlsplit(address).path.strip("/")
        return cls(
            address=address,
            construct_id=(env.get("ATP_CONSTRUCT_ID") or path.rsplit("/", 1)[-1]).strip(),
            organization_id=org,
            owner_type=(env.get("ATP_CONSTRUCT_OWNER_TYPE") or "user").strip(),
            owner_user_id=(env.get("ATP_CONSTRUCT_OWNER_USER_ID") or "").strip(),
            exchange_url=exchange.strip().rstrip("/"),
            console_url=(env.get("ATP_CONSOLE_URL") or "").strip().rstrip("/"),
            agents=tuple(agents),
            name=(env.get("ATP_CONSTRUCT_NAME") or "").strip(),
            organization_name=(env.get("ATP_ORGANIZATION_NAME") or "").strip(),
        )


# ---------------------------------------------------------------------------
# The grant
# ---------------------------------------------------------------------------


class GrantError(Exception):
    """A refused grant; ``code`` is the API's error code; ``unknown_kid`` when its key
    is not among the keys given (the Exchange may have added one since)."""

    def __init__(self, code: str, reason: str, *, unknown_kid: bool = False):
        super().__init__(reason)
        self.code = code
        self.unknown_kid = unknown_kid


def _b64url(text: str) -> bytes:
    if "=" in text:
        raise ValueError("padded")
    return b64url_decode(text)


def verify_grant(
    grant: Any,
    *,
    config: ConversationConfig,
    keys: list[RegisteredKey],
    now: float,
) -> dict[str, Any]:
    """
    Check a conversation grant (everything but its single use, ``jti``, which the
    caller records) and return its claims.

    Raises:
        GrantError: ``grant_invalid`` (its form, its signature, ``typ``, ``v``,
            ``iss``, ``jti``, a lifetime beyond 300 s), ``grant_audience`` (``aud`` or
            ``construct_id``), ``grant_expired`` (``iat``/``exp`` beyond 60 s of skew),
            ``not_allowed`` (``org`` or ``sub``).
    """
    if not isinstance(grant, str) or len(grant) > 20_000 or not GRANT_PATTERN.match(grant):
        raise GrantError("grant_invalid", "not two unpadded base64url parts")
    head, _, tail = grant.partition(".")
    try:
        claims_bytes = _b64url(head)
        signature = _b64url(tail)
        claims = parse_json(claims_bytes)
    except ValueError, ATPError:
        raise GrantError("grant_invalid", "undecodable") from None  # never its text
    if not isinstance(claims, dict):
        raise GrantError("grant_invalid", "the claims are not an object")
    try:
        canonical = canonical_json(claims).encode("utf-8")
    except Exception:  # noqa: BLE001 - a value with no canonical form
        raise GrantError("grant_invalid", "no canonical form") from None
    if canonical != claims_bytes:
        raise GrantError("grant_invalid", "the claims are not in canonical form")
    kid = claims.get("kid")
    iat, exp = claims.get("iat"), claims.get("exp")
    if not isinstance(kid, str) or not isinstance(iat, int) or not isinstance(exp, int):
        raise GrantError("grant_invalid", "kid, iat, or exp is missing")
    if not _is_int(iat) or not _is_int(exp):
        raise GrantError("grant_invalid", "iat and exp are integers")
    signed_at = datetime.fromtimestamp(iat, tz=UTC)
    message = GRANT_PREFIX + claims_bytes
    if not any(k.kid == kid for k in keys):
        raise GrantError(
            "grant_invalid", "signed by a key the Exchange does not list", unknown_kid=True
        )
    if not any(
        k.kid == kid and k.valid_at(signed_at) and k.key.verify(signature, message) for k in keys
    ):
        raise GrantError("grant_invalid", "the signature does not verify")
    if claims.get("typ") != GRANT_TYPE or not _is_int(claims.get("v")) or claims["v"] != 1:
        raise GrantError("grant_invalid", "not a conversation grant of version 1")
    if claims.get("iss") != config.exchange_url:
        raise GrantError("grant_invalid", "issued by another Exchange")
    if not isinstance(claims.get("jti"), str) or not JTI_PATTERN.match(claims["jti"]):
        raise GrantError("grant_invalid", "jti is not 32 hex digits")
    if claims.get("aud") != config.address or claims.get("construct_id") != config.construct_id:
        raise GrantError("grant_audience", "for another Construct")
    if exp <= iat or exp - iat > GRANT_MAX_LIFETIME:
        raise GrantError("grant_invalid", "a lifetime beyond 300 seconds")
    if now < iat - GRANT_SKEW or now > exp + GRANT_SKEW:
        raise GrantError("grant_expired", "outside its validity")
    sub = claims.get("sub")
    if claims.get("org") != config.organization_id or not isinstance(sub, str) or not sub:
        raise GrantError("not_allowed", "another organization")
    if config.owner_type == "shared":
        pass  # any member of the organization: the Exchange authorized the member
    elif config.owner_type != "user" or not config.owner_user_id or sub != config.owner_user_id:
        raise GrantError("not_allowed", "not the member this Construct belongs to")
    return claims


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _rfc3339(seconds: float | None) -> str | None:
    if seconds is None:
        return None
    return (
        datetime.fromtimestamp(float(seconds), tz=UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _text_of(value: Any) -> str | None:
    """The text of an answer: a string; ``{"text"}``; an A2A message or JSON-RPC
    response (its text parts)."""
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("text"), str):
        return str(value["text"])
    for key in ("result", "message", "artifact", "status"):
        inner = value.get(key)
        if isinstance(inner, dict):
            found = _text_of(inner)
            if found is not None:
                return found
    parts = value.get("parts")
    if isinstance(parts, list):
        texts = [
            str(p["text"])
            for p in parts
            if isinstance(p, dict) and p.get("kind", "text") == "text" and "text" in p
        ]
        if texts:
            return "".join(texts)
    return None


def _delta(message: Any) -> str:
    """The text a forwarded message adds to the answer being written (preview)."""
    if not isinstance(message, dict):
        return ""
    # The final message carries the response context: the recorded answer replaces it.
    if "outcome" in message and "atp_metadata" in message:
        return ""
    meta = message.get("metadata")
    if isinstance(meta, dict) and "atp/response" in meta:
        return ""
    result = message.get("result")
    if isinstance(result, dict):
        return _delta(result)
    if message.get("type") not in (None, "delta"):
        return ""
    return _text_of(message) or ""


def _answer_of(outcome: Any) -> str | None:
    """The answer shown for a recorded outcome: its ``result.response`` when that is a
    string (the page compares them), else its text, else its JSON."""
    if not isinstance(outcome, dict):
        return None
    response = (outcome.get("result") or {}).get("response")
    if isinstance(response, str):
        return response
    text = _text_of(response)
    if text is not None:
        return text
    if response is None:
        return None
    return "```json\n" + json.dumps(response, indent=2, ensure_ascii=False) + "\n```"


def _tool_arguments(call: Any) -> Any:
    """
    What a use's request part asked of the tool, as shown on the page: the tool's
    arguments, never the request context the part also records (``_meta`` with the
    caller's system and Task, which the page does not show: no ids on screen).
    """
    if not isinstance(call, dict):
        return None
    for holder in (call.get("params"), call.get("data"), call.get("body")):
        if isinstance(holder, dict) and "arguments" in holder:
            return holder["arguments"]
    for holder in (call.get("body"), call.get("data")):
        if isinstance(holder, dict):
            return {k: v for k, v in holder.items() if k != "_meta"} or None
        if holder is not None:
            return holder
    return None


def _short(value: Any, limit: int) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _system_id(system_uri: str) -> str:
    return system_uri.rstrip("/").rsplit("/", 1)[-1]


# ---------------------------------------------------------------------------
# The service
# ---------------------------------------------------------------------------


class Conversations:
    """
    The conversation page and API of one Construct (``ConstructApp`` routes
    ``/conversation`` to ``handle``). See the module docstring.
    """

    def __init__(
        self,
        construct: Construct,
        config: ConversationConfig,
        *,
        keys: Callable[[], Any] | None = None,
    ):
        self.construct = construct
        self.config = config
        self._keys_loader = keys
        self._keys: tuple[float, list[RegisteredKey]] | None = None
        self.running: set[asyncio.Task[Any]] = set()
        # Requests that ended with R's commit pending: each waits for it, then the view
        # changes (_await_commit).
        self._pending: set[asyncio.Task[Any]] = set()
        self._commits: dict[tuple[str, str], Any] = {}
        self._views: dict[str, tuple[int, dict[str, Any]]] = {}

    @property
    def kv(self) -> Any:
        return self.construct.kv

    @property
    def base_path(self) -> str:
        """The path of the Construct's address (``/<construct-id>``), or ``""``."""
        return urlsplit(self.config.address).path.rstrip("/")

    def _now(self) -> float:
        return float(self.construct._clock())

    async def settle(self) -> None:
        """Wait for the requests this process runs (a per-request host must not end the
        request before they are recorded)."""
        while self.running:
            await asyncio.gather(*list(self.running), return_exceptions=True)

    # -- HTTP ------------------------------------------------------------

    async def handle(self, request: HttpRequest, path: str) -> HttpResponse:
        """``path`` is below the Construct's base path, starting with ``/conversation``."""
        rest = path[len(PATH) :]
        method = request.method.upper()
        if rest == "":
            return HttpResponse(
                308,
                b"",
                {**self._page_headers(), "location": self.config.cookie_path + "conversation/"},
            )
        if rest.startswith(API) or rest == API.rstrip("/"):
            try:
                return await self._api(request, rest[len(API) :], method)
            except Exception:
                logger.exception(f"Conversation API {method} failed")
                return self._error(500, "invalid", "The Construct could not answer.")
        if method not in ("GET", "HEAD"):
            return self._file_error(405)
        return self._file(rest.lstrip("/") or "hosted.html", head=method == "HEAD")

    # -- files -------------------------------------------------------------

    def _page_headers(self) -> dict[str, str]:
        return {
            "content-security-policy": self.config.csp,
            "referrer-policy": "no-referrer",
            "x-content-type-options": "nosniff",
        }

    def _file_error(self, status: int) -> HttpResponse:
        return HttpResponse(
            status,
            b"Not found\n" if status == 404 else b"Method not allowed\n",
            {
                **self._page_headers(),
                "content-type": "text/plain; charset=utf-8",
                "cache-control": "no-store",
            },
        )

    def _file(self, name: str, *, head: bool = False) -> HttpResponse:
        parts = name.split("/")
        if (
            name in NOT_SERVED
            or any(p in ("", ".", "..") or p.startswith(".") for p in parts)
            or len(parts) > 2
            or (len(parts) == 2 and parts[0] != "fonts")
        ):
            return self._file_error(404)
        suffix = "." + name.rsplit(".", 1)[-1] if "." in parts[-1] else ""
        content_type = CONTENT_TYPES.get(suffix)
        if content_type is None:
            return self._file_error(404)
        node = resources.files("atp.construct").joinpath(UI)
        for p in parts:
            node = node.joinpath(p)
        try:
            data = node.read_bytes()
        except FileNotFoundError, IsADirectoryError, NotADirectoryError:
            return self._file_error(404)
        headers = {
            **self._page_headers(),
            "content-type": content_type,
            "cache-control": "public, max-age=86400" if suffix == ".woff2" else "no-cache",
            "content-length": str(len(data)),
        }
        return HttpResponse(200, b"" if head else data, headers)

    # -- API: plumbing -----------------------------------------------------

    def _api_headers(self) -> dict[str, str]:
        return {
            "content-type": "application/json",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
        }

    def _json(
        self, status: int, value: Any, headers: Mapping[str, str] | None = None
    ) -> HttpResponse:
        body = b"" if status == 204 else json.dumps(value, ensure_ascii=False).encode("utf-8")
        merged = {**self._api_headers(), **(headers or {})}
        if status == 204:
            merged.pop("content-type", None)
        return HttpResponse(status, body, merged)

    def _console(self) -> dict[str, str]:
        base = self.config.console_url
        if not base:
            return {}
        try:
            system = self.construct.system_id
        except RuntimeError:
            system = ""
        page = f"{base}/constructs/{system}" if system else f"{base}/"
        return {
            "platform": f"{base}/",
            "settings": page,
            "limits": f"{base}/organization?view=usage",
            "construct": page,
        }

    def _record_url(self, task_id: str | None) -> str | None:
        base = self.config.console_url
        if not base or not task_id:
            return None
        try:
            return f"{base}/constructs/{self.construct.system_id}/tasks/{task_id}"
        except RuntimeError:
            return None

    def _error(self, status: int, code: str, message: str | None = None) -> HttpResponse:
        value: dict[str, Any] = {"error": {"code": code, "message": message or MESSAGES[code]}}
        if status == 401:
            value["console"] = self._console()
        return self._json(status, value)

    def _cookie(self, request: HttpRequest) -> str | None:
        header = request.header("cookie")
        if not header:
            return None
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE and value:
                return value
        return None

    def _csrf_ok(self, request: HttpRequest) -> bool:
        if (request.header(CSRF_HEADER) or "").strip() != "1":
            return False
        origin = request.header("origin")
        return origin is None or origin.rstrip("/") == self.config.origin

    def _page_session(self, request: HttpRequest) -> dict[str, Any] | None:
        value = self._cookie(request)
        if not value or len(value) > 100:
            return None
        key = PAGE_KEY + _digest(value)
        item = self.kv.get(key)
        if item is None:
            return None
        session = item.value
        now = self._now()
        if now >= float(session["absolute"]) or now >= float(session["last"]) + PAGE_IDLE_SECONDS:
            return None
        if now - float(session["last"]) >= PAGE_RENEW_SECONDS:  # renew the idle time
            renewed = {**session, "last": now}
            until = min(float(session["absolute"]), now + PAGE_IDLE_SECONDS)
            try:
                self.kv.put(key, renewed, expect=item.version, expires_at=until)
            except ConditionFailedError:
                pass  # renewed by a concurrent call
        return dict(session)

    def _body(self, request: HttpRequest) -> Any:
        if len(request.body) > MAX_BODY:
            raise _TooLongError()
        try:
            return parse_json(request.body) if request.body else None
        except ValueError:
            raise _InvalidError() from None

    async def _api(self, request: HttpRequest, path: str, method: str) -> HttpResponse:
        if not self._csrf_ok(request):
            return self._error(403, "csrf")
        segments = path.strip("/").split("/") if path.strip("/") else []
        if segments == ["session"] and method == "POST":
            return await self._open_page_session(request)
        session = self._page_session(request)
        if session is None:
            return self._error(401, "no_session")
        principal = str(session["sub"])
        try:
            if segments == ["session"] and method == "DELETE":
                return self._close_page_session(request)
            if segments == ["state"] and method == "GET":
                return self._json(200, await self._state(principal))
            if segments == ["turns"] and method == "POST":
                return await self._request(principal, self._body(request))
            if len(segments) >= 2 and segments[0] == "conversations":
                conversation_id = segments[1]
                if not ID_PATTERN.match(conversation_id):
                    return self._error(400, "invalid")
                conversation = self._conversation(conversation_id)
                if conversation is None or conversation.get("principal") != principal:
                    return self._error(404, "not_found")
                if len(segments) == 2 and method == "GET":
                    return self._json(200, await self._long_poll(conversation_id, request))
                if segments[2:] == ["stop"] and method == "POST":
                    await self._stop(conversation_id)
                    return self._json(202, {})
        except _TooLongError:
            return self._error(413, "too_long")
        except _InvalidError:
            return self._error(400, "invalid")
        return self._error(404, "not_found")

    # -- the page session --------------------------------------------------

    async def _exchange_keys(self, *, fresh: bool = False) -> list[RegisteredKey]:
        now = time.monotonic()
        if not fresh and self._keys is not None and now - self._keys[0] < 300:
            return self._keys[1]
        if self._keys_loader is not None:
            loaded = self._keys_loader()
            if asyncio.iscoroutine(loaded):
                loaded = await loaded
            keys = list(loaded) if isinstance(loaded, list) else parse_key_list(loaded)
        else:
            keys = await self.construct.client.get_exchange_keys()
        self._keys = (now, keys)
        return keys

    async def _open_page_session(self, request: HttpRequest) -> HttpResponse:
        try:
            body = self._body(request)
        except _TooLongError, _InvalidError:
            return self._error(401, "grant_invalid")
        grant = body.get("grant") if isinstance(body, dict) else None
        now = self._now()
        try:
            try:
                keys = await self._exchange_keys()
            except ATPCredentialRequiredError:
                # The grant cannot be verified without the Exchange's keys, which this
                # Exchange serves only with its credential (an Exchange MAY require
                # it, §4.6, §11.4), and it refused the Construct's API key.
                logger.error(
                    "The Exchange refused the Construct's API key reading its "
                    "countersignature keys: no grant can be verified"
                )
                return self._error(503, "not_serving", "The platform refused this Construct.")
            except ATPError as e:
                logger.warning(f"The Exchange's keys cannot be read: {type(e).__name__}")
                return self._error(503, "not_serving", "The platform could not be reached.")
            try:
                claims = verify_grant(grant, config=self.config, keys=keys, now=now)
            except GrantError as e:
                if not e.unknown_kid:
                    raise
                # A key the Exchange added since the list was read: read it again once.
                keys = await self._exchange_keys(fresh=True)
                claims = verify_grant(grant, config=self.config, keys=keys, now=now)
            try:
                self.kv.put(
                    GRANT_KEY + claims["jti"],
                    {"at": now},
                    expect=None,
                    expires_at=float(claims["exp"]) + GRANT_SKEW + 1,
                )
            except ConditionFailedError:
                raise GrantError("grant_replayed", "jti already used") from None
        except GrantError as e:
            # The reason, never the grant.
            logger.info(f"A conversation grant was refused: {e.code} ({e})")
            return self._error(401, e.code)
        value = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
        absolute = now + PAGE_ABSOLUTE_SECONDS
        self.kv.put(
            PAGE_KEY + _digest(value),
            {
                "sub": claims["sub"],
                "org": claims["org"],
                "created": now,
                "last": now,
                "absolute": absolute,
            },
            expect=None,
            expires_at=min(absolute, now + PAGE_IDLE_SECONDS),
        )
        cookie = (
            f"{COOKIE}={value}; Path={self.config.cookie_path}; HttpOnly; Secure; "
            f"SameSite=Strict; Max-Age={PAGE_ABSOLUTE_SECONDS}"
        )
        return self._json(204, None, {"set-cookie": cookie})

    def _close_page_session(self, request: HttpRequest) -> HttpResponse:
        value = self._cookie(request)
        if value:
            key = PAGE_KEY + _digest(value)
            item = self.kv.get(key)
            if item is not None:
                try:
                    # Expired at once: the store treats it as absent.
                    self.kv.put(
                        key, {"ended": True}, expect=item.version, expires_at=self._now() - 1
                    )
                except ConditionFailedError:
                    pass
        cookie = f"{COOKIE}=; Path={self.config.cookie_path}; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
        return self._json(204, None, {"set-cookie": cookie})

    # -- storage -----------------------------------------------------------

    def _conversation(self, conversation_id: str) -> dict[str, Any] | None:
        item = self.kv.get(CONVERSATION_KEY + conversation_id)
        return dict(item.value) if item is not None else None

    def _update(
        self, conversation_id: str, change: Callable[[dict[str, Any]], dict[str, Any]]
    ) -> dict[str, Any]:
        """Apply ``change`` with a conditional write; the version increases by one."""
        key = CONVERSATION_KEY + conversation_id
        for _ in range(self.construct.settings.claim_attempts):
            item = self.kv.get(key)
            if item is None:
                raise ConversationNotFoundError(f"no conversation {conversation_id}")
            updated = change(dict(item.value))
            updated["version"] = int(item.value.get("version", 0)) + 1
            updated["updated_at"] = self._now()
            try:
                self.kv.put(key, updated, expect=item.version)
            except ConditionFailedError:
                continue
            self.construct.notify(key)
            return updated
        raise ServeBusyError(f"the record of conversation {conversation_id} stayed contended")

    def _list(self, principal: str) -> list[dict[str, Any]]:
        item = self.kv.get(LIST_KEY + principal)
        return list(item.value.get("items", [])) if item is not None else []

    def _touch_list(self, principal: str, conversation_id: str, title: str) -> None:
        key = LIST_KEY + principal
        for _ in range(self.construct.settings.claim_attempts):
            item = self.kv.get(key)
            items = [
                i
                for i in (item.value.get("items", []) if item else [])
                if i["id"] != conversation_id
            ]
            items.insert(0, {"id": conversation_id, "title": title, "at": self._now()})
            try:
                self.kv.put(key, {"items": items[:500]}, expect=item.version if item else None)
                return
            except ConditionFailedError:
                continue

    def _agent(self, conversation: dict[str, Any]) -> ConversationAgent | None:
        index = int(conversation.get("agent", 0))
        agents = self.config.agents
        return agents[index] if 0 <= index < len(agents) else None

    # -- GET state ---------------------------------------------------------

    async def _state(self, principal: str) -> dict[str, Any]:
        await self._reconcile_all(principal)
        conversations = []
        for entry in self._list(principal)[:LIST_LIMIT]:
            record = self._conversation(entry["id"])
            if record is None:
                continue
            conversations.append(
                {
                    "id": entry["id"],
                    "title": record.get("title") or entry.get("title") or "",
                    "at": _rfc3339(record.get("updated_at") or entry.get("at")),
                    "working": record.get("status") == "working",
                }
            )
        agent = self.config.agents[0] if self.config.agents else None
        return {
            "contract": CONTRACT,
            "construct": {
                "id": self.config.construct_id,
                "name": self.config.name or self.config.construct_id,
                "agent": agent.name if agent else "",
                "status": "ready" if agent else "not_serving",
                "model_conversation": "agent",
                "tools": "carried",
            },
            "user": None,
            "organization": (
                {"name": self.config.organization_name} if self.config.organization_name else None
            ),
            "conversations": conversations,
            "console": self._console(),
        }

    # -- the view ----------------------------------------------------------

    async def view(
        self, conversation_id: str, *, cache: dict[Any, Any] | None = None
    ) -> dict[str, Any]:
        """
        The conversation's view (HOSTED.md, "The view"), built from storage. Each request
        that is complete is read back from ``R``'s Proof (and the stored transcript) and
        verified (``cache``, within one stream, keeps what was verified for the requests
        that no longer change).
        """
        cache = cache if cache is not None else {}
        conversation = self._conversation(conversation_id)
        if conversation is None:
            raise ConversationNotFoundError(conversation_id)
        items: list[dict[str, Any]] = []
        flagged = False
        kept_any = False
        missing_all = True
        entries = list(conversation.get("requests") or [])
        for i, entry in enumerate(entries):
            last = i == len(entries) - 1
            item, content = await self._item(conversation, entry, last=last, cache=cache)
            flagged = flagged or (item["integrity"] == "red" and not item["uncommitted"])
            if not item["working"]:
                kept_any = kept_any or content
                missing_all = missing_all and not content
            items.append(item)
        latest = next((e.get("task_id") for e in reversed(entries) if e.get("task_id")), None)
        complete = [i for i in items if not i["working"]]
        return {
            "id": conversation_id,
            "construct_id": self.config.construct_id,
            "version": int(conversation.get("version", 0)),
            "title": conversation.get("title") or "",
            "status": "working" if conversation.get("status") == "working" else "idle",
            "flagged": flagged,
            "record_only": bool(complete) and missing_all and not kept_any,
            "notice": None,
            "notice_code": None,
            "record_url": self._record_url(latest),
            "items": items,
        }

    async def _item(
        self,
        conversation: dict[str, Any],
        entry: dict[str, Any],
        *,
        last: bool,
        cache: dict[Any, Any],
    ) -> tuple[dict[str, Any], bool]:
        """One request of the conversation as the page shows it (a ``turn`` item)."""
        construct = self.construct
        n = int(entry["n"])
        task_id = entry.get("task_id")
        record = construct.task_record(task_id) if task_id else None
        working = (
            last
            and conversation.get("status") == "working"
            and (record is None or record.get("state") == OPEN)
        )
        live = conversation.get("live") or {}
        started = float(entry.get("started_at") or 0)
        ended = (record or {}).get("closed_at")
        item: dict[str, Any] = {
            "kind": "turn",
            "n": n,
            "at": _rfc3339(started),
            "request": entry.get("request") or "",
            "working": working,
            "tools": [],
            "answer": None,
            "error": None,
            "preview": live.get("preview") if working and live.get("n") == n else None,
            "started_ms": int(started * 1000),
            "seconds": int(float(ended) - started) if ended is not None else None,
            "commit": "amber",
            "integrity": "amber",
            "uncommitted": False,
            "turn": None,
            "record_url": self._record_url(task_id),
        }
        uses = (record or {}).get("uses") or []
        if working:
            item["tools"] = [await self._tool(u, verify=False) for u in uses]
            return item, True
        if record is None or record.get("state") == OPEN:
            # The request ended before its Task was opened (or was recovered elsewhere).
            item["error"] = TURN_INTERRUPTED
            item["commit"] = item["integrity"] = "none"
            return item, False
        key = ("request", task_id, construct.is_committed(str(task_id)))
        if key in cache:
            cached = cache[key]
            return {**item, **cached[0]}, cached[1]
        tools = [await self._tool(u, verify=True) for u in uses]
        checked = await self._checked(conversation, entry, record)
        if not checked["recorded"]:
            # R's outcome is not stored yet (its record has just closed): the request is
            # neither answered nor "nothing to commit" yet; not kept in the cache.
            for t in tools:
                t.pop("_problem", None)
            return {**item, "tools": tools}, False
        problems = checked["problems"] + [t.pop("_problem") for t in tools if t.get("_problem")]
        for t in tools:
            t.pop("_problem", None)
        done: dict[str, Any] = {
            "tools": tools,
            "request": checked["request"] if checked["request"] is not None else item["request"],
            "answer": checked["answer"],
            "error": checked["error"] if checked["answer"] is None else None,
            "commit": "green" if checked["committed"] else "amber",
            "uncommitted": checked["uncommitted"],
            # 1 when R lists the agent's Task (HOSTED.md): R invokes the agent once.
            "turn": 1 if checked["answered"] else None,
        }
        if checked["answered"] and checked["answer"] is None and not checked["content"]:
            done["error"] = TURN_NOT_KEPT
        if not checked["answered"] and not problems:
            # The request ended before the agent answered: nothing of the agent's to commit.
            done["commit"] = done["integrity"] = "none"
        elif problems:
            done["integrity"] = "red"
            for p in problems:
                logger.warning(f"Conversation request {n}: {p}")
        elif checked["uncommitted"]:
            done["integrity"] = "red"
        elif checked["token"]:
            # Served for an agent with token access: the Construct recorded R and its
            # calls for an agent outside ATP, so no other party can verify them
            # (HOSTED.md, "integrity": "neutral"). Not a problem; not flagged.
            done["integrity"] = "neutral"
        elif checked["verified"]:
            done["integrity"] = "green"
        else:
            done["integrity"] = "amber"
        cache[key] = (done, checked["content"])
        return {**item, **done}, checked["content"]

    async def _tool(self, use: dict[str, Any], *, verify: bool) -> dict[str, Any]:
        construct = self.construct
        use_id = use.get("task_id", "")
        state = construct.commit_state(use_id) or {}
        tool: dict[str, Any] = {
            "name": use.get("tool") or use.get("cmd") or "tool",
            "detail": "",
            "server": use.get("cmd") or "",
            "at": _rfc3339(use.get("used_at")),
            "state": "running",
            "request": "",
            "result": None,
            "note": None,
            "kind": "carried",
        }
        if use.get("token") is not None:
            # A call made with a token (``serve_token`` notes the agent's label in R's
            # record): recorded by the Construct for an agent outside ATP, so no other
            # party can verify it (HOSTED.md, "integrity": "neutral").
            tool["integrity"] = "neutral"
        if state.get("state") not in (COMMITTED, PENDING):
            return tool
        try:
            proof = await construct.proofs.get_record(use_id)
        except ATPError:
            proof = None
        if proof is None:
            return tool
        parts = ((proof.get("invocation") or {}).get("input") or {}).get("parts") or []
        call = parts[-1] if parts else {}
        arguments = _tool_arguments(call)
        if arguments is not None:
            tool["request"] = _short(arguments, 4000)
            if isinstance(arguments, dict) and arguments:
                tool["detail"] = _short(next(iter(arguments.values())), 60)
        outcome = proof.get("outcome") or {}
        response = (outcome.get("result") or {}).get("response")
        content = response.get("content") if isinstance(response, dict) else None
        if isinstance(content, list):
            text = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
            tool["result"] = _short(text, 4000)
        elif response is not None:
            tool["result"] = _short(response, 4000)
        if outcome.get("status") == "error":
            tool["state"] = "failed"
            tool["note"] = _short((outcome.get("error") or {}).get("message") or "failed", 200)
        else:
            tool["state"] = "committed" if state.get("state") == COMMITTED else "done"
        if verify and state.get("state") == COMMITTED:
            problem = await self._verify_own(use_id, proof)
            if problem:
                tool["_problem"] = f"the record of a tool ({use_id}): {problem}"
        return tool

    async def _commit_of(self, system_uri: str, task_id: str) -> Any:
        """A commit at the Exchange (a commit does not change once made: kept)."""
        key = (system_uri, task_id)
        if key in self._commits:
            return self._commits[key]
        commit = await self.construct.read_agent_commit(system_uri, task_id, until=0)
        if commit is not None:
            if len(self._commits) > 10_000:
                self._commits.clear()
            self._commits[key] = commit
        return commit

    async def _verify_own(self, task_id: str, proof: dict[str, Any]) -> str | None:
        """A Proof of the Construct's against its commit; why not, or ``None``."""
        commit = await self._commit_of(self.construct.system_uri, task_id)
        if commit is None:
            return None  # not committed yet: pending, not a mismatch
        ok, message = verify_proof(proof, commit.proof_sketch)
        return None if ok else message

    # -- transcripts ---------------------------------------------------------

    def _transcript_key(self, conversation_id: str, n: int) -> str:
        return f"{self.construct.proofs.prefix}{TRANSCRIPT_DIR}{conversation_id}/{n}.json"

    def _store_transcript(self, conversation_id: str, n: int, transcript: dict[str, Any]) -> None:
        data = json.dumps(transcript, ensure_ascii=False).encode("utf-8")
        key = self._transcript_key(conversation_id, n)
        ttl = self.construct._ttl()
        until = datetime.fromtimestamp(self._now(), tz=UTC) + timedelta(seconds=ttl)
        version: str | None = None
        try:
            version = self.construct.objects.put(key, data, retain_until=until)
        except ConditionFailedError:
            logger.warning(f"The transcript of request {n} exists already; kept as it is")
            return
        try:
            self.kv.put(
                f"{TRANSCRIPT_KEY}{conversation_id}:{n}",
                {
                    "key": key,
                    "version": version,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "retain_until": until.timestamp(),
                },
                expect=None,
                expires_at=until.timestamp(),
            )
        except ConditionFailedError:
            pass

    def _read_transcript(
        self, conversation_id: str, n: int
    ) -> tuple[dict[str, Any] | None, str | None]:
        """The stored transcript of a request and why it cannot be trusted (or ``None``)."""
        item = self.kv.get(f"{TRANSCRIPT_KEY}{conversation_id}:{n}")
        if item is None:
            return None, None
        index = item.value
        try:
            stored = self.construct.objects.read(index["key"], version=index.get("version"))
        except Exception as e:  # noqa: BLE001 - an object that cannot be read is missing
            logger.warning(f"The transcript of request {n} cannot be read: {type(e).__name__}")
            return None, None
        if stored is None:
            return None, None
        if hashlib.sha256(stored.data).hexdigest() != index.get("sha256"):
            return None, "the stored transcript is not the one written"
        try:
            value = parse_json(stored.data)
        except ValueError:
            return None, "the stored transcript is not JSON"
        return (value if isinstance(value, dict) else None), None

    async def _checked(
        self,
        conversation: dict[str, Any],
        entry: dict[str, Any],
        record: dict[str, Any],
    ) -> dict[str, Any]:
        """
        A complete request read back and verified (the Construct as verifier of record):
        ``R``'s Proof against its commit; the agent's answer, which ``R``'s outcome
        records as received, against the agent Task's commit (an ATP agent); the
        integrity ``R`` records for the agent's Task. Returns ``{request, answer,
        answered, committed, verified, uncommitted, token, error, problems, content}``;
        ``token`` is true for a request served for an agent with token access, as ``R``'s
        own record of its agent says (no DID).
        """
        construct = self.construct
        n, task_id = int(entry["n"]), str(entry["task_id"])
        agent = AgentTarget(**record["agent"]) if record.get("agent") else None
        transcript, problem = self._read_transcript(conversation["id"], n)
        result: dict[str, Any] = {
            "request": transcript.get("text") if transcript else None,
            "answer": None,
            "answered": False,
            "committed": False,
            "verified": False,
            "uncommitted": False,
            "token": False,
            "error": None,
            "problems": [problem] if problem else [],
            "content": transcript is not None,
            "recorded": False,
        }
        proof = await construct.proofs.get_record(task_id)
        if proof is None and transcript is None:
            return result
        if proof is not None:
            result["content"] = True
            if construct.is_committed(task_id):
                problem = await self._verify_own(task_id, proof)
                if problem:
                    result["problems"].append(f"the record of the request: {problem}")
        outcome = (proof or {}).get("outcome") or {}
        if transcript is not None and proof is not None:
            kept = transcript.get("outcome")
            if kept is not None and hash_with_prefix(kept) != hash_with_prefix(outcome):
                result["problems"].append("the transcript is not the answer the record holds")
        if proof is None:
            outcome = transcript.get("outcome") if transcript else {}
            outcome = outcome or {}
        # Whether R's outcome is known yet: R's record closes just before its Proof is
        # stored and the request's transcript written; until then nothing is decided.
        result["recorded"] = bool(outcome)
        response = (outcome.get("result") or {}).get("response")
        error = outcome.get("error") if outcome.get("status") == "error" else None
        result["error"] = _request_error(error) if error else None
        if response is None:
            return result
        result["answered"] = True
        context = response_context(response)
        answered_outcome = context.get("outcome") if isinstance(context, dict) else None
        result["answer"] = _answer_of(answered_outcome) or _answer_of(outcome)
        dependencies = [d for d in (proof or {}).get("dependencies") or []]
        if agent is None or agent.did is None:
            # An agent with token access: R records its answer; committed with R.
            result["token"] = True
            result["committed"] = construct.is_committed(task_id)
            result["verified"] = result["committed"] and not result["problems"]
            return result
        meta = (context or {}).get("atp_metadata") or {}
        agent_task = meta.get("responder_task_id")
        found = next((d for d in dependencies if d.get("task_id") == agent_task), None)
        integrity = _integrity(found)
        if found is None:
            result["problems"].append("the record of the request does not list the agent's Task")
            return result
        commit = await self._commit_of(str(found.get("system_uri")), str(agent_task))
        if commit is None:
            if integrity == "compromised":
                # The agent answered without committing its Task (§8.2); R lists it as
                # compromised and records the answer, committed with R.
                result["uncommitted"] = True
                result["committed"] = construct.is_committed(task_id)
            return result
        result["committed"] = True
        try:
            if hash_with_prefix(answered_outcome) != commit.proof_sketch.cryptography.outcome_hash:
                result["problems"].append("the answer does not match the agent's commit")
        except Exception:  # noqa: BLE001 - no canonical form: cannot match
            result["problems"].append("the answer has no canonical form")
        if integrity == "compromised":
            result["problems"].append("the Construct found the agent's answer compromised")
        result["verified"] = not result["problems"] and integrity == "verified"
        return result

    # -- long poll ---------------------------------------------------------

    async def _long_poll(self, conversation_id: str, request: HttpRequest) -> dict[str, Any]:
        query = parse_qs(request.query or "")
        try:
            known = int((query.get("known") or ["-1"])[0])
        except ValueError:
            raise _InvalidError() from None
        await self._reconcile(conversation_id)
        key = CONVERSATION_KEY + conversation_id
        if known != -1:
            wake = self.construct.listen(key)
            try:
                until = time.monotonic() + LONG_POLL_SECONDS
                while True:
                    item = self.kv.get(key)
                    if item is None or int(item.value.get("version", 0)) != known:
                        break
                    remaining = until - time.monotonic()
                    if remaining <= 0:
                        cached = self._views.get(conversation_id)
                        if cached is not None and cached[0] == known:
                            return cached[1]
                        break
                    try:
                        await asyncio.wait_for(wake.wait(), timeout=min(POLL_SECONDS, remaining))
                    except TimeoutError:
                        pass
                    wake.clear()
                    await self._reconcile(conversation_id)
            finally:
                self.construct.unlisten(key, wake)
        view = await self.view(conversation_id)
        if len(self._views) > 1000:
            self._views.clear()
        self._views[conversation_id] = (int(view["version"]), view)
        return view

    async def _reconcile_all(self, principal: str) -> None:
        for entry in self._list(principal)[:LIST_LIMIT]:
            record = self._conversation(entry["id"])
            if record is not None and record.get("status") == "working":
                await self._reconcile(entry["id"])

    async def _reconcile(self, conversation_id: str) -> None:
        """
        A conversation whose request ended elsewhere (an instance stopped): once its
        Task ``R`` is committed (by the recovery of its stream or its deadline event), or
        the request ended before ``R`` was opened, the conversation is idle again. An
        ``R`` left open past its deadline by a process that stopped is closed here, as
        interrupted.
        """
        conversation = self._conversation(conversation_id)
        if conversation is None or conversation.get("status") != "working":
            return
        if any(t.get_name() == f"conversation-{conversation_id}" for t in self.running):
            return  # this process runs the request: it records its end itself
        entries = conversation.get("requests") or []
        entry = entries[-1] if entries else {}
        task_id = entry.get("task_id")
        now = self._now()
        if task_id:
            record = self.construct.task_record(task_id) or {}
            if record.get("state") == OPEN:
                if now <= float(record.get("deadline") or 0) + RECOVERY_GRACE_SECONDS:
                    return
                await self._recover(task_id)
        elif now <= float(entry.get("started_at") or 0) + self._request_seconds() + (
            RECOVERY_GRACE_SECONDS
        ):
            return  # the request may still be opening its Task
        self._update(conversation_id, lambda c: {**c, "status": "idle", "live": None})

    async def _recover(self, task_id: str) -> None:
        """Commit an ``R`` a stopped process left open, as interrupted (§7.8)."""
        try:
            if await self.construct.recover_stream(task_id):
                return
            await self.construct.close_task(
                task_id,
                None,
                error={"code": "stream_interrupted", "message": "the Construct stopped"},
            )
        except (ServeError, ATPError) as e:
            logger.warning(f"Recovering request {task_id} failed: {e}")

    # -- requests ----------------------------------------------------------

    def _request_seconds(self) -> float:
        """The deadline of one request: at most the stream lease (§7.8)."""
        return min(self.config.request_seconds, self.construct.settings.stream_lease_seconds)

    async def _request(self, principal: str, body: Any) -> HttpResponse:
        """``POST turns``: one request of the principal, one Task ``R`` (§8.5)."""
        if not isinstance(body, dict) or not isinstance(body.get("text"), str):
            raise _InvalidError()
        text = body["text"]
        if len(text) > MAX_TEXT:
            raise _TooLongError()
        if not text.strip():
            raise _InvalidError()
        conversation_id = body.get("conversation_id")
        agent: ConversationAgent | None
        if conversation_id is None:
            agent = self.config.agents[0] if self.config.agents else None
            if agent is None:
                return self._error(503, "not_serving")
            conversation_id = secrets.token_urlsafe(18)
            now = self._now()
            title = _short(" ".join(text.split()), TITLE_LENGTH)
            self.kv.put(
                CONVERSATION_KEY + conversation_id,
                {
                    "id": conversation_id,
                    "principal": principal,
                    "agent": 0,
                    "title": title,
                    "created_at": now,
                    "updated_at": now,
                    "version": 1,
                    "status": "idle",
                    "requests": [],
                    "live": None,
                },
                expect=None,
            )
            self._touch_list(principal, conversation_id, title)
        else:
            if not isinstance(conversation_id, str) or not ID_PATTERN.match(conversation_id):
                raise _InvalidError()
            await self._reconcile(conversation_id)
            conversation = self._conversation(conversation_id)
            if conversation is None or conversation.get("principal") != principal:
                return self._error(404, "not_found")
            if conversation.get("status") == "working":
                return self._error(409, "busy")
            agent = self._agent(conversation)
            if agent is None:
                return self._error(503, "not_serving")
        started = self._now()
        busy = False

        def begin(c: dict[str, Any]) -> dict[str, Any]:
            nonlocal busy
            if c.get("status") == "working":
                busy = True
                return c
            entries = [*(c.get("requests") or [])]
            entries.append(
                {"n": len(entries) + 1, "task_id": None, "started_at": started, "request": text}
            )
            return {
                **c,
                "requests": entries,
                "status": "working",
                "live": {"n": len(entries), "preview": ""},
            }

        updated = self._update(conversation_id, begin)
        if busy:
            return self._error(409, "busy")
        entries = updated["requests"]
        n = int(entries[-1]["n"])
        # §8.5: the next Task of a conversation relies on, and lists, the one before.
        continues = next(
            (e.get("task_id") for e in reversed(entries[:-1]) if e.get("task_id")), None
        )
        if continues is not None:
            earlier = self.construct.task_record(continues) or {}
            if earlier.get("state") != CLOSED:
                continues = None
        self._touch_list(principal, conversation_id, updated.get("title") or "")
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        runner = asyncio.ensure_future(
            self._run(conversation_id, n, agent, principal, text, continues, queue)
        )
        runner.set_name(f"conversation-{conversation_id}")
        self.running.add(runner)
        runner.add_done_callback(self.running.discard)
        first = await self.view(conversation_id)
        headers = {
            "content-type": "text/event-stream",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "x-accel-buffering": "no",
        }
        return HttpResponse(200, b"", headers, stream=self._stream(conversation_id, first, queue))

    async def _stream(
        self, conversation_id: str, first: dict[str, Any], queue: asyncio.Queue[tuple[str, int]]
    ) -> AsyncGenerator[bytes]:
        """The request's stream of views. Closing it (the principal went away) does not
        stop the request: it runs on in ``_run``."""
        cache: dict[Any, Any] = {}
        yield _sse("view", first)
        sent = int(first["version"])
        last = time.monotonic()
        while True:
            try:
                kind, version = await asyncio.wait_for(queue.get(), timeout=KEEPALIVE_SECONDS)
            except TimeoutError:
                yield b": keepalive\n\n"
                continue
            # Coalesce what came meanwhile: one view per 40 ms at most.
            while not queue.empty():
                more = queue.get_nowait()
                if more[0] == "end":
                    kind = "end"
                version = max(version, more[1])
            wait = VIEW_INTERVAL - (time.monotonic() - last)
            if wait > 0:
                await asyncio.sleep(wait)
                while not queue.empty():
                    more = queue.get_nowait()
                    if more[0] == "end":
                        kind = "end"
            view = await self.view(conversation_id, cache=cache)
            if int(view["version"]) != sent:
                yield _sse("view", view)
                sent = int(view["version"])
                last = time.monotonic()
            if kind == "end":
                yield _sse("end", {"conversation_id": conversation_id, "version": sent})
                return

    async def _run(
        self,
        conversation_id: str,
        n: int,
        agent: ConversationAgent,
        principal: str,
        text: str,
        continues: str | None,
        queue: asyncio.Queue[tuple[str, int]],
    ) -> None:
        """Run the request to its end and record it, whatever becomes of its stream."""
        construct = self.construct
        preview: list[str] = []
        dirty = False
        last_write = 0.0
        final: dict[str, Any] | None = None
        opened_id: str | None = None
        watcher: asyncio.Task[Any] | None = None

        def write_live(force: bool = False) -> None:
            nonlocal dirty, last_write
            if not dirty and not force:
                return
            shown = "".join(preview)[-PREVIEW_LIMIT:]
            updated = self._update(
                conversation_id,
                lambda c: (
                    {**c, "live": {"n": n, "preview": shown}}
                    if (c.get("live") or {}).get("n") == n
                    else c
                ),
            )
            dirty = False
            last_write = time.monotonic()
            queue.put_nowait(("view", int(updated["version"])))

        async def flush() -> None:
            # A preview not yet stored is stored within PREVIEW_INTERVAL.
            while True:
                await asyncio.sleep(PREVIEW_INTERVAL)
                if dirty:
                    write_live()

        async def watch(task_id: str) -> None:
            # A call admitted or committed within R changes the view's tools.
            wake = construct.listen(task_id)
            try:
                while True:
                    await wake.wait()
                    wake.clear()
                    write_live(force=True)
            finally:
                construct.unlisten(task_id, wake)

        def on_open(opened: Any) -> None:
            nonlocal opened_id, watcher
            opened_id = opened.task_id

            def named(c: dict[str, Any]) -> dict[str, Any]:
                entries = [
                    {**e, "task_id": opened.task_id} if int(e["n"]) == n else e
                    for e in c.get("requests") or []
                ]
                return {**c, "requests": entries}

            self._update(conversation_id, named)
            watcher = asyncio.ensure_future(watch(opened.task_id))

        flusher = asyncio.ensure_future(flush())
        deadline = datetime.fromtimestamp(self._now() + self._request_seconds(), tz=UTC)
        try:
            events = construct.run_task_stream(
                agent.target,
                text,
                list(agent.grants),
                deadline=deadline,
                continues=continues,
                classification=CONVERSATION_CLASSIFICATION,
                principal=principal,
                on_open=on_open,
            )
            try:
                async for event in events:
                    if "message" in event:
                        piece = _delta(event.get("message"))
                        if piece:
                            preview.append(piece)
                            dirty = True
                        if time.monotonic() - last_write >= PREVIEW_INTERVAL:
                            write_live()
                    elif "atp_metadata" in event:
                        final = event
            finally:
                await events.aclose()
        except Exception:
            logger.exception(f"Request {n} of a conversation failed")
        finally:
            flusher.cancel()
            if watcher is not None:
                watcher.cancel()
            await asyncio.gather(
                flusher, *([watcher] if watcher is not None else []), return_exceptions=True
            )
        try:
            if final is not None and opened_id is not None:
                proof = await construct.proofs.get_record(opened_id)
                # R's Proof is stored just before its commit; while that commit waits (the
                # platform could not be reached, or a call's commit is still held), the
                # outcome is the one the final event carries, which R records.
                outcome = proof.get("outcome") if proof is not None else final.get("outcome")
                self._store_transcript(
                    conversation_id,
                    n,
                    {"v": 2, "task_id": opened_id, "text": text, "outcome": outcome},
                )
                if not construct.is_committed(opened_id):
                    waiter = asyncio.ensure_future(self._await_commit(conversation_id, opened_id))
                    self._pending.add(waiter)
                    waiter.add_done_callback(self._pending.discard)

            def end(c: dict[str, Any]) -> dict[str, Any]:
                entries = [
                    {k: v for k, v in e.items() if k != "request"}
                    if int(e["n"]) == n and final is not None
                    else e
                    for e in c.get("requests") or []
                ]
                if not entries or int(entries[-1]["n"]) != n:
                    return {**c, "requests": entries}
                return {**c, "requests": entries, "status": "idle", "live": None}

            updated = self._update(conversation_id, end)
            queue.put_nowait(("view", int(updated["version"])))
            queue.put_nowait(("end", int(updated["version"])))
        except Exception:
            logger.exception(f"Recording request {n} of a conversation failed")
            queue.put_nowait(("end", 0))

    async def _await_commit(self, conversation_id: str, task_id: str) -> None:
        """A request that ended with ``R``'s commit pending: once ``R`` is committed (in
        this process; at most the stream lease), the conversation's version changes, so
        that a page waiting on it shows the request committed."""
        construct = self.construct
        wake = construct.listen(task_id)
        until = time.monotonic() + construct.settings.stream_lease_seconds
        try:
            while not construct.is_committed(task_id):
                remaining = until - time.monotonic()
                if remaining <= 0:
                    return
                try:
                    await asyncio.wait_for(wake.wait(), timeout=min(POLL_SECONDS * 5, remaining))
                except TimeoutError:
                    pass
                wake.clear()
            self._update(conversation_id, lambda c: c)
        except Exception:  # noqa: BLE001 - the view is read again on the next request
            logger.exception(f"Waiting for the commit of request {task_id} failed")
        finally:
            construct.unlisten(task_id, wake)

    # -- stop ----------------------------------------------------------------

    async def _stop(self, conversation_id: str) -> None:
        """Stop the request under way: ``Construct.stop_task`` on its ``R`` (any instance)."""
        conversation = self._conversation(conversation_id) or {}
        entries = conversation.get("requests") or []
        if conversation.get("status") == "working" and entries and entries[-1].get("task_id"):
            self.construct.stop_task(str(entries[-1]["task_id"]))


class ConversationNotFoundError(ATPError):
    """No such conversation."""


class _TooLongError(Exception):
    pass


class _InvalidError(Exception):
    pass


def _sse(event: str, value: Any) -> bytes:
    return f"event: {event}\ndata: {json.dumps(value, ensure_ascii=False)}\n\n".encode()


def _request_error(error: Any) -> str:
    """The page's words for the error ``R`` records."""
    code = error.get("code") if isinstance(error, dict) else None
    if code == STOPPED:
        return TURN_STOPPED
    if code == "agent_unavailable":
        return TURN_UNREACHABLE
    if code in ("stream_interrupted", "deadline_exceeded"):
        return TURN_INTERRUPTED
    return TURN_FAILED


def _integrity(dependency: Any) -> str | None:
    """The Integrity evaluation of a dependency entry as recorded, if any."""
    if not isinstance(dependency, dict):
        return None
    for evaluation in dependency.get("evaluations") or []:
        if isinstance(evaluation, dict) and evaluation.get("evaluation_type") == "integrity":
            result = evaluation.get("evaluation_result")
            return str(result) if result is not None else None
    return None


def conversations_from_env(
    construct: Construct, env: Mapping[str, str] | None = None
) -> Conversations | None:
    """The conversation page of ``construct`` as the environment configures it, if any."""
    config = ConversationConfig.from_env(os.environ if env is None else env, construct)
    return Conversations(construct, config) if config is not None else None


__all__ = [
    "CONTRACT",
    "ConversationAgent",
    "ConversationConfig",
    "Conversations",
    "GrantError",
    "conversations_from_env",
    "verify_grant",
]
