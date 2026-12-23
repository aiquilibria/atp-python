"""
The conversation page of a hosted Construct and its API — the server side of the
contract ``conversation_ui/HOSTED.md`` (version 1), vendored from aiquilibria-desktop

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
``POST …/api/turns``                        ``{"conversation_id", "text"}``: one turn,
                                            streamed as ``text/event-stream`` views and
                                            ``end``
``POST …/api/conversations/{id}/stop``      stops the turn under way (202)
``POST …/api/conversations/{id}/close``     closes and commits the session (202)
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

**A conversation** is a chain of sessions (``atp.construct.sessions``, spec §8.5) of one
principal with the Construct's agent: ``R_1``, then, once ``R_1`` is closed (idle, full,
or by the principal), ``R_2`` continuing it (``R_1`` first among its dependencies). Its
record (``conversation:<id>``), the principal's list (``conversations-of:<sub>``), and
the view's version live in the key-value store; a turn runs inside the ``POST turns``
request that streams it, and nothing is kept in memory between requests: any request
rebuilds the view from storage.

**The transcript.** ``R`` records no conversation content for an ATP agent. So that the
page can show what was said, the Construct stores, per turn, what it sent and received
— the request as sent, the agent's answer with its response context and outcome as
received, and the uses of the turn — as an object in the organization's own object
store beside its Proofs (``<proof prefix>conversations/<id>/<n>.json``, retained as long
as a Proof), with its SHA-256 in the key-value store. Each time it reads a turn back,
it verifies it: the object's hash, the agent Task's ``outcome_hash`` and ``proof_hash``
at the Exchange, each use's Proof against its commit, and ``R``'s index once committed;
a turn whose object is gone is read from the agent by a Challenge (§12.2) and verified
the same way. A record that does not match turns the turn's integrity red and flags the
conversation.

**A turn's icons and number.** A turn in which the agent answered without committing its
Task (§8.5, "An agent Task that is not committed": ``R`` records its answer) has
``uncommitted: true`` and a red integrity icon (the agent broke the rule of §8.1; ``R``'s
record of the answer is checked as any record, and the conversation is flagged only if a
record does not match). A turn that ended before the agent answered, with no agent Task
and nothing recorded, has nothing to commit: both icons ``none``, final. ``turn`` is the
turn's number in its session's record (the position of its agent Task among those ``R``
lists, as the console's Task tree numbers them; for an agent with token access, of its
answer among those ``R`` records), or ``null`` for a turn that has none.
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
from atp.construct.runtime import COMMITTED, PENDING, AgentTarget, Grant, TokenAccess
from atp.construct.sessions import (
    ANSWERED,
    INTERRUPTED,
    RUNNING,
    SESSION_CLASSIFICATION,
    STOPPED,
    SessionBusyError,
    SessionClosedError,
    SessionError,
    SessionFullError,
    SessionNotFoundError,
    check_session_index,
)
from atp.core.exceptions import ATPCredentialRequiredError, ATPError
from atp.core.hashing import canonical_json, compute_proof_hash, hash_with_prefix, parse_json
from atp.core.identity import RegisteredKey, parse_key_list, system_uri_from_did
from atp.core.keys import b64url_decode
from atp.core.verification import verify_proof

if TYPE_CHECKING:
    from atp.construct.runtime import Construct

logger = logging.getLogger(__name__)

CONTRACT = 1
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
    "busy": "The agent is working on this turn. Wait for its answer, or stop it.",
    "closing": "The conversation is being closed.",
    "too_long": "The request is too long.",
    "agent_unreachable": "The agent could not be reached.",
    "not_serving": "The Construct is not serving now.",
}
TURN_STOPPED = "The turn was stopped."
TURN_INTERRUPTED = "The turn was interrupted before the agent answered."
TURN_UNREACHABLE = "The agent could not be reached."
TURN_FAILED = "The agent's answer could not be recorded."
TURN_NOT_KEPT = "This turn's content is no longer kept; only its record remains."


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConversationAgent:
    """The agent a conversation is held with, as the principal knows it (``name``),
    and the capability each session gives it (``grants``)."""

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
    idle_seconds: float | None = None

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


def _index_entry(construct: Any, session_id: str, turn: dict[str, Any]) -> dict[str, Any]:
    """A turn as ``R``'s index records it (``check_session_index``)."""
    task = turn.get("agent_task") or {}
    if turn.get("uncommitted"):
        answer = construct.sessions.answer(session_id, int(turn["seq"])) or {}
        entry: dict[str, Any] = {
            "system_uri": task.get("system_uri")
            or system_uri_from_did(construct.sessions._record(session_id)["agent"]["did"]),
            "outcome": answer.get("outcome"),
        }
        if task.get("task_id"):
            entry["task_id"] = task["task_id"]
        return entry
    return {
        "system_uri": task["system_uri"],
        "task_id": task["task_id"],
        "proof_hash": turn.get("proof_hash"),
    }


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
        """Wait for the turns this process runs (a per-request host must not end the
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

    def _record_url(self, session_id: str | None) -> str | None:
        base = self.config.console_url
        if not base or not session_id:
            return None
        try:
            return f"{base}/constructs/{self.construct.system_id}/tasks/{session_id}"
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
                return await self._turn(principal, self._body(request))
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
                if segments[2:] == ["close"] and method == "POST":
                    return await self._close(conversation_id)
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
                raise SessionNotFoundError(f"no conversation {conversation_id}")
            updated = change(dict(item.value))
            updated["version"] = int(item.value.get("version", 0)) + 1
            updated["updated_at"] = self._now()
            try:
                self.kv.put(key, updated, expect=item.version)
            except ConditionFailedError:
                continue
            self.construct.notify(key)
            return updated
        raise SessionBusyError(f"the record of conversation {conversation_id} stayed contended")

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
        The conversation's view (HOSTED.md, "The view"), built from storage. Each turn
        that is complete is read back from the transcript and verified (``cache``, within
        one stream, keeps what was verified for the turns that no longer change).
        """
        cache = cache if cache is not None else {}
        conversation = self._conversation(conversation_id)
        if conversation is None:
            raise SessionNotFoundError(conversation_id)
        construct = self.construct
        items: list[dict[str, Any]] = []
        flagged = False
        kept_any = False
        missing_all = True
        sessions = list(conversation.get("sessions") or [])
        by_session: dict[str, list[dict[str, Any]]] = {}
        for entry in conversation.get("turns") or []:
            by_session.setdefault(entry["session"], []).append(entry)
        for i, session_id in enumerate(sessions):
            record = construct.task_record(session_id) or {}
            if i > 0:
                previous = construct.task_record(sessions[i - 1]) or {}
                at = previous.get("closed_at") or record.get("opened_at")
                items.append({"kind": "divider", "at": _rfc3339(at)})
            number = 0
            for entry in by_session.get(session_id, []):
                item, content = await self._turn_item(conversation, entry, record, cache)
                recorded = item.pop("_recorded", False)
                if recorded:
                    number += 1
                item["turn"] = number if recorded else None
                flagged = flagged or (item["integrity"] == "red" and not item["uncommitted"])
                if not item["working"]:
                    kept_any = kept_any or content
                    missing_all = missing_all and not content
                items.append(item)
        latest = sessions[-1] if sessions else None
        status = conversation.get("status") or "idle"
        complete = [i for i in items if i["kind"] == "turn" and not i["working"]]
        return {
            "id": conversation_id,
            "construct_id": self.config.construct_id,
            "version": int(conversation.get("version", 0)),
            "title": conversation.get("title") or "",
            "status": status,
            "flagged": flagged,
            "record_only": bool(complete) and missing_all and not kept_any,
            "notice": None,
            "notice_code": None,
            "record_url": self._record_url(latest),
            "items": items,
        }

    async def _turn_item(
        self,
        conversation: dict[str, Any],
        entry: dict[str, Any],
        record: dict[str, Any],
        cache: dict[Any, Any],
    ) -> tuple[dict[str, Any], bool]:
        construct = self.construct
        session_id, seq, n = entry["session"], int(entry["seq"]), int(entry["n"])
        turn = construct.sessions.turn_record(session_id, seq) or {
            "seq": seq,
            "state": RUNNING,
            "started_at": entry.get("started_at"),
            "uses_from": len(record.get("uses") or []),
        }
        working = turn.get("state") == RUNNING
        live = conversation.get("live") or {}
        started = float(turn.get("started_at") or entry.get("started_at") or 0)
        ended = turn.get("ended_at")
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
            "record_url": self._record_url(session_id),
        }
        uses = record.get("uses") or []
        if working:
            use_entries = uses[int(turn.get("uses_from", 0)) :]
            item["tools"] = [await self._tool(u, verify=False) for u in use_entries]
            return item, True
        key = ("turn", session_id, seq, construct.is_committed(session_id))
        if key in cache:
            cached = cache[key]
            return {**item, **cached[0]}, cached[1]
        ids = list(turn.get("uses") or [])
        by_id = {u["task_id"]: u for u in uses}
        tools = [await self._tool(by_id.get(u, {"task_id": u}), verify=True) for u in ids]
        checked = await self._checked_turn(conversation, entry, record, turn)
        problems = checked["problems"] + [t.pop("_problem") for t in tools if t.get("_problem")]
        for t in tools:
            t.pop("_problem", None)
        done: dict[str, Any] = {
            "tools": tools,
            "request": checked["request"] if checked["request"] is not None else item["request"],
            "answer": checked["answer"],
            "error": _turn_error(turn) if checked["answer"] is None else None,
            "commit": "green" if checked["committed"] else "amber",
        }
        if checked["answer"] is None and not checked["content"] and turn.get("state") == ANSWERED:
            done["error"] = TURN_NOT_KEPT
        token = record.get("agent", {}).get("token") is not None
        if token:
            done["_recorded"] = construct.sessions.answer(session_id, seq) is not None
        else:
            done["_recorded"] = bool(turn.get("agent_task"))
        nothing = (
            not token
            and not turn.get("agent_task")
            and not turn.get("uncommitted")
            and turn.get("state") != ANSWERED
        )
        if turn.get("uncommitted"):
            # The agent answered without committing its Task; R records the answer.
            done["uncommitted"] = True
        if nothing and not problems:
            # The turn ended before the agent answered: nothing to commit, final.
            done["commit"] = done["integrity"] = "none"
        elif problems:
            done["integrity"] = "red"
            for p in problems:
                logger.warning(f"Conversation turn {n}: {p}")
        elif turn.get("uncommitted"):
            done["integrity"] = "red"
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
        commit = await self.construct.sessions._agent_commit(system_uri, task_id, wait=0)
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
            logger.warning(f"The transcript of turn {n} exists already; kept as it is")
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
        """The stored transcript of a turn and why it cannot be trusted (or ``None``)."""
        item = self.kv.get(f"{TRANSCRIPT_KEY}{conversation_id}:{n}")
        if item is None:
            return None, None
        index = item.value
        try:
            stored = self.construct.objects.read(index["key"], version=index.get("version"))
        except Exception as e:  # noqa: BLE001 - an object that cannot be read is missing
            logger.warning(f"The transcript of turn {n} cannot be read: {type(e).__name__}")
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

    async def _checked_turn(
        self,
        conversation: dict[str, Any],
        entry: dict[str, Any],
        record: dict[str, Any],
        turn: dict[str, Any],
    ) -> dict[str, Any]:
        """
        A complete turn read back and verified (the Construct as verifier of record):
        its transcript against the commits, or the agent's Proof by a Challenge when
        the transcript is gone. Returns ``{request, answer, outcome, committed,
        verified, problems, content}``.
        """
        construct = self.construct
        n, session_id = int(entry["n"]), entry["session"]
        agent = AgentTarget(**record["agent"]) if record.get("agent") else None
        transcript, problem = self._read_transcript(conversation["id"], n)
        result: dict[str, Any] = {
            "request": transcript.get("text") if transcript else None,
            "answer": None,
            "outcome": None,
            "invocation": None,
            "committed": False,
            "verified": False,
            "problems": [problem] if problem else [],
            "content": transcript is not None,
        }
        session_proof = None
        if construct.is_committed(session_id):
            session_proof = await construct.proofs.get_record(session_id)
            if session_proof is not None:
                problem = await self._verify_own(session_id, session_proof)
                if problem:
                    result["problems"].append(f"the session's record: {problem}")
        if agent is not None and agent.did is not None and turn.get("uncommitted"):
            return self._checked_uncommitted(session_id, turn, session_proof, result)
        if agent is not None and agent.did is not None:
            task = turn.get("agent_task")
            if not task:
                return result
            outcome = transcript.get("outcome") if transcript else None
            if transcript is not None and transcript.get("agent_task", {}).get(
                "task_id"
            ) != task.get("task_id"):
                result["problems"].append("the transcript is of another agent Task")
            commit = await self._commit_of(task["system_uri"], task["task_id"])
            if outcome is None and not result["problems"]:
                # The transcript is gone: the agent's own Proof, by a Challenge.
                try:
                    proof = await construct.sessions._challenge(
                        agent.did, task["task_id"], session_id
                    )
                    if commit is not None:
                        ok, message = verify_proof(proof, commit.proof_sketch)
                        if not ok:
                            result["problems"].append(f"the agent's Proof: {message}")
                    outcome = proof.get("outcome")
                    result["invocation"] = proof.get("invocation")
                    result["content"] = True
                except (ATPError, ValueError, KeyError, OSError) as e:
                    logger.warning(
                        f"The agent's Proof of turn {n} cannot be read: {type(e).__name__}"
                    )
                except Exception as e:  # noqa: BLE001 - httpx errors and the like
                    logger.warning(
                        f"The agent's Proof of turn {n} cannot be read: {type(e).__name__}"
                    )
            result["outcome"] = outcome
            if outcome is not None:
                result["answer"] = _answer_of(outcome)
            if commit is None:
                return result
            result["committed"] = True
            sketch = commit.proof_sketch
            proof_hash = compute_proof_hash(sketch)
            if outcome is not None:
                try:
                    if hash_with_prefix(outcome) != sketch.cryptography.outcome_hash:
                        result["problems"].append("the answer does not match the agent's commit")
                except Exception:  # noqa: BLE001 - no canonical form: cannot match
                    result["problems"].append("the answer has no canonical form")
            if turn.get("proof_hash") is not None and turn["proof_hash"] != proof_hash:
                result["problems"].append("the agent's commit is not the one recorded at the turn")
            if session_proof is not None:
                index = (session_proof.get("outcome") or {}).get("result", {}).get("response", {})
                tasks = index.get("tasks") if isinstance(index, dict) else None
                entry_found = next(
                    (
                        t
                        for t in tasks or []
                        if isinstance(t, dict) and t.get("task_id") == task["task_id"]
                    ),
                    None,
                )
                if entry_found is None or entry_found.get("proof_hash") != proof_hash:
                    result["problems"].append(
                        "the session's record does not name this turn's commit"
                    )
                elif construct.sessions.turns(session_id):
                    turns = [
                        _index_entry(construct, session_id, t)
                        for t in construct.sessions.turns(session_id)
                        if t.get("uncommitted") or (t.get("agent_task") and t.get("proof_hash"))
                    ]
                    why = check_session_index(session_proof, turns)
                    if why:
                        result["problems"].append(f"the session's index: {why}")
            integrity = (turn.get("verification") or {}).get("integrity")
            if integrity == "compromised":
                result["problems"].append("the Construct found the agent's answer compromised")
            result["verified"] = (
                not result["problems"] and outcome is not None and integrity in ("verified", None)
            )
            return result
        # An agent with token access: R records its answers, committed at close.
        outcome = transcript.get("outcome") if transcript else None
        result["outcome"] = outcome
        if outcome is not None:
            result["answer"] = _answer_of(outcome)
        if session_proof is not None and construct.is_committed(session_id):
            result["committed"] = True
            answers = (
                ((session_proof.get("outcome") or {}).get("result") or {})
                .get("response", {})
                .get("answers")
            )
            recorded = None
            if isinstance(answers, list):
                index = _answer_index(construct, session_id, int(entry["seq"]))
                if index is not None and index < len(answers):
                    recorded = answers[index].get("outcome")
            if outcome is None and recorded is not None:
                outcome = recorded
                result["outcome"] = outcome
                result["answer"] = _answer_of(outcome)
                result["content"] = True
            if recorded is None:
                result["problems"].append("the session's record does not hold this answer")
            elif outcome is not None and hash_with_prefix(outcome) != hash_with_prefix(recorded):
                result["problems"].append("the answer is not the one the session recorded")
            result["verified"] = not result["problems"]
        return result

    def _checked_uncommitted(
        self,
        session_id: str,
        turn: dict[str, Any],
        session_proof: dict[str, Any] | None,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """
        A turn whose agent did not commit its Task (§8.5): its answer as ``R`` records
        it, checked against ``R``'s committed record once ``R`` is committed.
        """
        construct = self.construct
        recorded = (construct.sessions.answer(session_id, int(turn["seq"])) or {}).get("outcome")
        if isinstance(recorded, dict):
            result["outcome"] = recorded
            result["answer"] = _answer_of(recorded)
            result["content"] = True
        if session_proof is None or not construct.is_committed(session_id):
            return result
        result["committed"] = True
        index = (session_proof.get("outcome") or {}).get("result", {}).get("response", {})
        tasks = index.get("tasks") if isinstance(index, dict) else None
        task_id = (turn.get("agent_task") or {}).get("task_id")
        entry = None
        if isinstance(tasks, list):
            if task_id:
                entry = next(
                    (t for t in tasks if isinstance(t, dict) and t.get("task_id") == task_id),
                    None,
                )
            else:
                position = sum(
                    1
                    for t in construct.sessions.turns(session_id)
                    if int(t["seq"]) < int(turn["seq"])
                    and (t.get("agent_task") or t.get("uncommitted"))
                )
                entry = tasks[position] if position < len(tasks) else None
        if not isinstance(entry, dict) or "outcome" not in entry:
            result["problems"].append("the session's record does not hold this answer")
        elif recorded is not None and hash_with_prefix(entry["outcome"]) != hash_with_prefix(
            recorded
        ):
            result["problems"].append("the answer is not the one the session recorded")
        result["verified"] = not result["problems"]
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
            if record is not None and record.get("status") in ("working", "closing"):
                await self._reconcile(entry["id"])

    async def _reconcile(self, conversation_id: str) -> None:
        """
        A conversation whose turn's request ended elsewhere (an instance stopped; the
        turn was ended from its journal as interrupted): its state follows the session's.
        A close asked while a turn ran is done once no turn runs.
        """
        conversation = self._conversation(conversation_id)
        if conversation is None or conversation.get("status") not in ("working", "closing"):
            return
        sessions = conversation.get("sessions") or []
        if not sessions:
            return
        session_id = sessions[-1]
        record = self.construct.task_record(session_id) or {}
        running = record.get("turn")
        if running is not None:
            lease = float(running.get("lease_until") or 0)
            if self._now() > lease:
                try:
                    await self.construct.sessions.recover_turn(session_id, int(running["seq"]))
                except SessionError:
                    return
            else:
                return
        if any(t.get_name() == f"conversation-{conversation_id}" for t in self.running):
            return  # this process runs the turn: it records its end itself
        if conversation.get("status") == "working":
            self._update(
                conversation_id,
                lambda c: {
                    **c,
                    "status": "closing" if c.get("close_requested") else "idle",
                    "live": None,
                },
            )
        if (self._conversation(conversation_id) or {}).get("close_requested"):
            await self._close_now(conversation_id)

    # -- turns -------------------------------------------------------------

    async def _session_for(
        self, conversation: dict[str, Any], agent: ConversationAgent, principal: str
    ) -> str:
        """The conversation's open session: the last, or a new one continuing it."""
        sessions = list(conversation.get("sessions") or [])
        if sessions:
            info = self.construct.session_info(sessions[-1])
            if info.state == "open":
                return str(sessions[-1])
        return await self._new_session(
            conversation["id"], agent, principal, sessions[-1] if sessions else None
        )

    async def _new_session(
        self, conversation_id: str, agent: ConversationAgent, principal: str, continues: str | None
    ) -> str:
        info = await self.construct.open_session(
            agent.target,
            list(agent.grants),
            continues=continues,
            principal=principal,
            idle_seconds=self.config.idle_seconds,
            classification=SESSION_CLASSIFICATION,
        )
        self._update(
            conversation_id,
            lambda c: {**c, "sessions": [*(c.get("sessions") or []), info.task_id]},
        )
        return str(info.task_id)

    async def _turn(self, principal: str, body: Any) -> HttpResponse:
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
                    "sessions": [],
                    "turns": [],
                    "live": None,
                    "close_requested": False,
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
            if conversation.get("status") == "closing":
                return self._error(409, "closing")
            agent = self._agent(conversation)
            if agent is None:
                return self._error(503, "not_serving")
        conversation = self._conversation(conversation_id) or {}
        session_id = await self._session_for(conversation, agent, principal)
        turn = None
        for _ in range(3):
            try:
                turn = await self.construct.begin_turn(session_id, text)
                break
            except SessionBusyError:
                return self._error(409, "busy")
            except SessionFullError:
                await self.construct.close_session(session_id, reason="full")
                session_id = await self._new_session(conversation_id, agent, principal, session_id)
            except SessionClosedError:  # closed meanwhile (idle): continue it
                session_id = await self._new_session(conversation_id, agent, principal, session_id)
        if turn is None:
            return self._error(409, "busy")
        started = turn.started_at
        n = len(conversation.get("turns") or []) + 1
        seq = turn.seq

        def begin(c: dict[str, Any]) -> dict[str, Any]:
            turns = [*(c.get("turns") or [])]
            n_here = len(turns) + 1
            turns.append(
                {
                    "n": n_here,
                    "session": session_id,
                    "seq": seq,
                    "started_at": started,
                    "request": text,
                }
            )
            return {**c, "turns": turns, "status": "working", "live": {"n": n_here, "preview": ""}}

        updated = self._update(conversation_id, begin)
        n = int(updated["turns"][-1]["n"])
        self._touch_list(principal, conversation_id, updated.get("title") or "")
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        runner = asyncio.ensure_future(self._run(conversation_id, n, turn, text, queue))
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
        """The turn's stream of views. Closing it (the principal went away) does not stop
        the turn: it runs on in ``_run``."""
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
        turn: Any,
        text: str,
        queue: asyncio.Queue[tuple[str, int]],
    ) -> None:
        """Run the turn to its end and record it, whatever becomes of its stream."""
        preview: list[str] = []
        dirty = False
        last_write = 0.0
        result: dict[str, Any] | None = None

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

        flusher = asyncio.ensure_future(flush())
        try:
            events = turn.events()
            try:
                async for event in events:
                    kind = event.get("type")
                    if kind == "message":
                        piece = _delta(event.get("message"))
                        if piece:
                            preview.append(piece)
                            dirty = True
                        if time.monotonic() - last_write >= PREVIEW_INTERVAL:
                            write_live()
                    elif kind in ("use_started", "use_committed"):
                        write_live(force=True)
                    elif kind == "turn_result":
                        result = event
            finally:
                await events.aclose()
        except Exception:
            logger.exception(f"Turn {n} of a conversation failed")
        finally:
            flusher.cancel()
            await asyncio.gather(flusher, return_exceptions=True)
        try:
            if result is not None:
                self._store_transcript(conversation_id, n, _transcript(turn, text, result))
            close = False

            def end(c: dict[str, Any]) -> dict[str, Any]:
                nonlocal close
                turns = [
                    {k: v for k, v in t.items() if k != "request"}
                    if int(t["n"]) == n and result is not None
                    else t
                    for t in c.get("turns") or []
                ]
                if not turns or int(turns[-1]["n"]) != n:
                    return {**c, "turns": turns}  # a later turn runs (this one was recovered)
                close = bool(c.get("close_requested"))
                return {**c, "turns": turns, "status": "closing" if close else "idle", "live": None}

            updated = self._update(conversation_id, end)
            queue.put_nowait(("view", int(updated["version"])))
            if close:
                await self._close_now(conversation_id)
                updated = self._conversation(conversation_id) or updated
            queue.put_nowait(("end", int(updated["version"])))
        except Exception:
            logger.exception(f"Recording turn {n} of a conversation failed")
            queue.put_nowait(("end", 0))

    # -- stop and close ----------------------------------------------------

    async def _stop(self, conversation_id: str) -> None:
        conversation = self._conversation(conversation_id) or {}
        sessions = conversation.get("sessions") or []
        if conversation.get("status") == "working" and sessions:
            try:
                await self.construct.stop_turn(sessions[-1])
            except SessionError:
                pass

    async def _close(self, conversation_id: str) -> HttpResponse:
        conversation = self._conversation(conversation_id) or {}
        if not conversation.get("sessions"):
            return self._json(202, {})
        working = conversation.get("status") == "working"
        self._update(
            conversation_id,
            lambda c: {
                **c,
                "close_requested": True,
                "status": "closing" if c.get("status") != "working" else "working",
            },
        )
        if working:
            # The turn under way ends first; its request closes the session then.
            await self._stop(conversation_id)
            await self._reconcile(conversation_id)
            return self._json(202, {})
        await self._close_now(conversation_id)
        return self._json(202, {})

    async def _close_now(self, conversation_id: str) -> None:
        conversation = self._conversation(conversation_id) or {}
        sessions = conversation.get("sessions") or []
        if sessions:
            self._update(conversation_id, lambda c: {**c, "status": "closing"})
            try:
                info = self.construct.session_info(sessions[-1])
                if info.state == "open":
                    await self.construct.close_session(sessions[-1], reason="closed")
            except SessionBusyError:
                return  # a turn under way: closed when it ends (reconcile)
            except SessionError as e:
                logger.warning(f"Closing a conversation's session failed: {e}")
        self._update(
            conversation_id,
            lambda c: {**c, "status": "idle", "close_requested": False, "live": None},
        )


class _TooLongError(Exception):
    pass


class _InvalidError(Exception):
    pass


def _sse(event: str, value: Any) -> bytes:
    return f"event: {event}\ndata: {json.dumps(value, ensure_ascii=False)}\n\n".encode()


def _turn_error(turn: dict[str, Any]) -> str | None:
    error = turn.get("error")
    state = turn.get("state")
    if state == ANSWERED and not error:
        return None
    message = (error or {}).get("message") if isinstance(error, dict) else None
    code = (error or {}).get("code") if isinstance(error, dict) else None
    if message == STOPPED:
        return TURN_STOPPED
    if code == "agent_unavailable":
        return TURN_UNREACHABLE
    if state == INTERRUPTED:
        return TURN_INTERRUPTED
    return TURN_FAILED


def _answer_index(construct: Construct, session_id: str, seq: int) -> int | None:
    """The position of a token agent's turn among the answers ``R`` records."""
    position = 0
    for turn in construct.sessions.turns(session_id):
        if int(turn["seq"]) == seq:
            return position if construct.sessions.answer(session_id, seq) is not None else None
        if construct.sessions.answer(session_id, int(turn["seq"])) is not None:
            position += 1
    return None


def _transcript(turn: Any, text: str, result: dict[str, Any]) -> dict[str, Any]:
    """What the Construct sent and received in one turn, as stored."""
    construct = turn.sessions.construct
    session_id, seq = turn.session_id, turn.seq
    agent = turn.opened.agent
    if agent.token is not None:
        # The request as R records it (the token left out), the answer as received.
        record = construct.sessions.turn_record(session_id, seq) or {}
        answer = construct.sessions.answer(session_id, seq) or {}
        sent = record.get("request")
        outcome = answer.get("outcome")
        response = result.get("response")
    else:
        try:
            sent = json.loads(turn.opened.body)
        except ValueError:
            sent = None
        outcome = result.get("outcome")
        response = result.get("response")
    return {
        "v": 1,
        "session_id": session_id,
        "seq": seq,
        "text": text,
        "sent": sent,
        "response": response,
        "outcome": outcome,
        "agent_task": result.get("agent_task") or {},
        "state": result.get("state"),
        "error": result.get("error"),
        "uses": [u["use_id"] for u in result.get("uses") or []],
        "stream": (result.get("atp_metadata") or {}).get("stream"),
        "timing": result.get("timing"),
    }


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
