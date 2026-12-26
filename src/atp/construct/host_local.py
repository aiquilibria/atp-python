"""
Hosted Constructs on one computer, without a cloud: ``atp-construct-host``.

The local host supervisor stands in for the per-organization cloud units of
``deploy/aws/HOSTED.md`` for development with an Exchange whose hosting provider is
``local`` (``deploy/local/LOCAL.md``, "Hosted Constructs on this computer"). One
process serves every organization of that Exchange; everything an organization's
Constructs keep lives under its own directory (the organization's storage):

====================================  ================================================
``<data>/orgs/<org>/org.json``        the organization unit: its hostname (and lenient
                                      hostname), retention, release
``<data>/orgs/<org>/users/<user>/``   a user unit: the member's ML-DSA-65 key (a
                                      software key, ``key.json``, mode 600, in place
                                      of the cloud's KMS key)
``<data>/orgs/<org>/secrets/``        the organization's secrets (one file each, mode
                                      600): each member's Exchange API key and the
                                      credentials of proxied services
``<data>/orgs/<org>/constructs/<id>/``  a construct unit: ``construct.json`` (routes,
                                      member, key, release, whether it serves) and
                                      ``state/`` (the runtime's SQLite records, its
                                      journal and scheduled events)
``<data>/orgs/<org>/objects/``        the Proofs of every Construct of the
                                      organization (``proofs/<id>/…``), written once
                                      and kept for their retention, as in the bucket
``<data>/orgs/<org>/audit.log``       what the supervisor did, never a value
====================================  ================================================

**One process per Construct.** Each serving Construct runs as its own child process
(``atp-construct-host construct``: the runtime of ``atp.construct``, the
``ConstructApp`` the cloud release runs, on the stores above) on a loopback port
inside the supervisor's container. The supervisor routes ``https://<hostname>/<id>/…``
(TLS ends in front of it) by the ``Host`` header and the first path segment to that
process and passes the response through as it comes, so streamed responses (SSE) are
not buffered. A Construct is restarted on its own (``POST …/restart``; a child that
exits is started again with a backoff), and a restarted supervisor starts every
serving Construct again: each child registers (idempotently) and recovers from its
journal as a new cloud instance does.

**Admin API.** The Exchange's local provider drives the units through
``/_admin/…`` with ``Authorization: Bearer <ATP_HOST_ADMIN_TOKEN>`` (see the table in
``deploy/local/LOCAL.md``). Public paths: ``/<construct-id>/…`` (the Constructs),
``PUT /_atp-host/secrets`` (a credential written from the browser with an upload
grant, never through the Exchange), and ``GET /healthz``. ``GET /_atp-host/tls-ask``
answers the TLS terminator in front, which asks before it issues a certificate for a
hostname.

Not for production: keys are files, and every Construct of the computer runs in one
container. Plain HTTP is served; terminate TLS 1.3 with X25519MLKEM768 in front.
"""

import argparse
import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import secrets as token_source
import shutil
import signal
import socket
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote

import httpx

from atp.construct.local import (
    FileObjectStore,
    LocalScheduler,
    SQLiteKeyValueStore,
)
from atp.construct.runtime import (
    AGENT_COMMIT_SECONDS,
    EVENT,
    Construct,
    Settings,
    routes_from_config,
)
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.hashing import canonical_timestamp
from atp.core.keys import SigningKey, registration_entry

logger = logging.getLogger(__name__)

PROG = "atp-construct-host"
ADMIN_PREFIX = "/_admin"
HOST_PREFIX = "/_atp-host"
HEALTH_PATH = "/healthz"
ADMIN_TOKEN_ENV = "ATP_HOST_ADMIN_TOKEN"
CONTROL_TOKEN_ENV = "ATP_HOST_CONTROL_TOKEN"
CONTROL_HEADER = "x-atp-host-control"

ORG_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
CONSTRUCT_ID = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")
USER_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HOSTNAME = re.compile(
    r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
)
SECRET_NAME = re.compile(r"^/atp/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+$")

SECRET_ROOT = "/atp/"
KEY_REF_PREFIX = "local-key:"
RUNTIME_PREFIX = "local-runtime:"
UPLOAD_PROTOCOL = "atp-local-secret-put"
#: The most a secret holds: the 4 KB of a standard Parameter Store parameter.
MAX_SECRET_BYTES = 4096
MAX_REQUEST_BYTES = 16 * 1024 * 1024
#: A construct unit's inputs for its conversation page, each "" when not given.
CONVERSATION_INPUTS = ("organization_id", "console_url", "exchange_public_url", "agents")
#: The most the agents input holds (the Exchange bounds it at 2 KB, as the
#: Construct template's ConversationAgents).
MAX_AGENTS_BYTES = 4096
HTTP_URL = re.compile(r"^https?://[^\s/]+(?:/\S*)?$")
#: How long a removed member's key waits before it is deleted (the KMS window).
KEY_DELETION_DAYS = 7
DEFAULT_UPLOAD_GRANT_SECONDS = 900
MAX_UPLOAD_GRANT_SECONDS = 3600
START_TIMEOUT = 30.0
STOP_GRACE = 10.0
INVOKE_TIMEOUT = 120.0
RESTART_BACKOFF_MAX = 30.0

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class HostError(Exception):
    """A refused admin or public request: ``status`` and a message for the caller."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def _now() -> float:
    return time.time()


def _stamp(seconds: float | None = None) -> str:
    return canonical_timestamp(datetime.fromtimestamp(_now() if seconds is None else seconds, UTC))


def write_json(path: Path, value: Any, *, mode: int = 0o600) -> None:
    """Write ``value`` atomically (a synced temporary file renamed over ``path``)."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".tmp-{path.name}-{os.getpid()}-{token_source.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def local_kid(public_key: bytes) -> str:
    """The ``kid`` of a member's software key: ``local-`` and 12 hex of its SHA-256."""
    return "local-" + hashlib.sha256(public_key).hexdigest()[:12]


def key_ref(user_id: str, kid: str) -> str:
    """How the Exchange names a member's key (the user unit's ``signing_key`` output)."""
    return f"{KEY_REF_PREFIX}{user_id}:{kid}"


def parse_key_ref(ref: str) -> tuple[str, str]:
    """``(user_id, kid)`` of a key reference; ``ValueError`` for anything else."""
    if not isinstance(ref, str) or not ref.startswith(KEY_REF_PREFIX):
        raise ValueError(f"not a key of this host: {ref!r}")
    user_id, _, kid = ref[len(KEY_REF_PREFIX) :].partition(":")
    if not USER_ID.match(user_id) or not kid:
        raise ValueError(f"not a key of this host: {ref!r}")
    return user_id, kid


class OrgFiles:
    """The paths of one organization's storage (see the module docstring)."""

    def __init__(self, root: Path):
        self.root = root

    @property
    def org_json(self) -> Path:
        return self.root / "org.json"

    def user_dir(self, user_id: str) -> Path:
        return self.root / "users" / user_id

    def construct_dir(self, construct_id: str) -> Path:
        return self.root / "constructs" / construct_id

    @property
    def secrets_dir(self) -> Path:
        return self.root / "secrets"

    @property
    def objects_dir(self) -> Path:
        return self.root / "objects"

    @property
    def grants_json(self) -> Path:
        return self.root / "upload-grants.json"

    def secret_path(self, name: str) -> Path:
        return self.secrets_dir / quote(name, safe="")

    def audit(self, action: str, **details: Any) -> None:
        """Append one line to the organization's audit log (never a value)."""
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        line = json.dumps({"at": _stamp(), "action": action, **details}, sort_keys=True)
        with open(self.root / "audit.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")

    # -- keys -----------------------------------------------------------------------

    def load_key(self, ref: str) -> SigningKey:
        """The member's key ``ref`` names; ``KeyError`` when it is not (or no longer) here."""
        user_id, kid = parse_key_ref(ref)
        path = self.user_dir(user_id) / "key.json"
        jwk = read_json(path)
        if not isinstance(jwk, dict):
            raise KeyError(f"no key for member {user_id}")
        key = SigningKey.from_jwk(jwk)
        if key.kid != kid:
            raise KeyError(f"the key of member {user_id} is {key.kid}, not {kid}")
        return key

    # -- secrets --------------------------------------------------------------------

    def secret(self, name: str) -> str:
        try:
            return self.secret_path(name).read_text(encoding="utf-8")
        except FileNotFoundError:
            raise KeyError(name) from None

    def put_secret(self, name: str, value: str) -> None:
        check_secret_name(name)
        if len(value.encode("utf-8")) > MAX_SECRET_BYTES:
            raise HostError(400, f"a secret holds at most {MAX_SECRET_BYTES} bytes")
        path = self.secret_path(name)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(f".tmp-{os.getpid()}-{token_source.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)


def check_secret_name(name: Any) -> str:
    if not isinstance(name, str) or not SECRET_NAME.match(name) or ".." in name:
        raise HostError(400, f"a secret's name is a path under {SECRET_ROOT}, not {name!r}")
    return name


class FileSecrets:
    """A ``SecretStore`` over an organization's secret files, names under ``prefix``."""

    def __init__(self, files: OrgFiles, prefix: str):
        self.files = files
        self.prefix = prefix

    def get(self, name: str) -> str:
        return self.files.secret(self.prefix + name.lstrip("/"))


class PersistentScheduler(LocalScheduler):
    """
    A ``LocalScheduler`` whose pending events survive a restart: they are kept in a
    file and armed again when the process starts (``arm``); an event that was firing
    when the process stopped fires again.
    """

    def __init__(self, path: Path):
        super().__init__(auto=True)
        self.path = path
        saved = read_json(path) or {}
        for name, entry in saved.items():
            self.pending[name] = (float(entry["at"]), dict(entry["event"]))

    def _save(self) -> None:
        write_json(self.path, {n: {"at": at, "event": ev} for n, (at, ev) in self.pending.items()})

    def schedule(self, name: str, at: datetime, event: dict[str, Any]) -> None:
        super().schedule(name, at, event)
        self._save()

    def cancel(self, name: str) -> None:
        super().cancel(name)
        self._save()

    async def _fire(self, name: str) -> None:
        entry = self.pending.get(name)
        try:
            await super()._fire(name)
        finally:
            if entry is not None and name not in self.pending:
                self._save()

    def arm(self) -> None:
        """Arm every saved event on the running loop (one already due fires at once)."""
        for name, (at, event) in list(self.pending.items()):
            LocalScheduler.schedule(self, name, datetime.fromtimestamp(at, UTC), event)


# ---------------------------------------------------------------------------
# One Construct (the child process)
# ---------------------------------------------------------------------------


def construct_url(hostname: str, public_port: int, construct_id: str) -> str:
    port = "" if public_port == 443 else f":{public_port}"
    return f"https://{hostname}{port}/{construct_id}"


def ca_bundle(ca_file: str | None, directory: Path) -> str | None:
    """Public roots (certifi's) and ``ca_file`` in one file, for https from a Construct."""
    if not ca_file:
        return None
    import certifi

    bundle = directory / "ca-bundle.pem"
    data = Path(certifi.where()).read_bytes() + b"\n" + Path(ca_file).read_bytes()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = bundle.with_name(f".tmp-ca-{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, bundle)
    return str(bundle)


@dataclass
class ConstructRuntime:
    """A Construct as its child process runs it."""

    construct: Construct
    name: str
    url: str
    files: OrgFiles
    scheduler: PersistentScheduler
    registration: Any = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def ensure_started(self) -> Any:
        """
        Register (idempotently, spec §4.5) and recover what a stopped instance left
        (open streams, §7.8), once per process, as a new cloud instance does on its
        first invocation.
        """
        async with self.lock:
            if self.registration is None:
                self.registration = await self.construct.start(self.name, url=self.url)
                try:
                    # This process alone serves the Construct's state: a request a
                    # stopped process left under way ends now, as interrupted
                    # (spec §7.8), as `atp-construct serve` does.
                    await self.construct.recover_streams(orphaned=True)
                except Exception as e:  # noqa: BLE001 - logged, the Construct still serves
                    logger.warning(f"Recovering open streams failed: {e}")
            return self.registration

    def registration_result(self) -> dict[str, Any]:
        r = self.registration
        return {
            "registered": True,
            "system_id": r.system_id,
            "system_uri": r.system_uri,
            "did": r.did,
            "registered_at": canonical_timestamp(r.registered_at),
            "url": r.url,
            "url_verified": r.url_verified,
            "proof_ttl_seconds": r.proof_ttl_seconds,
            "key": registration_entry(self.construct.signer),
        }

    async def change_key(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """
        The ``change_key`` event with software keys: register the member key
        ``new_key_arn`` names (``POST /systems/{id}/keys``, spec §4.6), signed by the
        current key and the new one, and retire the current key after
        ``retire_after_seconds`` (default one hour) when ``retire_old`` is set.
        """
        await self.ensure_started()
        construct = self.construct
        ref = event.get("new_key_arn")
        if not isinstance(ref, str) or not ref:
            raise ValueError("change_key needs new_key_arn, a member key of this host")
        new = self.files.load_key(ref)
        current = construct.signer
        if new.public_key.public_bytes == current.public_key.public_bytes:
            return {
                "changed": False,
                "system_id": construct.system_id,
                "key": registration_entry(new),
            }
        retire: dict[str, datetime] | None = None
        if event.get("retire_old"):
            delay = float(event.get("retire_after_seconds", 3600))
            if delay < 0:
                raise ValueError("retire_after_seconds must not be negative")
            retire = {current.kid: datetime.now(UTC) + timedelta(seconds=delay)}
        await construct.client.change_keys(add=[new], retire=retire, signed_by=current)
        construct.signer = new
        return {
            "changed": True,
            "system_id": construct.system_id,
            "key": registration_entry(new),
            "previous_key": registration_entry(current),
            "retired": (
                {"kid": current.kid, "valid_until": canonical_timestamp(retire[current.kid])}
                if retire
                else None
            ),
        }

    async def handle_event(self, event: dict[str, Any]) -> dict[str, Any]:
        kind = event.get(EVENT)
        if kind == "register":
            await self.ensure_started()
            return self.registration_result()
        if kind == "change_key":
            return await self.change_key(event)
        await self.ensure_started()
        return await self.construct.handle_event(event)


def settings_from_env(env: Any, lenient: str = "") -> Settings:
    """A Construct's settings from the host's environment (LOCAL.md, "Running it"):
    ``ATP_HOLD_SECONDS``, ``ATP_STREAM_LEASE_SECONDS``, ``ATP_POLL_SECONDS``, and
    ``ATP_AGENT_COMMIT_SECONDS``, how long a request waits for the commit of the Task
    an agent's answer names before ``R`` records the answer and files the finding
    (§8.2; at most 300 s, which is also the default: a shorter bound is for tests)."""
    return Settings(
        lenient_hosts=(lenient,) if lenient else (),
        hold_seconds=float(env.get("ATP_HOLD_SECONDS", "5")),
        stream_lease_seconds=float(env.get("ATP_STREAM_LEASE_SECONDS", "900")),
        poll_seconds=float(env.get("ATP_POLL_SECONDS", "0.25")),
        agent_commit_seconds=float(env.get("ATP_AGENT_COMMIT_SECONDS", str(AGENT_COMMIT_SECONDS))),
    )


def build_runtime(
    org_dir: Path,
    construct_id: str,
    *,
    exchange_url: str,
    public_port: int,
    ca_file: str | None = None,
) -> ConstructRuntime:
    """The Construct of ``<org_dir>/constructs/<construct_id>`` on its stores."""
    files = OrgFiles(org_dir)
    org = read_json(files.org_json) or {}
    conf = read_json(files.construct_dir(construct_id) / "construct.json")
    if not isinstance(conf, dict) or not org.get("hostname"):
        raise RuntimeError(f"no construct {construct_id} in {org_dir}")
    user_id = conf["user_id"]
    signer = files.load_key(conf["user_key"])
    try:
        api_key = files.secret(SECRET_ROOT + user_id + "/exchange-api-key")
    except KeyError:
        raise RuntimeError(f"member {user_id} has no Exchange API key yet") from None
    state = files.construct_dir(construct_id) / "state"
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    bundle = ca_bundle(ca_file, state)
    tls = None
    if bundle:
        from atp.core.transport import pq_ssl_context

        tls = pq_ssl_context(cafile=bundle)
    client = ATPClient(
        ATPConfig(
            api_key=api_key,
            exchange_url=exchange_url,
            signing_key=signer,
            proof_ttl_seconds=int(conf.get("proof_ttl_seconds") or 30 * 86400),
            tls_context=tls,
        )
    )
    scheduler = PersistentScheduler(state / "schedule.json")
    lenient = conf.get("lenient_hostname") or ""
    construct = Construct(
        client=client,
        signer=signer,
        kv=SQLiteKeyValueStore(state / "construct.db"),
        objects=FileObjectStore(files.objects_dir),
        secrets=FileSecrets(files, f"{SECRET_ROOT}{user_id}/{construct_id}/"),
        scheduler=scheduler,
        # Local servers need a process on the principal's computer: refused here.
        routes=routes_from_config(json.loads(conf.get("routes") or "[]"), local_servers=False),
        settings=settings_from_env(os.environ, lenient),
        proof_prefix=f"proofs/{construct_id}/",
    )
    return ConstructRuntime(
        construct=construct,
        name=conf.get("name") or construct_id,
        url=construct_url(org["hostname"], public_port, construct_id),
        files=files,
        scheduler=scheduler,
    )


async def _read_body(receive: Any, limit: int = MAX_REQUEST_BYTES) -> bytes:
    body: bytes = b""
    while True:
        event = await receive()
        if event["type"] == "http.disconnect":
            raise ConnectionResetError("the client went away")
        body += bytes(event.get("body", b""))
        if len(body) > limit:
            raise HostError(413, "the request is too large")
        if not event.get("more_body"):
            return body


async def _send_json(send: Any, status: int, value: Any, headers: Mapping[str, str] = {}) -> None:
    body = json.dumps(value).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store")]
            + [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
        }
    )
    await send({"type": "http.response.body", "body": body})


def _error(message: str) -> dict[str, Any]:
    return {"error": {"message": message}}


def child_app(build: Callable[[], ConstructRuntime], construct_id: str, control_token: str) -> Any:
    """The ASGI application of one Construct's process."""
    from atp.construct.app import ConstructApp, asgi

    state: dict[str, Any] = {}

    async def application(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    try:
                        runtime = build()
                    except Exception as e:  # noqa: BLE001 - reported to the supervisor
                        await send({"type": "lifespan.startup.failed", "message": str(e)})
                        return
                    state["runtime"] = runtime
                    state["inner"] = asgi(
                        ConstructApp(runtime.construct, base_path=f"/{construct_id}")
                    )
                    runtime.scheduler.arm()

                    async def start() -> None:
                        try:
                            await runtime.ensure_started()
                        except Exception as e:  # noqa: BLE001 - retried by the next call
                            logger.warning(f"Construct {construct_id} did not start yet: {e}")

                    state["starting"] = asyncio.ensure_future(start())
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    stopping: ConstructRuntime | None = state.get("runtime")
                    if stopping is not None:
                        with contextlib.suppress(Exception):
                            await stopping.construct.close()
                            await stopping.construct.drain()
                            await stopping.scheduler.drain()
                            await stopping.construct.client.close()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        runtime = state["runtime"]
        path = scope["path"]
        if path == HOST_PREFIX + "/ready":
            await _send_json(
                send, 200, {"ready": True, "registered": runtime.registration is not None}
            )
            return
        if path == HOST_PREFIX + "/control":
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]
            }
            given = headers.get(CONTROL_HEADER, "").encode("utf-8")
            if scope["method"] != "POST" or not hmac.compare_digest(given, control_token.encode()):
                await _send_json(send, 403, _error("forbidden"))
                return
            try:
                event = json.loads(await _read_body(receive) or b"{}")
                if not isinstance(event, dict):
                    raise ValueError("an event is a JSON object")
                result = await runtime.handle_event(event)
            except Exception as e:  # noqa: BLE001 - the function error of the invocation
                logger.warning(f"Construct {construct_id}: event failed: {e}")
                await _send_json(send, 200, {"ok": False, "error": f"{type(e).__name__}: {e}"})
                return
            await _send_json(send, 200, {"ok": True, "result": result})
            return
        if not (path == f"/{construct_id}" or path.startswith(f"/{construct_id}/")):
            await _send_json(send, 404, _error("Not found"))
            return
        try:
            await runtime.ensure_started()
        except Exception as e:  # noqa: BLE001 - the Construct cannot serve yet
            logger.warning(f"Construct {construct_id} cannot serve: {e}")
            await _send_json(send, 503, _error("The Construct is starting; try again shortly"))
            return
        await state["inner"](scope, receive, send)

    return application


def run_child(args: argparse.Namespace) -> int:
    import uvicorn

    token = os.environ.pop(CONTROL_TOKEN_ENV, "")
    if not token:
        raise SystemExit(f"{PROG} construct: {CONTROL_TOKEN_ENV} is not set")
    org_dir = Path(args.org_dir)

    def build() -> ConstructRuntime:
        return build_runtime(
            org_dir,
            args.construct_id,
            exchange_url=args.exchange_url,
            public_port=args.public_port,
            ca_file=args.ca_file or None,
        )

    server = uvicorn.Server(
        uvicorn.Config(
            child_app(build, args.construct_id, token),
            host="127.0.0.1",
            port=args.port,
            log_level=args.log_level,
            lifespan="on",
            access_log=False,
        )
    )
    server.run()
    return 0 if getattr(server, "started", True) else 1


# ---------------------------------------------------------------------------
# The supervisor
# ---------------------------------------------------------------------------


@dataclass
class Child:
    """A Construct's process as the supervisor knows it."""

    org: str
    construct_id: str
    proc: asyncio.subprocess.Process | None = None
    port: int | None = None
    token: str = ""
    state: str = "stopped"  # stopped, starting, running, failed
    restarts: int = 0
    last_exit: int | None = None
    reason: str = ""
    stopping: bool = False
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    monitor: asyncio.Task[Any] | None = None
    output: asyncio.Task[Any] | None = None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def normalize_host(host: str | None) -> str:
    if not host:
        return ""
    host = host.strip().lower()
    return host.rsplit(":", 1)[0].rstrip(".") if ":" in host else host.rstrip(".")


class ConstructHost:
    """
    The supervisor: an ASGI application (``asgi``) serving the admin API, the public
    paths, and the Constructs of every organization under ``data_dir``.

    Args:
        data_dir: Where the organizations are kept.
        exchange_url: The Exchange as the Constructs reach it.
        public_port: The port of the hosted addresses (``https://<hostname>:<port>/``).
        upstream_host: Where the TLS passthrough in front forwards an organization's
            hostnames (reported as the organization unit's ``upstream_host``).
        admin_token: Bearer token of the admin API; ``None`` turns it off.
        ca_file: A CA certificate the Constructs also trust for https (the local CA of
            the hosted addresses), beside the public roots.
        console_origins: Origins of the console whose pages may upload a credential.
        console_url: The console's base URL for a Construct's conversation page when
            its unit names none (``ATP_CONSOLE_URL``).
        child_command: How a Construct's process is started (for tests).
    """

    def __init__(
        self,
        data_dir: str | Path,
        *,
        exchange_url: str,
        public_port: int = 8443,
        upstream_host: str = "",
        admin_token: str | None = None,
        ca_file: str | None = None,
        console_origins: Sequence[str] = (),
        child_command: Sequence[str] | None = None,
        log_level: str = "warning",
        console_url: str = "",
    ):
        self.data_dir = Path(data_dir).expanduser()
        self.exchange_url = exchange_url.rstrip("/")
        self.public_port = public_port
        self.upstream_host = upstream_host
        self.admin_token = admin_token or None
        self.ca_file = ca_file
        self.console_origins = {o.rstrip("/") for o in console_origins if o}
        self.child_command = list(
            child_command or [sys.executable, "-m", "atp.construct.host_local"]
        )
        self.log_level = log_level
        self.console_url = console_url.rstrip("/")
        self.children: dict[tuple[str, str], Child] = {}
        self._client: httpx.AsyncClient | None = None
        self._starting: asyncio.Future[Any] | None = None
        (self.data_dir / "orgs").mkdir(parents=True, exist_ok=True, mode=0o700)

    # -- storage ----------------------------------------------------------------------

    def files(self, org: str) -> OrgFiles:
        if not ORG_NAME.match(org):
            raise HostError(
                400, f"an organization's name is 1-63 of a-z, 0-9, and inner hyphens, not {org!r}"
            )
        return OrgFiles(self.data_dir / "orgs" / org)

    def org(self, org: str) -> dict[str, Any] | None:
        value = read_json(self.files(org).org_json)
        return value if isinstance(value, dict) else None

    def orgs(self) -> list[str]:
        root = self.data_dir / "orgs"
        return sorted(p.name for p in root.iterdir() if (p / "org.json").is_file())

    def construct_conf(self, org: str, construct_id: str) -> dict[str, Any] | None:
        value = read_json(self.files(org).construct_dir(construct_id) / "construct.json")
        return value if isinstance(value, dict) else None

    def constructs(self, org: str) -> list[str]:
        root = self.files(org).root / "constructs"
        if not root.is_dir():
            return []
        return sorted(p.name for p in root.iterdir() if (p / "construct.json").is_file())

    def org_for_host(self, host: str | None) -> tuple[str, bool] | None:
        """``(org, lenient)`` of the organization served at ``host``, or ``None``."""
        h = normalize_host(host)
        if not h:
            return None
        for name in self.orgs():
            o = self.org(name) or {}
            if o.get("hostname") == h:
                return name, False
            if o.get("lenient_hostname") and o.get("lenient_hostname") == h:
                return name, True
        return None

    # -- descriptions -------------------------------------------------------------------

    def describe_org(self, name: str, o: Mapping[str, Any]) -> dict[str, Any]:
        lenient = o.get("lenient_hostname") or ""
        return {
            "name": name,
            "hostname": o.get("hostname", ""),
            "lenient_hostname": lenient,
            "upstream_host": self.upstream_host,
            "lenient_upstream_host": self.upstream_host if lenient else "",
            "retention_days": o.get("retention_days"),
            "release": o.get("release", ""),
            "exchange_url": o.get("exchange_url", ""),
            "public_port": self.public_port,
            "created_at": o.get("created_at"),
        }

    def describe_user(self, org: str, user_id: str) -> dict[str, Any] | None:
        files = self.files(org)
        u = read_json(files.user_dir(user_id) / "user.json")
        if not isinstance(u, dict):
            return None
        return {
            "user_id": user_id,
            "signing_key": key_ref(user_id, u["kid"]),
            "kid": u["kid"],
            "alg": u.get("alg", "ML-DSA-65"),
            "public_key": u["public_key"],
            "runtime_path": f"/atp-construct-runtime/{user_id}/",
            "api_key_secret": f"{SECRET_ROOT}{user_id}/exchange-api-key",
            "extra_signers": u.get("extra_signers", []),
            "release": u.get("release", ""),
            "created_at": u.get("created_at"),
        }

    def describe_construct(self, org: str, construct_id: str) -> dict[str, Any] | None:
        conf = self.construct_conf(org, construct_id)
        o = self.org(org) or {}
        if conf is None:
            return None
        child = self.children.get((org, construct_id))
        return {
            "construct_id": construct_id,
            "name": conf.get("name", ""),
            "url": construct_url(o.get("hostname", ""), self.public_port, construct_id),
            "function": construct_id,
            "runtime": f"{RUNTIME_PREFIX}{conf['user_id']}/{construct_id}",
            "user_id": conf["user_id"],
            "user_key": conf["user_key"],
            "routes": conf.get("routes", "[]"),
            "proof_ttl_seconds": conf.get("proof_ttl_seconds"),
            "lenient_hostname": conf.get("lenient_hostname", ""),
            "release": conf.get("release", ""),
            **{k: str(conf.get(k) or "") for k in CONVERSATION_INPUTS},
            "serving": bool(conf.get("serving", True)),
            "state": child.state if child else "stopped",
            "reason": child.reason if child else "",
            "pid": child.proc.pid
            if child and child.proc and child.proc.returncode is None
            else None,
            "port": child.port if child and child.state == "running" else None,
            "restarts": child.restarts if child else 0,
            "updated_at": conf.get("updated_at"),
        }

    # -- organization unit ------------------------------------------------------------

    def put_org(self, name: str, body: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        files = self.files(name)
        hostname = str(body.get("hostname") or "").lower()
        lenient = str(body.get("lenient_hostname") or "").lower()
        for label, name_ in (("hostname", hostname), ("lenient_hostname", lenient)):
            if name_ and not HOSTNAME.match(name_):
                raise HostError(400, f"{label} is a hostname, not {name_!r}")
        if not hostname:
            raise HostError(400, "hostname is required: hosted Constructs are served at it")
        days = body.get("retention_days")
        if not isinstance(days, int) or isinstance(days, bool) or not 2 <= days <= 3650:
            raise HostError(400, "retention_days is a whole number of days from 2 to 3650")
        release = body.get("release", "")
        if not isinstance(release, str) or len(release) > 200:
            raise HostError(400, "release is a string of at most 200 characters")
        current = self.org(name)
        if current is not None:
            if current.get("hostname") and current["hostname"] != hostname:
                raise HostError(
                    409,
                    f"the organization is served at {current['hostname']}; its hostname never changes",
                )
            if current.get("retention_days") != days:
                raise HostError(
                    409,
                    f"the organization keeps Proofs {current.get('retention_days')} days, as it was created; {days} days is refused",
                )
        for other in self.orgs():
            if other != name:
                o = self.org(other) or {}
                if hostname in (o.get("hostname"), o.get("lenient_hostname")) or (
                    lenient and lenient in (o.get("hostname"), o.get("lenient_hostname"))
                ):
                    raise HostError(409, "another organization is served at that hostname")
        value: dict[str, Any] = dict(current or {"created_at": _stamp()})
        value.update(
            {
                "hostname": hostname,
                "lenient_hostname": lenient,
                "retention_days": days,
                "release": release,
                "exchange_url": str(body.get("exchange_url") or ""),
            }
        )
        write_json(files.org_json, value)
        if current is None or current.get("lenient_hostname", "") != lenient:
            files.audit(
                "organization", hostname=hostname, lenient_hostname=lenient, release=release
            )
        return value, current is None

    # -- user units -----------------------------------------------------------------------

    def put_user(
        self, org: str, user_id: str, body: Mapping[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        files = self._files_of_org(org)
        check_user_id(user_id)
        signers = body.get("extra_signers", [])
        if isinstance(signers, str):
            signers = [s for s in signers.split(",") if s]
        if not isinstance(signers, list) or not all(isinstance(s, str) for s in signers):
            raise HostError(400, "extra_signers is a list of runtimes")
        directory = files.user_dir(user_id)
        u = read_json(directory / "user.json")
        created = not isinstance(u, dict)
        if created:
            # A member's key is created once and never replaced (as the KMS key).
            fresh = SigningKey.generate()
            jwk = fresh.to_jwk(private=True)
            jwk["kid"] = local_kid(fresh.public_key.public_bytes)
            key = SigningKey.from_jwk(jwk)
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            write_json(directory / "key.json", key.to_jwk(private=True))
            pub = registration_entry(key)
            u = {
                "kid": key.kid,
                "alg": pub["alg"],
                "public_key": pub["public_key"],
                "created_at": _stamp(),
            }
            files.audit("key_created", user_id=user_id, kid=key.kid)
        assert isinstance(u, dict)
        u["release"] = str(body.get("release") or "")
        u["extra_signers"] = sorted(signers)
        write_json(directory / "user.json", u)
        described = self.describe_user(org, user_id)
        assert described is not None
        return described, created

    def remove_user(self, org: str, user_id: str) -> None:
        """Remove a user unit: its key is kept ``KEY_DELETION_DAYS`` days, then deleted."""
        files = self._files_of_org(org)
        check_user_id(user_id)
        directory = files.user_dir(user_id)
        if not directory.exists():
            return
        for cid in self.constructs(org):
            conf = self.construct_conf(org, cid) or {}
            if conf.get("user_id") == user_id:
                raise HostError(409, f"construct {cid} still runs as member {user_id}")
        target = files.root / "removed-users" / f"{user_id}-{int(_now())}"
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_json(
            directory / "deletion.json", {"delete_after": _now() + KEY_DELETION_DAYS * 86400}
        )
        os.replace(directory, target)
        files.audit("key_deletion_scheduled", user_id=user_id, days=KEY_DELETION_DAYS)

    def sweep_removed_keys(self) -> int:
        """Delete the keys of removed members whose waiting period has passed."""
        removed = 0
        for org in self.orgs():
            root = self.files(org).root / "removed-users"
            if not root.is_dir():
                continue
            for directory in root.iterdir():
                d = read_json(directory / "deletion.json") or {}
                if float(d.get("delete_after", 0)) <= _now():
                    shutil.rmtree(directory, ignore_errors=True)
                    self.files(org).audit("key_deleted", user=directory.name)
                    removed += 1
        return removed

    # -- construct units ----------------------------------------------------------------

    async def put_construct(
        self, org: str, construct_id: str, body: Mapping[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        files = self._files_of_org(org)
        check_construct_id(construct_id)
        user_id = check_user_id(body.get("user_id"))
        user_key = body.get("user_key")
        user = self.describe_user(org, user_id)
        if user is None:
            raise HostError(409, f"member {user_id} has no key here: apply their user unit first")
        if user_key != user["signing_key"]:
            raise HostError(
                409, f"member {user_id}'s key is {user['signing_key']}, not {user_key!r}"
            )
        routes = body.get("routes", "[]")
        if isinstance(routes, list):
            routes = json.dumps(routes)
        if not isinstance(routes, str):
            raise HostError(400, "routes is the JSON list of the Construct's routes")
        try:
            routes_from_config(json.loads(routes), local_servers=False)
        except (ValueError, TypeError, KeyError) as e:
            raise HostError(400, f"routes: {e}") from None
        ttl = body.get("proof_ttl_seconds")
        if ttl is not None and (not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0):
            raise HostError(400, "proof_ttl_seconds is a positive whole number")
        o = self.org(org) or {}
        days = int(o.get("retention_days") or 0)
        if ttl is not None and days and ttl > (days - 1) * 86400:
            raise HostError(
                409, f"a proof TTL of {ttl} s exceeds what the organization keeps ({days} days)"
            )
        lenient = str(body.get("lenient_hostname") or "").lower()
        if lenient and lenient != o.get("lenient_hostname"):
            raise HostError(409, f"the organization has no lenient address {lenient!r}")
        current = self.construct_conf(org, construct_id)
        if current is not None and current.get("user_id") != user_id and not body.get("moving"):
            raise HostError(409, "the Construct runs as another member; only a move changes that")
        value = {
            "construct_id": construct_id,
            "name": str(body.get("name") or construct_id),
            "routes": routes,
            "proof_ttl_seconds": ttl,
            "user_id": user_id,
            "user_key": user_key,
            "lenient_hostname": lenient,
            "release": str(body.get("release") or ""),
            "serving": bool((current or {}).get("serving", True)),
        }
        # Optional, for its conversation page (each "" when not given): the
        # organization, the console's base URL, the Exchange as grants name it
        # (the grants' issuer), and the agents a conversation can be held with
        # (JSON, as the Exchange records them).
        value.update(_conversation_inputs(org, body))
        changed = current is None or any(
            current.get(k, "" if k in CONVERSATION_INPUTS else None) != v for k, v in value.items()
        )
        if changed:
            value["updated_at"] = _stamp()
            write_json(files.construct_dir(construct_id) / "construct.json", value)
            files.audit(
                "construct_deployed",
                construct_id=construct_id,
                user_id=user_id,
                release=value["release"],
            )
            if value["serving"]:
                await self.restart(org, construct_id)
        elif value["serving"]:
            await self.ensure_running(org, construct_id)
        described = self.describe_construct(org, construct_id)
        assert described is not None
        return described, current is None

    async def remove_construct(self, org: str, construct_id: str) -> None:
        files = self._files_of_org(org)
        check_construct_id(construct_id)
        await self.stop(org, construct_id)
        directory = files.construct_dir(construct_id)
        if not directory.exists():
            return
        # Its records go; its Proofs stay in objects/ until their retention ends.
        target = files.root / "removed-constructs" / f"{construct_id}-{int(_now())}"
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.replace(directory, target)
        self.children.pop((org, construct_id), None)
        files.audit("construct_removed", construct_id=construct_id)

    async def set_serving(self, org: str, construct_id: str, serving: bool) -> dict[str, Any]:
        files = self._files_of_org(org)
        conf = self._construct(org, construct_id)
        if bool(conf.get("serving", True)) != serving:
            conf["serving"] = serving
            write_json(files.construct_dir(construct_id) / "construct.json", conf)
            files.audit(
                "construct_serving" if serving else "construct_suspended", construct_id=construct_id
            )
        if serving:
            await self.ensure_running(org, construct_id)
        else:
            await self.stop(org, construct_id)
        described = self.describe_construct(org, construct_id)
        assert described is not None
        return described

    async def invoke(self, org: str, construct_id: str, event: Mapping[str, Any]) -> Any:
        conf = self._construct(org, construct_id)
        if not conf.get("serving", True):
            raise HostError(409, f"construct {construct_id} is suspended: it runs no call")
        child = await self.ensure_running(org, construct_id)
        if child.state != "running" or child.port is None:
            raise HostError(503, f"construct {construct_id} is not running: {child.reason}")
        try:
            response = await self.client.post(
                f"http://127.0.0.1:{child.port}{HOST_PREFIX}/control",
                json=dict(event),
                headers={CONTROL_HEADER: child.token},
                timeout=INVOKE_TIMEOUT,
            )
        except httpx.HTTPError as e:
            raise HostError(502, f"construct {construct_id} did not answer: {e}") from None
        answer = response.json()
        if not answer.get("ok"):
            raise HostError(502, f"construct {construct_id}: {answer.get('error', 'failed')}")
        return answer.get("result")

    # -- processes --------------------------------------------------------------------------

    def _construct(self, org: str, construct_id: str) -> dict[str, Any]:
        self._files_of_org(org)
        check_construct_id(construct_id)
        conf = self.construct_conf(org, construct_id)
        if conf is None:
            raise HostError(404, f"no construct {construct_id}")
        return conf

    def _files_of_org(self, org: str) -> OrgFiles:
        files = self.files(org)
        if self.org(org) is None:
            raise HostError(404, f"no organization {org}: apply its organization unit first")
        return files

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(connect=5.0, read=None, write=60.0, pool=10.0),
                trust_env=False,
            )
        return self._client

    async def ensure_running(self, org: str, construct_id: str) -> Child:
        child = self.children.get((org, construct_id))
        if child is None or child.state in ("stopped", "failed") and child.monitor is None:
            return await self.start(org, construct_id)
        if child.state == "starting":
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(child.ready.wait(), START_TIMEOUT)
        return child

    def construct_env(self, org: str, construct_id: str) -> dict[str, str]:
        """
        What a Construct's process is told about itself, beside its unit (for the
        conversation page: who may open it, and its address, the grant's audience).
        """
        conf = self.construct_conf(org, construct_id) or {}
        o = self.org(org) or {}
        env = {
            "ATP_CONSTRUCT_ID": construct_id,
            "ATP_CONSTRUCT_NAME": str(conf.get("name") or construct_id),
            "ATP_CONSTRUCT_URL": construct_url(
                o.get("hostname", ""), self.public_port, construct_id
            ),
            "ATP_CONSTRUCT_OWNER_TYPE": str(conf.get("owner_type") or "user"),
            "ATP_CONSTRUCT_OWNER_USER_ID": str(conf.get("user_id") or ""),
            "ATP_ORGANIZATION_ID": str(conf.get("organization_id") or org),
            "ATP_CONSTRUCT_LENIENT_HOSTS": str(conf.get("lenient_hostname") or ""),
        }
        # The unit's addresses first (the Exchange knows its public address, the
        # grants' issuer; the organization unit's exchange_url is how Constructs
        # reach it, which on this computer may be an address inside the container
        # network); the host's own settings otherwise.
        console = str(conf.get("console_url") or "") or self.console_url
        if console:
            env["ATP_CONSOLE_URL"] = console
        exchange = str(conf.get("exchange_public_url") or "") or str(o.get("exchange_url") or "")
        if exchange:
            env["ATP_EXCHANGE_PUBLIC_URL"] = exchange
        if conf.get("agents"):
            env["ATP_CONSTRUCT_AGENTS"] = str(conf["agents"])
        return env

    async def start(self, org: str, construct_id: str) -> Child:
        """Start the Construct's process and wait until it answers."""
        files = self.files(org)
        key = (org, construct_id)
        child = self.children.get(key) or Child(org, construct_id)
        self.children[key] = child
        if child.proc is not None and child.proc.returncode is None:
            return child
        child.stopping = False
        child.state = "starting"
        child.ready = asyncio.Event()
        child.port = _free_port()
        child.token = token_source.token_urlsafe(32)
        env = {k: v for k, v in os.environ.items() if k != ADMIN_TOKEN_ENV}
        env[CONTROL_TOKEN_ENV] = child.token
        env.update(self.construct_env(org, construct_id))
        env["PYTHONUNBUFFERED"] = "1"
        command = self.child_command + [
            "construct",
            "--org-dir",
            str(files.root),
            "--construct-id",
            construct_id,
            "--port",
            str(child.port),
            "--exchange-url",
            self.exchange_url,
            "--public-port",
            str(self.public_port),
            "--log-level",
            self.log_level,
        ]
        if self.ca_file:
            command += ["--ca-file", self.ca_file]
        child.proc = await asyncio.create_subprocess_exec(
            *command,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
        child.output = asyncio.ensure_future(self._relay_output(child, child.proc))
        child.monitor = asyncio.ensure_future(self._monitor(child, child.proc))
        deadline = time.monotonic() + START_TIMEOUT
        while time.monotonic() < deadline and child.proc.returncode is None:
            try:
                r = await self.client.get(
                    f"http://127.0.0.1:{child.port}{HOST_PREFIX}/ready", timeout=2.0
                )
                if r.status_code == 200:
                    child.state = "running"
                    child.reason = ""
                    child.ready.set()
                    files.audit("construct_started", construct_id=construct_id, pid=child.proc.pid)
                    return child
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.1)
        if child.proc.returncode is None:
            child.reason = "did not answer within the start timeout"
        child.ready.set()
        return child

    async def _relay_output(self, child: Child, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout is not None
        prefix = f"[{child.org[:8]}/{child.construct_id}] "
        while True:
            line = await proc.stdout.readline()
            if not line:
                return
            sys.stdout.write(prefix + line.decode("utf-8", "replace"))
            sys.stdout.flush()
            if line.strip():
                child.reason = line.decode("utf-8", "replace").strip()[-300:]

    async def _monitor(self, child: Child, proc: asyncio.subprocess.Process) -> None:
        code = await proc.wait()
        if child.output is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(child.output, 2.0)
        child.last_exit = code
        if child.proc is not proc:
            return
        child.ready.set()
        if child.stopping:
            child.state = "stopped"
            child.monitor = None
            return
        child.state = "failed"
        conf = self.construct_conf(child.org, child.construct_id)
        if conf is None or not conf.get("serving", True):
            child.monitor = None
            return
        # Exited on its own: start it again, after a backoff that grows while it fails.
        child.restarts += 1
        delay = min(RESTART_BACKOFF_MAX, 0.5 * 2 ** min(child.restarts, 6))
        logger.warning(
            f"construct {child.org}/{child.construct_id} exited ({code}); starting it again in {delay:.1f} s"
        )
        await asyncio.sleep(delay)
        child.monitor = None
        if not child.stopping and child.proc is proc:
            await self.start(child.org, child.construct_id)

    async def stop(self, org: str, construct_id: str, *, kill: bool = False) -> None:
        child = self.children.get((org, construct_id))
        if child is None or child.proc is None:
            return
        child.stopping = True
        proc = child.proc
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL if kill else signal.SIGTERM)
            try:
                await asyncio.wait_for(proc.wait(), STOP_GRACE)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                await proc.wait()
        if child.monitor is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(child.monitor, 5.0)
        child.monitor = None
        child.state = "stopped"
        child.port = None

    async def restart(self, org: str, construct_id: str, *, kill: bool = False) -> Child:
        """Stop the Construct's process (``kill``: at once, as a crash) and start it again."""
        await self.stop(org, construct_id, kill=kill)
        child = await self.start(org, construct_id)
        self.files(org).audit("construct_restarted", construct_id=construct_id, kill=kill)
        return child

    async def start_all(self) -> None:
        """Start every serving Construct of every organization (a restarted host)."""
        self.sweep_removed_keys()
        jobs = []
        for org in self.orgs():
            for cid in self.constructs(org):
                if (self.construct_conf(org, cid) or {}).get("serving", True):
                    jobs.append(self.start(org, cid))
        await asyncio.gather(*jobs, return_exceptions=True)

    async def stop_all(self) -> None:
        await asyncio.gather(
            *(self.stop(o, c) for (o, c) in list(self.children)), return_exceptions=True
        )
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -- secrets ----------------------------------------------------------------------------

    def upload_grant(self, org: str, body: Mapping[str, Any]) -> dict[str, Any]:
        files = self._files_of_org(org)
        name = check_secret_name(body.get("name"))
        grantee = str(body.get("grantee") or "")[:200]
        ttl = body.get("ttl_seconds", DEFAULT_UPLOAD_GRANT_SECONDS)
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            raise HostError(400, "ttl_seconds is a positive whole number")
        ttl = min(ttl, MAX_UPLOAD_GRANT_SECONDS)
        o = self.org(org) or {}
        token = token_source.token_urlsafe(32)
        expires = _now() + ttl
        grants = {
            k: v
            for k, v in (read_json(files.grants_json) or {}).items()
            if v["expires_at"] > _now()
        }
        grants[hashlib.sha256(token.encode()).hexdigest()] = {
            "target": name,
            "grantee": grantee,
            "expires_at": expires,
        }
        write_json(files.grants_json, grants)
        files.audit("upload_grant", target=name, grantee=grantee, expires_at=_stamp(expires))
        endpoint = (
            construct_url(o["hostname"], self.public_port, "")[:-1] + HOST_PREFIX + "/secrets"
        )
        return {
            "protocol": UPLOAD_PROTOCOL,
            "endpoint": endpoint,
            "target": name,
            "parameters": {"token": token, "method": "PUT"},
            "expires_at": _stamp(expires),
        }

    def write_with_grant(self, host: str | None, authorization: str | None, body: bytes) -> None:
        found = self.org_for_host(host)
        if found is None or found[1]:
            raise HostError(404, "Not found")
        org = found[0]
        files = self.files(org)
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HostError(401, "an upload needs its grant: Authorization: Bearer <token>")
        grants = read_json(files.grants_json) or {}
        grant = grants.get(hashlib.sha256(token.strip().encode()).hexdigest())
        if grant is None or grant["expires_at"] <= _now():
            raise HostError(403, "the upload grant is unknown or has expired")
        try:
            value = json.loads(body or b"{}")
        except ValueError:
            value = None
        if not isinstance(value, dict) or not isinstance(value.get("value"), str):
            raise HostError(400, 'the body is {"name": …, "value": …}')
        if value.get("name") != grant["target"]:
            raise HostError(403, "the upload grant is for another secret")
        if not value["value"]:
            raise HostError(400, "the value is empty")
        files.put_secret(grant["target"], value["value"])
        files.audit(
            "secret_written", target=grant["target"], grantee=grant["grantee"], by="upload_grant"
        )

    # -- HTTP -------------------------------------------------------------------------------

    def asgi(self) -> Any:
        async def application(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] == "lifespan":
                while True:
                    message = await receive()
                    if message["type"] == "lifespan.startup":
                        self._starting = asyncio.ensure_future(self.start_all())
                        await send({"type": "lifespan.startup.complete"})
                    elif message["type"] == "lifespan.shutdown":
                        await self.stop_all()
                        await send({"type": "lifespan.shutdown.complete"})
                        return
            if scope["type"] != "http":
                return
            try:
                await self.handle(scope, receive, send)
            except HostError as e:
                await _send_json(send, e.status, _error(str(e)))
            except ConnectionResetError:
                return

        return application

    async def handle(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        path: str = scope["path"]
        method: str = scope["method"].upper()
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if path == HEALTH_PATH:
            await _send_json(send, 200, {"ok": True})
            return
        if path == ADMIN_PREFIX or path.startswith(ADMIN_PREFIX + "/"):
            self._authorize(headers)
            status, value = await self._admin(method, path[len(ADMIN_PREFIX) :], scope, receive)
            await _send_json(send, status, value)
            return
        if path == HOST_PREFIX + "/tls-ask":
            domain = parse_qs(scope.get("query_string", b"").decode()).get("domain", [""])[0]
            known = self.org_for_host(domain) is not None
            await _send_json(send, 200 if known else 404, {"known": known})
            return
        if path == HOST_PREFIX + "/secrets":
            await self._public_secret(method, headers, receive, send)
            return
        found = self.org_for_host(headers.get("host"))
        segment = path.split("/", 2)[1] if path.startswith("/") else ""
        if (
            found is None
            or not CONSTRUCT_ID.match(segment)
            or self.construct_conf(found[0], segment) is None
        ):
            raise HostError(404, "Not found")
        await self._proxy(found[0], segment, scope, headers, receive, send)

    def _authorize(self, headers: Mapping[str, str]) -> None:
        if self.admin_token is None:
            raise HostError(403, f"the admin API is off: {ADMIN_TOKEN_ENV} is not set")
        scheme, _, token = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(
            token.strip().encode("utf-8"), self.admin_token.encode("utf-8")
        ):
            raise HostError(401, "the admin API needs its bearer token")

    async def _admin(self, method: str, rest: str, scope: Any, receive: Any) -> tuple[int, Any]:
        body: Any = {}
        if method in ("PUT", "POST"):
            raw = await _read_body(receive, 1 << 20)
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = None
            if not isinstance(body, dict):
                raise HostError(400, "the body is a JSON object")
        parts = [p for p in rest.split("/") if p]
        if parts == ["health"] and method == "GET":
            return 200, {
                "ok": True,
                "public_port": self.public_port,
                "upstream_host": self.upstream_host,
            }
        if parts == ["orgs"] and method == "GET":
            return 200, {"orgs": [self.describe_org(n, self.org(n) or {}) for n in self.orgs()]}
        if len(parts) < 2 or parts[0] != "orgs":
            raise HostError(404, "Not found")
        org = parts[1]
        files = self.files(org)
        if len(parts) == 2:
            if method == "GET":
                o = self.org(org)
                if o is None:
                    raise HostError(404, f"no organization {org}")
                return 200, self.describe_org(org, o)
            if method == "PUT":
                o, created = self.put_org(org, body)
                return (201 if created else 200), self.describe_org(org, o)
            raise HostError(405, "use GET or PUT")
        kind = parts[2]
        if kind == "users" and len(parts) == 4:
            user_id = parts[3]
            if method == "GET":
                self._files_of_org(org)
                u = self.describe_user(org, check_user_id(user_id))
                if u is None:
                    raise HostError(404, f"no key for member {user_id}")
                return 200, u
            if method == "PUT":
                u, created = self.put_user(org, user_id, body)
                return (201 if created else 200), u
            if method == "DELETE":
                if self.org(org) is not None:
                    self.remove_user(org, user_id)
                return 200, {"removed": True}
            raise HostError(405, "use GET, PUT, or DELETE")
        if kind == "constructs" and len(parts) >= 4:
            cid = parts[3]
            action = parts[4] if len(parts) == 5 else ""
            if len(parts) > 5:
                raise HostError(404, "Not found")
            if not action:
                if method == "GET":
                    self._construct(org, cid)
                    return 200, self.describe_construct(org, cid)
                if method == "PUT":
                    c, created = await self.put_construct(org, cid, body)
                    return (201 if created else 200), c
                if method == "DELETE":
                    if self.org(org) is not None:
                        await self.remove_construct(org, cid)
                    return 200, {"removed": True}
                raise HostError(405, "use GET, PUT, or DELETE")
            if method != "POST":
                raise HostError(405, "use POST")
            if action == "serving":
                return 200, await self.set_serving(org, cid, bool(body.get("serving")))
            if action == "invoke":
                return 200, {"result": await self.invoke(org, cid, body)}
            if action == "restart":
                self._construct(org, cid)
                await self.restart(org, cid, kill=bool(body.get("kill")))
                return 200, self.describe_construct(org, cid)
            raise HostError(404, "Not found")
        if kind == "secrets" and len(parts) == 4 and method == "POST":
            self._files_of_org(org)
            action = parts[3]
            if action == "put":
                name = check_secret_name(body.get("name"))
                value = body.get("value")
                if not isinstance(value, str) or not value:
                    raise HostError(400, "value is a non-empty string")
                files.put_secret(name, value)
                files.audit("secret_written", target=name, by="exchange")
                return 200, {"name": name, "value_set": True}
            if action == "describe":
                name = check_secret_name(body.get("name"))
                return 200, {"name": name, "value_set": files.secret_path(name).is_file()}
            if action == "delete":
                name = check_secret_name(body.get("name"))
                existed = files.secret_path(name).is_file()
                files.secret_path(name).unlink(missing_ok=True)
                if existed:
                    files.audit("secret_deleted", target=name)
                return 200, {"name": name, "deleted": True}
            if action == "upload-grants":
                return 200, self.upload_grant(org, body)
        raise HostError(404, "Not found")

    def _cors(self, headers: Mapping[str, str]) -> dict[str, str]:
        origin = headers.get("origin", "").rstrip("/")
        if origin and origin in self.console_origins:
            return {
                "access-control-allow-origin": origin,
                "access-control-allow-methods": "PUT",
                "access-control-allow-headers": "authorization, content-type",
                "access-control-max-age": "600",
                "vary": "origin",
            }
        return {}

    async def _public_secret(
        self, method: str, headers: Mapping[str, str], receive: Any, send: Any
    ) -> None:
        cors = self._cors(headers)
        if method == "OPTIONS":
            await send(
                {
                    "type": "http.response.start",
                    "status": 204,
                    "headers": [(k.encode(), v.encode()) for k, v in cors.items()],
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return
        if method != "PUT":
            await _send_json(send, 405, _error("use PUT"), {**cors, "allow": "PUT, OPTIONS"})
            return
        try:
            body = await _read_body(receive, 64 * 1024)
            self.write_with_grant(headers.get("host"), headers.get("authorization"), body)
        except HostError as e:
            await _send_json(send, e.status, _error(str(e)), cors)
            return
        await send(
            {
                "type": "http.response.start",
                "status": 204,
                "headers": [(k.encode(), v.encode()) for k, v in cors.items()],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    async def _proxy(
        self,
        org: str,
        construct_id: str,
        scope: dict[str, Any],
        headers: Mapping[str, str],
        receive: Any,
        send: Any,
    ) -> None:
        conf = self.construct_conf(org, construct_id) or {}
        if not conf.get("serving", True):
            raise HostError(503, "The Construct is suspended")
        child = await self.ensure_running(org, construct_id)
        if child.state != "running" or child.port is None:
            raise HostError(503, "The Construct is not running; try again shortly")
        body = await _read_body(receive)
        forward = [
            (k, v) for k, v in headers.items() if k not in _HOP_BY_HOP and k != "content-length"
        ]
        client = scope.get("client") or ("", 0)
        forward.append(("x-forwarded-for", str(client[0])))
        forward.append(("x-forwarded-proto", "https"))
        query = scope.get("query_string", b"").decode("latin-1")
        url = f"http://127.0.0.1:{child.port}{scope['path']}" + (f"?{query}" if query else "")
        request = self.client.build_request(scope["method"], url, headers=forward, content=body)
        try:
            response = await self.client.send(request, stream=True)
        except httpx.HTTPError as e:
            raise HostError(502, f"The Construct did not answer: {type(e).__name__}") from None
        try:
            out = [
                (k.encode("latin-1"), v.encode("latin-1"))
                for k, v in response.headers.multi_items()
                if k.lower() not in _HOP_BY_HOP and k.lower() != "content-length"
            ]
            await send(
                {"type": "http.response.start", "status": response.status_code, "headers": out}
            )

            async def disconnected() -> None:
                while (await receive())["type"] != "http.disconnect":
                    pass

            watch = asyncio.ensure_future(disconnected())
            chunks = response.aiter_raw().__aiter__()
            try:
                while True:
                    nxt = asyncio.ensure_future(chunks.__anext__())
                    done, _ = await asyncio.wait({nxt, watch}, return_when=asyncio.FIRST_COMPLETED)
                    if nxt not in done:
                        # The caller went away: close the Construct's response too, so it
                        # sees the disconnect and records the stream as interrupted.
                        nxt.cancel()
                        await asyncio.gather(nxt, return_exceptions=True)
                        return
                    try:
                        data = nxt.result()
                    except StopAsyncIteration:
                        break
                    except httpx.HTTPError:
                        break
                    if data:
                        await send({"type": "http.response.body", "body": data, "more_body": True})
                await send({"type": "http.response.body", "body": b""})
            finally:
                watch.cancel()
        finally:
            await response.aclose()


def _conversation_inputs(org: str, body: Mapping[str, Any]) -> dict[str, str]:
    """A construct unit's inputs for its conversation page, checked."""
    out: dict[str, str] = {}
    for key in CONVERSATION_INPUTS:
        value = body.get(key)
        if key == "agents" and isinstance(value, list | dict):
            value = json.dumps(value)
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise HostError(400, f"{key} is a string")
        out[key] = value.strip()
    if out["organization_id"] and out["organization_id"] != org:
        raise HostError(409, f"the unit names organization {out['organization_id']!r}, not {org!r}")
    for key in ("console_url", "exchange_public_url"):
        out[key] = out[key].rstrip("/")
        if out[key] and not HTTP_URL.match(out[key]):
            raise HostError(400, f"{key} is an http(s) URL")
    if out["agents"]:
        if len(out["agents"].encode()) > MAX_AGENTS_BYTES:
            raise HostError(400, f"agents take more than {MAX_AGENTS_BYTES} bytes")
        try:
            agents = json.loads(out["agents"])
        except ValueError:
            raise HostError(400, "agents is JSON: an agent or a list of agents") from None
        if not isinstance(agents, list | dict):
            raise HostError(400, "agents is JSON: an agent or a list of agents")
    return out


def check_user_id(value: Any) -> str:
    if not isinstance(value, str) or not USER_ID.match(value):
        raise HostError(400, f"a member is named by their user id (a UUID), not {value!r}")
    return value


def check_construct_id(value: Any) -> str:
    if not isinstance(value, str) or not CONSTRUCT_ID.match(value):
        raise HostError(
            400, f"a Construct id is 1-40 of a-z, 0-9, and inner hyphens, not {value!r}"
        )
    return value


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _setting(value: str | None, env: str, default: str = "") -> str:
    return value if value else os.environ.get(env, default)


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    exchange_url = _setting(args.exchange_url, "ATP_EXCHANGE_URL")
    if not exchange_url:
        raise SystemExit(
            f"{PROG}: set --exchange-url or ATP_EXCHANGE_URL (how Constructs reach the Exchange)"
        )
    host = ConstructHost(
        _setting(args.data_dir, "ATP_HOST_DATA_DIR", "/data"),
        exchange_url=exchange_url,
        public_port=int(_setting(args.public_port, "ATP_HOST_PUBLIC_PORT", "8443")),
        upstream_host=_setting(args.upstream_host, "ATP_HOST_UPSTREAM_HOST"),
        admin_token=os.environ.get(ADMIN_TOKEN_ENV) or None,
        ca_file=_setting(args.ca_file, "ATP_HOST_CA_FILE") or None,
        console_origins=[
            o.strip()
            for o in _setting(args.console_origins, "ATP_HOST_CONSOLE_ORIGINS").split(",")
            if o.strip()
        ],
        log_level=args.log_level,
        console_url=os.environ.get("ATP_CONSOLE_URL", ""),
    )
    if host.admin_token is None:
        print(f"{PROG}: the admin API is off ({ADMIN_TOKEN_ENV} is not set)", file=sys.stderr)
    print(
        f"Hosting Constructs of {len(host.orgs())} organization(s) from {host.data_dir} "
        f"(listening on {args.host}:{args.port}; addresses https://<hostname>:{host.public_port}/<id>)"
    )
    server = uvicorn.Server(
        uvicorn.Config(
            host.asgi(), host=args.host, port=args.port, log_level=args.log_level, lifespan="on"
        )
    )
    server.run()
    return 0 if getattr(server, "started", True) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description="Hosted Constructs on one computer")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the supervisor")
    serve.add_argument("--data-dir", help="where organizations are kept (ATP_HOST_DATA_DIR, /data)")
    serve.add_argument(
        "--exchange-url", help="the Exchange as Constructs reach it (ATP_EXCHANGE_URL)"
    )
    serve.add_argument(
        "--public-port", help="port of the hosted addresses (ATP_HOST_PUBLIC_PORT, 8443)"
    )
    serve.add_argument("--upstream-host", help="the TLS terminator's name (ATP_HOST_UPSTREAM_HOST)")
    serve.add_argument("--ca-file", help="a CA the Constructs also trust (ATP_HOST_CA_FILE)")
    serve.add_argument(
        "--console-origins", help="console origins that may upload (ATP_HOST_CONSOLE_ORIGINS)"
    )
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8070)
    serve.add_argument("--log-level", default="info")
    serve.set_defaults(func=cmd_serve)
    child = sub.add_parser("construct", help="run one Construct (started by the supervisor)")
    child.add_argument("--org-dir", required=True)
    child.add_argument("--construct-id", required=True)
    child.add_argument("--port", type=int, required=True)
    child.add_argument("--exchange-url", required=True)
    child.add_argument("--public-port", type=int, default=8443)
    child.add_argument("--ca-file", default="")
    child.add_argument("--log-level", default="warning")
    child.set_defaults(func=run_child)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())


__all__ = [
    "ConstructHost",
    "FileSecrets",
    "OrgFiles",
    "PersistentScheduler",
    "build_runtime",
    "settings_from_env",
    "main",
]
