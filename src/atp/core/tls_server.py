"""
TLS that the SDK terminates itself — spec v0.3 §7.7

Where the SDK serves TLS (``atp-construct serve``, ``atp-archive serve``, the stand-in
agents under ``examples/``), it serves TLS 1.3 only, with post-quantum key exchange:

* ``strict_server_context`` builds the server context: TLS 1.3 only, a certificate
  chain, and key exchange restricted with ``SSLContext.set_groups`` (Python 3.15) to
  the ML-KEM groups of §13.3, X25519MLKEM768 first. It refuses to build one when the
  ``ssl`` module links an OpenSSL older than 3.5 (no ML-KEM) or the groups cannot be
  set: a server never starts without ML-KEM rather than fall back.
* A ClientHello that offers no ML-KEM group is refused with the TLS alert
  ``insufficient_security`` (71), so that the client can report the cause (§7.7);
  one that does not offer TLS 1.3 is refused by OpenSSL with ``protocol_version``
  (70). Python's ``ssl`` module does not expose the groups a client offers, so the
  context reads them from the ClientHello as it arrives (the context's message
  callback, ``SSLContext._msg_callback``, which OpenSSL invokes with each handshake
  message before processing it) and aborts the handshake from the servername
  callback (``sni_callback``, invoked for every ClientHello, with or without SNI) with
  that alert. Should the message callback be unavailable, the restricted groups still
  refuse the handshake, with OpenSSL's generic ``handshake_failure`` (40).
* With ``lenient_hosts`` (a Construct's lenient address, §7.5, §7.7), the context also
  accepts classical TLS 1.3 key exchange, but only for a ClientHello whose SNI names
  one of those hosts; every other name is held to ML-KEM by the alert above. ML-KEM
  groups stay first in the server's preference, so a client that offers one
  negotiates it on either address.

Those callbacks refuse with the alert on a blocking server (``SSLContext.wrap_socket``);
an asyncio server (uvicorn) drops the last flight of a failed handshake, alert
included, and the client sees the connection close. ``uvicorn_server`` and
``serve_asgi`` therefore run uvicorn behind a ``ClientHelloGate``: a TCP front that
reads each ClientHello, refuses it with the alert itself (``refusal``), and relays
every other connection unopened to uvicorn, which terminates TLS on a loopback port
with the strict context, as the platform's passthrough front does for the hosted
runtime. The application then sees every connection come from the loopback address.
Without a certificate they serve plain HTTP (for this host's loopback address in
development).
"""

import asyncio
import contextlib
import socket
import ssl
import struct
import weakref
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from atp.core.transport import (
    GROUP_CODES,
    MIN_OPENSSL,
    PERMITTED_GROUPS,
    TransportSecurityError,
    parse_client_hello_groups,
)

# Classical TLS 1.3 groups a lenient address also accepts, after the ML-KEM ones.
CLASSICAL_GROUPS = ("X25519", "secp256r1", "secp384r1")
_PQ_CODES = frozenset(GROUP_CODES[g] for g in PERMITTED_GROUPS)
_HANDSHAKE = 22
_CLIENT_HELLO = 1


def _offers_pq(message: bytes) -> bool:
    """Whether a ClientHello handshake message offers an ML-KEM group."""
    record = bytes([_HANDSHAKE, 3, 1]) + struct.pack("!H", len(message)) + message
    try:
        groups, _ = parse_client_hello_groups(record)
    except ValueError:
        return False
    return bool(_PQ_CODES.intersection(groups))


def _normalize(host: str) -> str:
    return host.strip().lower().rstrip(".")


def strict_server_context(
    certfile: str,
    keyfile: str | None = None,
    *,
    lenient_hosts: Iterable[str] = (),
) -> ssl.SSLContext:
    """
    A server ``SSLContext`` for ATP transport (spec §7.7): TLS 1.3 only; key exchange
    with ML-KEM only (X25519MLKEM768 first); a ClientHello without an ML-KEM group
    refused with ``insufficient_security`` (71). With ``lenient_hosts``, a ClientHello
    whose SNI names one of them may also use classical TLS 1.3 key exchange.

    Raises:
        TransportSecurityError: the ``ssl`` module links an OpenSSL older than 3.5, or
            the ML-KEM groups cannot be set (a crypto policy that removes them).
    """
    if ssl.OPENSSL_VERSION_INFO[:2] < MIN_OPENSSL:
        raise TransportSecurityError(
            f"ATP requires TLS 1.3 with X25519MLKEM768 (spec §7.7), but the ssl module is "
            f"linked against {ssl.OPENSSL_VERSION}, which has no ML-KEM: run on a Python "
            "whose ssl module links OpenSSL 3.5 or later"
        )
    lenient = frozenset(_normalize(h) for h in lenient_hosts if h and h.strip())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile, keyfile)
    groups = list(PERMITTED_GROUPS) + (list(CLASSICAL_GROUPS) if lenient else [])
    available = {g.lower() for g in context.get_groups()}
    if "x25519mlkem768" not in available:
        raise TransportSecurityError(
            f"ATP requires TLS 1.3 with X25519MLKEM768 (spec §7.7), but {ssl.OPENSSL_VERSION} "
            "does not make it available here (a crypto policy may remove ML-KEM)"
        )
    try:
        context.set_groups(":".join(g for g in groups if g.lower() in available))
    except ssl.SSLError as e:
        raise TransportSecurityError(
            f"ATP requires TLS 1.3 with X25519MLKEM768 (spec §7.7), but the server's key "
            f"exchange groups could not be set ({e}); a crypto policy may remove ML-KEM"
        ) from e
    classical: weakref.WeakSet[Any] = weakref.WeakSet()

    def on_message(
        conn: Any, direction: str, version: Any, content_type: Any, msg_type: Any, data: bytes
    ) -> None:
        if (
            direction == "read"
            and content_type == ssl._TLSContentType.HANDSHAKE  # type: ignore[attr-defined]
            and msg_type == ssl._TLSMessageType.CLIENT_HELLO  # type: ignore[attr-defined]
            and not _offers_pq(data)
        ):
            classical.add(conn)

    def on_hello(conn: Any, server_name: str | None, _context: ssl.SSLContext) -> int | None:
        if conn in classical:
            classical.discard(conn)
            if not (server_name and _normalize(server_name) in lenient):
                return int(ssl.AlertDescription.ALERT_DESCRIPTION_INSUFFICIENT_SECURITY)
        return None

    if hasattr(context, "_msg_callback"):
        context._msg_callback = on_message  # type: ignore[attr-defined]
        context.sni_callback = on_hello
    elif lenient:
        raise TransportSecurityError(
            "a lenient address needs this Python's ssl message callback to hold every other "
            "hostname to ML-KEM key exchange; it is not available"
        )
    return context


# ---------------------------------------------------------------------------
# The ClientHello gate in front of an asyncio server
# ---------------------------------------------------------------------------

_ALERT_RECORD = b"\x15\x03\x03\x00\x02\x02"  # alert record, TLS 1.2 framing, fatal
INSUFFICIENT_SECURITY = 71
PROTOCOL_VERSION = 70
_TLS13 = 0x0304
_SERVER_NAME_EXT = 0
_SUPPORTED_GROUPS_EXT = 10
_SUPPORTED_VERSIONS_EXT = 43
_MAX_HELLO = 1 << 16
HELLO_TIMEOUT = 10.0


@dataclass(frozen=True)
class ClientHello:
    """What the gate reads from a ClientHello: groups, versions, and the SNI name."""

    groups: tuple[int, ...]
    versions: tuple[int, ...]
    server_name: str | None


def parse_client_hello(message: bytes) -> ClientHello:
    """
    The ``supported_groups``, ``supported_versions``, and ``server_name`` of a
    ClientHello handshake message (type and length included; RFC 8446 §4.1.2).

    Raises:
        ValueError: ``message`` is not a well-formed ClientHello.
    """
    try:
        if message[0] != _CLIENT_HELLO:
            raise ValueError("not a ClientHello")
        body = message[4 : 4 + int.from_bytes(message[1:4], "big")]
        p = 2 + 32
        p += 1 + body[p]
        (n,) = struct.unpack_from("!H", body, p)
        p += 2 + n
        p += 1 + body[p]
        groups: tuple[int, ...] = ()
        versions: tuple[int, ...] = ()
        name: str | None = None
        if p == len(body):
            return ClientHello(groups, versions, name)
        (n,) = struct.unpack_from("!H", body, p)
        p += 2
        end = p + n
        while p < end:
            ext_type, length = struct.unpack_from("!HH", body, p)
            ext = body[p + 4 : p + 4 + length]
            p += 4 + length
            if ext_type == _SUPPORTED_GROUPS_EXT:
                (count,) = struct.unpack_from("!H", ext)
                groups = tuple(struct.unpack_from("!H", ext, 2 + i)[0] for i in range(0, count, 2))
            elif ext_type == _SUPPORTED_VERSIONS_EXT:
                versions = tuple(
                    struct.unpack_from("!H", ext, 1 + i)[0] for i in range(0, ext[0], 2)
                )
            elif ext_type == _SERVER_NAME_EXT and len(ext) > 5 and ext[2] == 0:
                (size,) = struct.unpack_from("!H", ext, 3)
                name = ext[5 : 5 + size].decode("ascii")
        return ClientHello(groups, versions, name)
    except (IndexError, struct.error, UnicodeDecodeError) as e:
        raise ValueError(f"malformed ClientHello: {e}") from e


def refusal(hello: ClientHello, lenient_hosts: frozenset[str]) -> int | None:
    """
    The alert by which a strict address (or a lenient one, §7.5) refuses ``hello``:
    ``protocol_version`` (70) without TLS 1.3, ``insufficient_security`` (71) without
    an ML-KEM group unless the SNI names a lenient host; ``None`` to accept it.
    """
    if _TLS13 not in hello.versions:
        return PROTOCOL_VERSION
    lenient = hello.server_name is not None and _normalize(hello.server_name) in lenient_hosts
    if not lenient and not _PQ_CODES.intersection(hello.groups):
        return INSUFFICIENT_SECURITY
    return None


async def _read_hello(reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
    """The raw records that carry the first handshake message, and that message."""
    raw = b""
    message = b""
    while True:
        header = await reader.readexactly(5)
        if header[0] != _HANDSHAKE:
            raise ValueError("the first record is not a handshake")
        (length,) = struct.unpack("!H", header[3:5])
        fragment = await reader.readexactly(length)
        raw += header + fragment
        message += fragment
        if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
            return raw, message
        if len(raw) > _MAX_HELLO:
            raise ValueError("the ClientHello is too long")


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


class ClientHelloGate:
    """
    A TCP front for a TLS server on this host (``backend``): it reads each
    connection's ClientHello, refuses one that ``refusal`` refuses with that alert,
    and relays every other connection, ClientHello included, unopened to the backend.
    The backend terminates TLS (with ``strict_server_context``). An asyncio TLS server
    cannot send the alert itself: asyncio drops a failed handshake's last flight.
    """

    def __init__(self, backend: tuple[str, int], lenient_hosts: Iterable[str] = ()):
        self.backend = backend
        self.lenient = frozenset(_normalize(h) for h in lenient_hosts if h and h.strip())

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw, message = await asyncio.wait_for(_read_hello(reader), HELLO_TIMEOUT)
            alert = refusal(parse_client_hello(message), self.lenient)
        except (ValueError, TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        if alert is not None:
            writer.write(_ALERT_RECORD + bytes([alert]))
            with contextlib.suppress(ConnectionError, OSError):
                await writer.drain()
            writer.close()
            return
        try:
            up_reader, up_writer = await asyncio.open_connection(*self.backend)
        except OSError:
            writer.close()
            return
        up_writer.write(raw)
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))


class GatedServer:
    """
    A uvicorn server behind a ``ClientHelloGate``: uvicorn serves TLS on a loopback
    port of its own, and the gate listens on ``host:port``. ``run()``, ``await
    serve()``, ``started`` and ``should_exit`` as a ``uvicorn.Server``'s.
    """

    def __init__(self, server: Any, host: str, port: int, gate: ClientHelloGate, sock: Any):
        self.server = server
        self.host, self.port = host, port
        self.gate = gate
        self._sock = sock
        self._front: asyncio.Server | None = None

    @property
    def started(self) -> bool:
        return bool(self.server.started) and self._front is not None

    @property
    def should_exit(self) -> bool:
        return bool(self.server.should_exit)

    @should_exit.setter
    def should_exit(self, value: bool) -> None:
        self.server.should_exit = value

    async def serve(self) -> None:
        self._front = await asyncio.start_server(self.gate, self.host, self.port)
        try:
            await self.server.serve(sockets=[self._sock])
        finally:
            self._front.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._front.wait_closed(), 1.0)

    def run(self) -> None:
        asyncio.run(self.serve())


def uvicorn_server(
    app: Any,
    *,
    host: str,
    port: int,
    certfile: str | None = None,
    keyfile: str | None = None,
    lenient_hosts: Iterable[str] = (),
    log_level: str = "info",
    lifespan: Literal["auto", "on", "off"] = "on",
) -> Any:
    """
    A server for the ASGI ``app`` on ``host:port`` under uvicorn: with ``certfile``,
    TLS with ``strict_server_context`` behind a ``ClientHelloGate`` (a
    ``GatedServer``); without, a plain ``uvicorn.Server`` over HTTP (for development
    on this host's loopback address). Run it with ``run()`` or ``await serve()``.

    Raises:
        TransportSecurityError: see ``strict_server_context`` (checked before
            listening).
        ImportError: uvicorn is not installed (extra ``serve``).
    """
    import uvicorn

    if not certfile:
        plain = uvicorn.Config(app, host=host, port=port, log_level=log_level, lifespan=lifespan)
        return uvicorn.Server(plain)
    hosts = list(lenient_hosts)
    context = strict_server_context(certfile, keyfile, lenient_hosts=hosts)
    sock = socket.create_server(("127.0.0.1", 0))
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=sock.getsockname()[1],
        ssl_certfile=certfile,
        ssl_keyfile=keyfile,
        log_level=log_level,
        lifespan=lifespan,
    )
    config.load()
    config.ssl = context  # uvicorn's own context replaced by the strict one
    gate = ClientHelloGate(sock.getsockname(), hosts)
    return GatedServer(uvicorn.Server(config), host, port, gate, sock)


def serve_asgi(app: Any, **options: Any) -> int:
    """
    Run ``uvicorn_server(app, **options)`` until it stops (same keyword options);
    returns 0 when the server started, 1 when it did not.
    """
    server = uvicorn_server(app, **options)
    server.run()
    return 0 if getattr(server, "started", True) else 1


__all__ = [
    "CLASSICAL_GROUPS",
    "ClientHello",
    "ClientHelloGate",
    "GatedServer",
    "parse_client_hello",
    "refusal",
    "serve_asgi",
    "strict_server_context",
    "uvicorn_server",
]
