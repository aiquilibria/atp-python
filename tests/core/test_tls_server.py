"""TLS the SDK terminates itself (spec v0.3 §7.7): ``atp.core.tls_server``.

Real handshakes against an ASGI application served by uvicorn with the strict
context, over a local socket and a throwaway certificate for ``localhost`` (and a
lenient hostname): a client without ML-KEM is refused with ``insufficient_security``
(71), a client without TLS 1.3 with ``protocol_version`` (70), and a post-quantum
client negotiates X25519MLKEM768.
"""

import asyncio
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from atp.core import transport
from atp.core.transport import TransportSecurityError, pq_ssl_context, transport_security_error
from tests._tls import write_certificate

pytest.importorskip("uvicorn")

from atp.core import tls_server  # noqa: E402
from atp.core.tls_server import strict_server_context, uvicorn_server  # noqa: E402

LENIENT = "lenient.localhost"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    return write_certificate(tmp_path_factory.mktemp("tls"), "localhost", LENIENT)


async def _hello(scope: dict[str, Any], receive: Any, send: Any) -> None:
    if scope["type"] != "http":
        return
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"hello"})


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(params=[(), (LENIENT,)], ids=["strict", "with-lenient-host"])
def served(request: pytest.FixtureRequest, certificate) -> Iterator[int]:
    """The ASGI app over TLS (``uvicorn_server``) in a background thread; yields its port."""
    key, cert = certificate
    port = _free_port()
    server = uvicorn_server(
        _hello,
        host="127.0.0.1",
        port=port,
        certfile=cert,
        keyfile=key,
        lenient_hosts=request.param,
        log_level="warning",
        lifespan="off",
    )
    thread = threading.Thread(target=lambda: asyncio.run(server.serve()), daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        yield port
    finally:
        server.should_exit = True
        thread.join(5)


def _client(cert: str, groups: str | None = None, *, tls12: bool = False) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cert)
    if tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    if groups:
        context.set_groups(groups)
    return context


def _connect(context: ssl.SSLContext, port: int, name: str = "localhost") -> str | None:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=name) as tls:
            return tls.group()


def test_a_post_quantum_client_negotiates_ml_kem(served, certificate) -> None:
    assert _connect(pq_ssl_context(cafile=certificate[1]), served) == "X25519MLKEM768"
    # A client offering classical groups as well still gets ML-KEM.
    assert _connect(_client(certificate[1]), served) == "X25519MLKEM768"


def test_a_classical_only_client_is_refused_with_insufficient_security(
    served, certificate
) -> None:
    with pytest.raises(ssl.SSLError) as caught:
        _connect(_client(certificate[1], "X25519:secp256r1"), served)
    assert caught.value.reason == "TLSV1_ALERT_INSUFFICIENT_SECURITY"
    error = transport_security_error(caught.value, f"https://localhost:{served}/")
    assert error is not None and error.alert == "insufficient_security"


def test_a_client_without_tls_1_3_is_refused_with_protocol_version(served, certificate) -> None:
    with pytest.raises(ssl.SSLError) as caught:
        _connect(_client(certificate[1], tls12=True), served)
    assert caught.value.reason == "TLSV1_ALERT_PROTOCOL_VERSION"


async def test_an_https_request_with_the_sdk_context(served, certificate) -> None:
    async with httpx.AsyncClient(verify=pq_ssl_context(cafile=certificate[1])) as http:
        response = await http.get(f"https://localhost:{served}/")
    assert response.text == "hello"


def test_the_lenient_host_alone_accepts_classical_key_exchange(certificate) -> None:
    key, cert = certificate
    port = _free_port()
    server = uvicorn_server(
        _hello,
        host="127.0.0.1",
        port=port,
        certfile=cert,
        keyfile=key,
        lenient_hosts=[LENIENT.upper() + "."],
        log_level="warning",
        lifespan="off",
    )
    thread = threading.Thread(target=lambda: asyncio.run(server.serve()), daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        assert _connect(_client(cert, "X25519"), port, LENIENT) == "x25519"
        assert _connect(_client(cert), port, LENIENT) == "X25519MLKEM768"
        with pytest.raises(ssl.SSLError) as caught:
            _connect(_client(cert, "X25519"), port, "localhost")
        assert caught.value.reason == "TLSV1_ALERT_INSUFFICIENT_SECURITY"
        with pytest.raises(ssl.SSLError) as caught:  # lenient is still TLS 1.3 only
            _connect(_client(cert, tls12=True), port, LENIENT)
        assert caught.value.reason == "TLSV1_ALERT_PROTOCOL_VERSION"
    finally:
        server.should_exit = True
        thread.join(5)


def test_without_the_message_callback_the_groups_still_refuse(
    certificate, monkeypatch
) -> None:
    """The alert needs the ssl message callback; the restricted groups refuse without it."""
    key, cert = certificate
    context = strict_server_context(cert, key)
    context._msg_callback = None  # type: ignore[attr-defined]
    context.sni_callback = None
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        raw, _ = listener.accept()
        try:
            with context.wrap_socket(raw, server_side=True):
                pass
        except (ssl.SSLError, OSError):
            pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        with pytest.raises(ssl.SSLError) as caught:
            _connect(_client(cert, "X25519"), listener.getsockname()[1])
        assert caught.value.reason == "SSLV3_ALERT_HANDSHAKE_FAILURE"
    finally:
        listener.close()


def test_a_server_refuses_to_start_without_ml_kem(certificate, monkeypatch) -> None:
    key, cert = certificate
    monkeypatch.setattr(tls_server.ssl, "OPENSSL_VERSION_INFO", (3, 0, 16, 0, 0))
    monkeypatch.setattr(tls_server.ssl, "OPENSSL_VERSION", "OpenSSL 3.0.16 11 Feb 2025")
    with pytest.raises(TransportSecurityError, match="OpenSSL 3.0.16"):
        strict_server_context(cert, key)
    with pytest.raises(TransportSecurityError):
        uvicorn_server(_hello, host="127.0.0.1", port=0, certfile=cert, keyfile=key)


def test_a_server_refuses_a_configuration_without_ml_kem(certificate, monkeypatch) -> None:
    key, cert = certificate
    monkeypatch.setattr(ssl.SSLContext, "get_groups", lambda self, **_: ["x25519", "secp256r1"])
    with pytest.raises(TransportSecurityError, match="crypto policy"):
        strict_server_context(cert, key)


def test_the_context_is_tls_1_3_and_ml_kem_first(certificate) -> None:
    key, cert = certificate
    context = strict_server_context(cert, key)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert transport.GROUP_CODES["X25519MLKEM768"] == 0x11EC
