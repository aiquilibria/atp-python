"""Handshakes refused with the TLS alerts of spec §7.7.

A local TLS server (Python's ssl, a throwaway certificate for ``localhost``) aborts
each handshake from its SNI callback with ``insufficient_security`` (71), as an ATP
server or relay refusing a client without ML-KEM key exchange does, or with
``unrecognized_name`` (112), as one refusing a hostname it does not serve does. The
client must raise ``TransportSecurityError`` saying which, not a generic network
error.
"""

import datetime
import socket
import ssl
import threading
from collections.abc import Iterator

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPNetworkError
from atp.core.transport import TransportSecurityError, tls_alert, transport_security_error

ALERTS = {
    "insufficient_security": ssl.AlertDescription.ALERT_DESCRIPTION_INSUFFICIENT_SECURITY,
    "unrecognized_name": ssl.AlertDescription.ALERT_DESCRIPTION_UNRECOGNIZED_NAME,
}
MESSAGES = {
    "insufficient_security": "the server requires ML-KEM key exchange",
    "unrecognized_name": "the server does not serve this hostname",
}


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("tls")
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(key_path), str(cert_path)


class AlertServer:
    """Accepts TLS connections and aborts each handshake with ``alert``."""

    def __init__(self, certificate: tuple[str, str], alert: ssl.AlertDescription):
        key, cert = certificate
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(cert, key)
        self.context.sni_callback = lambda *_: alert.value
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                raw, _ = self.socket.accept()
            except OSError:
                return
            try:
                with self.context.wrap_socket(raw, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass
            finally:
                raw.close()

    def close(self) -> None:
        self.socket.close()


@pytest.fixture(params=sorted(ALERTS))
def refusing(request: pytest.FixtureRequest, certificate) -> Iterator[tuple[str, AlertServer]]:
    server = AlertServer(certificate, ALERTS[request.param])
    try:
        yield request.param, server
    finally:
        server.close()


def _client_context(certificate: tuple[str, str]) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=certificate[1])
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def test_the_alert_is_recognized_in_the_ssl_error(refusing, certificate) -> None:
    alert, server = refusing
    with socket.create_connection(("127.0.0.1", server.port)) as raw:
        with pytest.raises(ssl.SSLError) as caught:
            _client_context(certificate).wrap_socket(raw, server_hostname="localhost")
    error = transport_security_error(caught.value, f"https://localhost:{server.port}/")
    assert isinstance(error, TransportSecurityError)
    assert error.alert == alert
    assert MESSAGES[alert] in str(error) and "localhost" in str(error)


async def test_an_httpx_request_reports_the_alert(refusing, certificate) -> None:
    alert, server = refusing
    url = f"https://localhost:{server.port}/"
    async with httpx.AsyncClient(verify=_client_context(certificate)) as http:
        with pytest.raises(httpx.ConnectError) as caught:
            await http.get(url)
    assert tls_alert(caught.value) is not None
    error = transport_security_error(caught.value, url)
    assert error is not None and error.alert == alert


async def test_the_client_raises_transport_security_error(refusing, certificate) -> None:
    alert, server = refusing
    client = ATPClient(
        ATPConfig(
            api_key="test-key",
            exchange_url=f"https://localhost:{server.port}",
            tls_context=_client_context(certificate),
        )
    )
    with pytest.raises(TransportSecurityError, match=MESSAGES[alert]) as caught:
        await client.register_system(
            "refused", system_type="agent", url="https://agent.test/challenge"
        )
    assert caught.value.alert == alert
    assert not isinstance(caught.value, ATPNetworkError)


def test_other_failures_are_not_transport_security_errors() -> None:
    assert transport_security_error(ConnectionRefusedError("refused")) is None
    other = ssl.SSLError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    assert transport_security_error(other) is None
    wrapped = httpx.ConnectError("[SSL: TLSV1_UNRECOGNIZED_NAME] tlsv1 unrecognized name")
    error = transport_security_error(wrapped)
    assert error is not None and error.alert == "unrecognized_name"
