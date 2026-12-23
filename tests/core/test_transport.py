"""Post-quantum TLS 1.3 for ATP transport (spec v0.3 §7.7).

The handshake tests run a local ``openssl s_server`` (OpenSSL 3.5 or later) offering
only X25519MLKEM768, and another offering only X25519; they are skipped when this
interpreter's ssl module or the openssl binary lacks ML-KEM.
"""

import shutil
import socket
import ssl
import subprocess
import sys
import time

import pytest

from atp.core import ATPClient, ATPConfig, transport
from atp.core.transport import (
    PERMITTED_GROUPS,
    TransportSecurityError,
    is_loopback,
    pq_ssl_context,
    pq_tls_support,
)


def test_permitted_groups_are_ml_kem_only():
    assert PERMITTED_GROUPS[0] == "X25519MLKEM768"
    assert all("MLKEM" in g for g in PERMITTED_GROUPS)
    for classical in (["X25519"], ["X25519MLKEM768", "X25519"], ["secp256r1"], []):
        with pytest.raises(TransportSecurityError, match="groups"):
            pq_ssl_context(classical)


def test_openssl_without_ml_kem_is_refused(monkeypatch):
    monkeypatch.setattr(transport.ssl, "OPENSSL_VERSION_INFO", (3, 0, 0, 16, 0))
    monkeypatch.setattr(transport.ssl, "OPENSSL_VERSION", "OpenSSL 3.0.16 11 Feb 2025")
    supported, reason = pq_tls_support()
    assert not supported and "OpenSSL 3.0.16" in reason and "3.5" in reason
    with pytest.raises(TransportSecurityError, match="X25519MLKEM768"):
        pq_ssl_context()


def test_the_probe_reads_the_groups_of_the_client_hello():
    if ssl.OPENSSL_VERSION_INFO[:2] < (3, 5):
        pytest.skip("needs OpenSSL 3.5+: " + ssl.OPENSSL_VERSION)
    ctx = ssl.create_default_context()
    groups, shares = transport.parse_client_hello_groups(transport._client_hello(ctx))
    assert 0x001D in groups  # X25519
    assert set(shares) <= set(groups) and shares
    with pytest.raises(ValueError):
        transport.parse_client_hello_groups(b"\x17\x03\x03\x00\x01\x00")


def test_a_configuration_without_ml_kem_is_refused(monkeypatch):
    """OpenSSL 3.5+ whose configuration does not offer X25519MLKEM768 (a crypto policy)."""
    monkeypatch.setattr(transport.ssl, "OPENSSL_VERSION_INFO", (3, 5, 8, 0, 0))
    monkeypatch.setattr(transport, "_default_offered_groups", lambda: (0x001D, 0x0017))
    supported, reason = pq_tls_support()
    assert not supported and "crypto policy" in reason
    with pytest.raises(TransportSecurityError, match="crypto policy"):
        pq_ssl_context()


def test_a_crypto_policy_removing_ml_kem_is_detected(tmp_path):
    """The probe in a fresh interpreter whose OpenSSL configuration drops the ML-KEM
    groups, as Amazon Linux 2023's default crypto policy does."""
    if not pq_tls_support()[0]:
        pytest.skip("this interpreter does not offer ML-KEM: " + ssl.OPENSSL_VERSION)
    conf = tmp_path / "openssl.cnf"
    conf.write_text(
        "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n"
        "[ssl_sect]\nsystem_default = system_default_sect\n"
        "[system_default_sect]\nGroups = X25519:secp256r1\n"
    )
    code = "from atp.core.transport import pq_tls_support; print(pq_tls_support())"
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={"OPENSSL_CONF": str(conf), "PATH": "/usr/bin:/bin"},
        check=True,
    ).stdout
    assert out.startswith("(False,") and "crypto policy" in out


def test_client_uses_the_configured_context_for_https():
    ctx = ssl.create_default_context()
    client = ATPClient(
        ATPConfig(api_key="k", exchange_url="https://exchange.example.com", tls_context=ctx)
    )
    assert client.tls_verify("https://exchange.example.com") is ctx
    assert client.tls_verify("http://localhost:8080") is True


def test_plain_http_beyond_this_host_is_logged(caplog):
    client = ATPClient(ATPConfig(api_key="k", exchange_url="http://exchange.example.com"))
    assert client.tls_verify("http://exchange.example.com") is True
    assert "TLS 1.3" in caplog.text
    assert is_loopback("http://127.0.0.1:9") and is_loopback("http://agent.localhost")
    assert not is_loopback("http://exchange.example.com")


def test_client_refuses_https_without_pq_tls(monkeypatch):
    monkeypatch.setattr("atp.core.client.pq_ssl_context", transport.pq_ssl_context)
    monkeypatch.setattr(transport.ssl, "OPENSSL_VERSION_INFO", (3, 0, 0, 16, 0))
    client = ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    with pytest.raises(TransportSecurityError):
        client._get_client()


# ---------------------------------------------------------------------------
# Real handshakes against openssl s_server
# ---------------------------------------------------------------------------


def _openssl_with_ml_kem() -> str | None:
    binary = shutil.which("openssl")
    if not binary:
        return None
    out = subprocess.run([binary, "list", "-kem-algorithms"], capture_output=True, text=True)
    return binary if "ML-KEM-768" in out.stdout else None


OPENSSL = _openssl_with_ml_kem()
needs_pq = pytest.mark.skipif(
    not (pq_tls_support()[0] and OPENSSL),
    reason="needs an ssl module and an openssl binary with ML-KEM (OpenSSL 3.5+): "
    + ssl.OPENSSL_VERSION,
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def certificate(tmp_path):
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(
        [
            shutil.which("openssl") or "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return key, cert


def _server(certificate, groups: str):
    key, cert = certificate
    port = _free_port()
    proc = subprocess.Popen(
        [
            OPENSSL,
            "s_server",
            "-quiet",
            "-accept",
            str(port),
            "-cert",
            str(cert),
            "-key",
            str(key),
            "-tls1_3",
            "-groups",
            groups,
            "-www",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    return proc, port


def _handshake(ctx: ssl.SSLContext, port: int) -> str:
    with socket.create_connection(("127.0.0.1", port)) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            group = getattr(tls, "group", lambda: None)()
            return f"{tls.version()} {group}"


@needs_pq
def test_handshake_with_a_post_quantum_server(certificate):
    proc, port = _server(certificate, "X25519MLKEM768")
    try:
        ctx = pq_ssl_context(cafile=str(certificate[1]))
        assert _handshake(ctx, port) == "TLSv1.3 X25519MLKEM768"
    finally:
        proc.terminate()


@needs_pq
def test_no_handshake_with_a_classical_only_server(certificate):
    proc, port = _server(certificate, "X25519:secp256r1")
    try:
        ctx = pq_ssl_context(cafile=str(certificate[1]))
        with pytest.raises(ssl.SSLError):
            _handshake(ctx, port)
        # A default context would have downgraded to classical key exchange.
        default = ssl.create_default_context(cafile=str(certificate[1]))
        assert _handshake(default, port).startswith("TLSv1.3")
    finally:
        proc.terminate()


def test_the_client_offers_only_ml_kem_groups():
    """The client's ClientHello names no classical group, so no server can choose one."""
    ctx = pq_ssl_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    groups, shares = transport.parse_client_hello_groups(transport._client_hello(ctx))
    assert groups == [transport.GROUP_CODES["X25519MLKEM768"]]
    assert shares == groups


def test_a_group_that_cannot_be_set_is_refused(monkeypatch):
    def refuse(self, groups):
        raise ssl.SSLError("unknown group")

    monkeypatch.setattr(ssl.SSLContext, "set_groups", refuse)
    with pytest.raises(TransportSecurityError, match="could not be set"):
        pq_ssl_context()


def _python_server(certificate, groups: str):
    """A TLS 1.3 server in this process (Python's ssl), key exchange restricted to ``groups``."""
    import threading

    key, cert = certificate
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert), str(key))
    context.set_groups(groups)
    listener = socket.create_server(("127.0.0.1", 0))
    chosen: list[str | None] = []

    def serve() -> None:
        while True:
            try:
                raw, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(raw, server_side=True) as tls:
                    chosen.append(tls.group())
            except (ssl.SSLError, OSError):
                chosen.append(None)

    threading.Thread(target=serve, daemon=True).start()
    return listener, chosen


@pytest.mark.skipif(not pq_tls_support()[0], reason="needs ML-KEM: " + ssl.OPENSSL_VERSION)
def test_the_client_never_negotiates_without_ml_kem(certificate):
    """Against a Python server: ML-KEM when it accepts it, no connection when it does not."""
    ctx = pq_ssl_context(cafile=str(certificate[1]))
    listener, chosen = _python_server(certificate, "X25519MLKEM768:X25519")
    try:
        port = listener.getsockname()[1]
        assert _handshake(ctx, port) == "TLSv1.3 X25519MLKEM768"
    finally:
        listener.close()
    listener, chosen = _python_server(certificate, "X25519:secp256r1")
    try:
        with pytest.raises(ssl.SSLError):
            _handshake(ctx, listener.getsockname()[1])
    finally:
        listener.close()
