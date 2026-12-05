"""
Transport security — spec v0.3 §7.7, §13.3

All ATP transport — Exchange API, Challenge endpoints, requests between systems —
MUST use TLS 1.3 with the post-quantum key exchange X25519MLKEM768 and MUST NOT
negotiate a key exchange without ML-KEM. ``pq_ssl_context()`` builds a client
context for it: certificate and hostname verification, TLS 1.3 only, and ML-KEM key
exchange.

Requirements:

* The ``ssl`` module must be linked against **OpenSSL 3.5 or later** (the first
  release with ML-KEM). ``ssl.OPENSSL_VERSION`` tells which one it is; many Python
  builds still ship OpenSSL 3.0. On an older OpenSSL the SDK refuses to build a
  context rather than connect without ML-KEM.
* OpenSSL 3.5 is not enough on its face: a platform cryptographic policy can remove
  ML-KEM from the default groups (Amazon Linux 2023's does, §7.7). The SDK therefore
  probes the deployed configuration: it starts an in-memory TLS 1.3 handshake
  (``ssl.MemoryBIO``, no network), reads the ClientHello the context produces, and
  checks that X25519MLKEM768 (group 0x11EC) is in its ``supported_groups``
  (``offered_groups``). ``pq_tls_support`` and ``pq_ssl_context`` refuse a
  configuration that does not offer it, naming the crypto policy as the likely cause.

Note on enforcement:

* On Python 3.15 and later, the client restricts key exchange to the chosen ML-KEM
  groups with ``SSLContext.set_groups``, so it refuses a server without ML-KEM.
* On earlier Pythons the ``ssl`` module offers no way to restrict key exchange
  groups. The client then uses OpenSSL's default groups, which from OpenSSL 3.5
  offer X25519MLKEM768 first, so it negotiates ML-KEM with every server that
  supports it. Enforcement rests with the server: ATP servers accept only ML-KEM
  key exchange (§7.7), and TLS 1.3 binds the negotiated group into the signed
  handshake, so an attacker in the path cannot downgrade it. What the client does
  not do on these Pythons is refuse a non-compliant server that still accepts
  classical key exchange.

Deployments that configure TLS another way (for example an OpenSSL configuration
file with ``Groups = X25519MLKEM768``) pass that context as
``ATPConfig(tls_context=...)``.

Refusals by the server (§7.7): an ATP server or relay refuses a handshake without
ML-KEM key exchange with the TLS alert ``insufficient_security`` (71), and a hostname
it does not serve with ``unrecognized_name`` (112). ``transport_security_error``
recognizes either alert in a failed connection and the SDK raises it as a
``TransportSecurityError`` that says which it was, rather than a generic network
error.
"""

import functools
import logging
import ssl
import struct
from collections.abc import Iterable
from urllib.parse import urlsplit

from atp.core.exceptions import ATPError

logger = logging.getLogger(__name__)

X25519MLKEM768 = "X25519MLKEM768"
# §13.3: X25519MLKEM768 is required; ML-KEM-1024 and its hybrids are also permitted.
PERMITTED_GROUPS = (X25519MLKEM768, "SecP384r1MLKEM1024", "MLKEM1024")
DEFAULT_GROUPS = (X25519MLKEM768,)
MIN_OPENSSL = (3, 5)
# TLS NamedGroup code points (IANA TLS Supported Groups registry).
GROUP_CODES = {X25519MLKEM768: 0x11EC, "SecP384r1MLKEM1024": 0x11ED, "MLKEM1024": 0x0202}
_SUPPORTED_GROUPS_EXT = 10
_KEY_SHARE_EXT = 51


class TransportSecurityError(ATPError):
    """
    Post-quantum TLS 1.3 (spec §7.7) cannot be configured with this Python and
    OpenSSL, or the server refused the handshake with a §7.7 alert (``alert`` is then
    ``"insufficient_security"`` or ``"unrecognized_name"``).
    """

    def __init__(self, message: str, *, alert: str | None = None):
        super().__init__(message)
        self.alert = alert


# TLS alerts by which ATP servers and relays refuse a handshake (§7.7): the alert, its
# OpenSSL reason (``ssl.SSLError.reason``), and what it means for the client.
TLS_ALERTS = {
    "TLSV1_ALERT_INSUFFICIENT_SECURITY": (
        "insufficient_security",
        71,
        "the server requires ML-KEM key exchange (X25519MLKEM768), which this client did not offer",
    ),
    "TLSV1_UNRECOGNIZED_NAME": (
        "unrecognized_name",
        112,
        "the server does not serve this hostname",
    ),
}


def _causes(error: BaseException) -> Iterable[BaseException]:
    """``error`` and the exceptions it was raised from or during, without cycles."""
    seen: set[int] = set()
    pending: list[BaseException] = [error]
    while pending:
        current = pending.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        pending.extend(e for e in (current.__cause__, current.__context__) if e is not None)
        pending.extend(a for a in current.args if isinstance(a, BaseException))


def tls_alert(error: BaseException) -> str | None:
    """
    The OpenSSL reason of a §7.7 refusal in ``error`` or its causes
    (``TLSV1_ALERT_INSUFFICIENT_SECURITY`` or ``TLSV1_UNRECOGNIZED_NAME``), or
    ``None``. Recognizes ``ssl.SSLError`` and, for wrappers that keep only its
    text (as some HTTP libraries do), its message.
    """
    for cause in _causes(error):
        reason = getattr(cause, "reason", None) if isinstance(cause, ssl.SSLError) else None
        if reason in TLS_ALERTS:
            return str(reason)
        text = str(cause).upper().replace(" ", "_")
        for name in TLS_ALERTS:
            if name in text:
                return name
    return None


def transport_security_error(
    error: BaseException, url: str | None = None
) -> TransportSecurityError | None:
    """
    A ``TransportSecurityError`` for a connection the server refused with a §7.7
    alert (``insufficient_security`` or ``unrecognized_name``), else ``None``.
    """
    reason = tls_alert(error)
    if reason is None:
        return None
    alert, code, meaning = TLS_ALERTS[reason]
    host = urlsplit(url).hostname if url else None
    where = f" ({host})" if host else ""
    return TransportSecurityError(
        f"TLS handshake refused{where}: {meaning} (TLS alert {alert}, {code}; spec §7.7)",
        alert=alert,
    )


def _client_hello(context: ssl.SSLContext) -> bytes:
    """The first flight ``context`` sends: a ClientHello, produced in memory."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_side=False, server_hostname="probe.invalid")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def parse_client_hello_groups(data: bytes) -> tuple[list[int], list[int]]:
    """
    The ``supported_groups`` and ``key_share`` group code points of a ClientHello
    record (RFC 8446 §4.1.2, §4.2.7, §4.2.8).

    Raises:
        ValueError: If ``data`` is not a ClientHello handshake record.
    """
    try:
        if data[0] != 22 or data[5] != 1:
            raise ValueError("not a ClientHello record")
        body = data[9:]
        p = 2 + 32  # legacy_version, random
        p += 1 + body[p]  # legacy_session_id
        (n,) = struct.unpack_from("!H", body, p)
        p += 2 + n  # cipher_suites
        p += 1 + body[p]  # legacy_compression_methods
        (n,) = struct.unpack_from("!H", body, p)
        p += 2
        end = p + n
        groups: list[int] = []
        shares: list[int] = []
        while p < end:
            ext_type, length = struct.unpack_from("!HH", body, p)
            ext = body[p + 4 : p + 4 + length]
            p += 4 + length
            if ext_type == _SUPPORTED_GROUPS_EXT:
                (count,) = struct.unpack_from("!H", ext)
                groups = [struct.unpack_from("!H", ext, 2 + i)[0] for i in range(0, count, 2)]
            elif ext_type == _KEY_SHARE_EXT:
                q = 2
                while q < len(ext):
                    group, key_length = struct.unpack_from("!HH", ext, q)
                    shares.append(group)
                    q += 4 + key_length
        return groups, shares
    except (IndexError, struct.error) as e:
        raise ValueError(f"malformed ClientHello: {e}") from e


def offered_groups(context: ssl.SSLContext) -> list[int]:
    """The key exchange groups ``context`` offers, read from the ClientHello it produces."""
    return parse_client_hello_groups(_client_hello(context))[0]


def _policy_reason(context_kind: str) -> str:
    return (
        f"{context_kind} does not offer X25519MLKEM768 although {ssl.OPENSSL_VERSION} "
        "implements it; a platform crypto policy (for example Amazon Linux 2023's "
        "/etc/crypto-policies, or an OPENSSL_CONF with Groups) removes the ML-KEM groups. "
        "Allow X25519MLKEM768 in that policy, run on a platform whose default groups "
        "include it, or pass ATPConfig(tls_context=...)"
    )


@functools.cache
def _default_offered_groups() -> tuple[int, ...]:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return tuple(offered_groups(context))


def pq_tls_support() -> tuple[bool, str]:
    """
    Whether this runtime offers X25519MLKEM768, and why not when it does not: the
    ``ssl`` module must link OpenSSL 3.5 or later, and its configuration must offer
    the group (probed in memory, see the module notes; the probe is cached per
    process).
    """
    if ssl.OPENSSL_VERSION_INFO[:2] < MIN_OPENSSL:
        return False, (
            f"the ssl module is linked against {ssl.OPENSSL_VERSION}, which has no ML-KEM; "
            "run on a Python whose ssl module links OpenSSL 3.5 or later, or pass "
            "ATPConfig(tls_context=...) configured for it"
        )
    try:
        offered = _default_offered_groups()
    except (ssl.SSLError, ValueError) as e:
        return False, f"probing the TLS configuration failed: {e}"
    if GROUP_CODES[X25519MLKEM768] not in offered:
        return False, _policy_reason("the default TLS configuration")
    return True, "ok"


def client_enforces_groups() -> bool:
    """Whether the client can itself refuse key exchange without ML-KEM (Python 3.15+)."""
    return hasattr(ssl.SSLContext, "set_groups")


def pq_ssl_context(
    groups: Iterable[str] = DEFAULT_GROUPS,
    *,
    cafile: str | None = None,
) -> ssl.SSLContext:
    """
    A client ``SSLContext`` for ATP transport (spec §7.7): certificate and hostname
    verification, TLS 1.3 only, and ML-KEM key exchange — restricted to ``groups``
    on Python 3.15 and later, OpenSSL's defaults (X25519MLKEM768 first) before that.

    Args:
        groups: Key exchange groups, each one of ``PERMITTED_GROUPS``.
        cafile: CA bundle; defaults to certifi's, as httpx uses.

    Raises:
        TransportSecurityError: If OpenSSL has no ML-KEM (see ``pq_tls_support``),
            or a group is not permitted.
    """
    chosen = list(groups)
    if not chosen or any(g not in PERMITTED_GROUPS for g in chosen):
        raise TransportSecurityError(
            f"Key exchange groups must be from {PERMITTED_GROUPS} (spec §7.7, §13.3): {chosen}"
        )
    supported, reason = pq_tls_support()
    if not supported:
        raise TransportSecurityError(
            "ATP requires TLS 1.3 with X25519MLKEM768 (spec §7.7), but " + reason + "."
        )
    if cafile is None:
        import certifi

        cafile = certifi.where()
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if client_enforces_groups():
        context.set_groups(":".join(chosen))  # type: ignore[attr-defined]
        if not any(GROUP_CODES[g] in offered_groups(context) for g in chosen):
            raise TransportSecurityError(
                "ATP requires TLS 1.3 with X25519MLKEM768 (spec §7.7), but "
                + _policy_reason("the TLS context")
            )
    else:
        logger.debug(
            "Python %s has no SSLContext.set_groups; using OpenSSL's default groups "
            "(X25519MLKEM768 first) and relying on the server to require ML-KEM",
            ".".join(map(str, __import__("sys").version_info[:3])),
        )
    return context


def is_loopback(url: str) -> bool:
    """True for a URL on this host (development servers over plain HTTP)."""
    host = (urlsplit(url).hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


__all__ = [
    "TLS_ALERTS",
    "DEFAULT_GROUPS",
    "PERMITTED_GROUPS",
    "GROUP_CODES",
    "TransportSecurityError",
    "X25519MLKEM768",
    "client_enforces_groups",
    "is_loopback",
    "offered_groups",
    "parse_client_hello_groups",
    "pq_ssl_context",
    "pq_tls_support",
    "tls_alert",
    "transport_security_error",
]
