"""
Transport security — spec v0.3 §7.7, §13.3

All ATP transport — Exchange API, Challenge endpoints, requests between systems —
MUST use TLS 1.3 with the post-quantum key exchange X25519MLKEM768 and MUST NOT
negotiate a key exchange without ML-KEM. ``pq_ssl_context()`` builds a client
context that offers only ML-KEM groups (X25519MLKEM768 by default; ML-KEM-1024 and
its hybrids are also permitted by §13.3) and refuses anything below TLS 1.3, so a
server without ML-KEM fails the handshake instead of downgrading.

Requirements:

* The ``ssl`` module must be linked against **OpenSSL 3.5 or later** (the first
  release with ML-KEM). ``ssl.OPENSSL_VERSION`` tells which one it is; many Python
  builds still ship OpenSSL 3.0.
* Groups are restricted with ``SSLContext.set_groups`` (Python 3.15 and later).
  On earlier Pythons the context's ``SSL_CTX`` is configured through
  ``SSL_CTX_set1_groups_list`` of the same libssl, located with ctypes; this relies
  on CPython's ``SSLContext`` object layout and is used only when ``set_groups`` is
  absent.

Deployments that configure TLS another way (for example an OpenSSL configuration
file with ``Groups = X25519MLKEM768``) pass their own context as
``ATPConfig(tls_context=...)``.
"""

import ctypes
import logging
import ssl
from collections.abc import Iterable
from urllib.parse import urlsplit

from atp.core.exceptions import ATPError

logger = logging.getLogger(__name__)

X25519MLKEM768 = "X25519MLKEM768"
# §13.3: X25519MLKEM768 is required; ML-KEM-1024 and its hybrids are also permitted.
PERMITTED_GROUPS = (X25519MLKEM768, "SecP384r1MLKEM1024", "MLKEM1024")
DEFAULT_GROUPS = (X25519MLKEM768,)
MIN_OPENSSL = (3, 5)

_SSL_CTRL_SET_GROUPS_LIST = 92  # SSL_CTX_set1_groups_list is SSL_CTX_ctrl(ctx, 92, 0, list)


class TransportSecurityError(ATPError):
    """Post-quantum TLS 1.3 (spec §7.7) cannot be configured with this Python and OpenSSL."""


def pq_tls_support() -> tuple[bool, str]:
    """Whether this runtime can require X25519MLKEM768, and why not when it cannot."""
    if ssl.OPENSSL_VERSION_INFO[:2] < MIN_OPENSSL:
        return False, (
            f"the ssl module is linked against {ssl.OPENSSL_VERSION}, which has no ML-KEM; "
            "OpenSSL 3.5 or later is needed"
        )
    if not hasattr(ssl.SSLContext, "set_groups") and not _ctypes_groups_available():
        return False, (
            "this Python has no SSLContext.set_groups (added in 3.15) and its libssl "
            "does not expose SSL_CTX_ctrl"
        )
    return True, "ok"


def _libssl() -> ctypes.CDLL:
    import _ssl

    return ctypes.CDLL(_ssl.__file__)


def _ctypes_groups_available() -> bool:
    try:
        return hasattr(_libssl(), "SSL_CTX_ctrl")
    except OSError:
        return False


def _set_groups(context: ssl.SSLContext, groups: str) -> None:
    setter = getattr(context, "set_groups", None)
    if setter is not None:  # Python 3.15+
        setter(groups)
        return
    # CPython's PySSLContext begins with the object header, then ``SSL_CTX *ctx``.
    ssl_ctx = ctypes.c_void_p.from_address(id(context) + object.__basicsize__).value
    ctrl = _libssl().SSL_CTX_ctrl
    ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p]
    ctrl.restype = ctypes.c_long
    if not ssl_ctx or ctrl(ssl_ctx, _SSL_CTRL_SET_GROUPS_LIST, 0, groups.encode("ascii")) != 1:
        raise TransportSecurityError(f"OpenSSL refused the key exchange groups {groups!r}")


def pq_ssl_context(
    groups: Iterable[str] = DEFAULT_GROUPS,
    *,
    cafile: str | None = None,
) -> ssl.SSLContext:
    """
    A client ``SSLContext`` for ATP transport (spec §7.7): certificate and hostname
    verification, TLS 1.3 only, and key exchange restricted to ML-KEM ``groups``.

    Args:
        groups: Key exchange groups, each one of ``PERMITTED_GROUPS``.
        cafile: CA bundle; defaults to certifi's, as httpx uses.

    Raises:
        TransportSecurityError: If the runtime cannot restrict key exchange to
            ML-KEM (see ``pq_tls_support``), or a group is not permitted.
    """
    chosen = list(groups)
    if not chosen or any(g not in PERMITTED_GROUPS for g in chosen):
        raise TransportSecurityError(
            f"Key exchange groups must be from {PERMITTED_GROUPS} (spec §7.7, §13.3): {chosen}"
        )
    supported, reason = pq_tls_support()
    if not supported:
        raise TransportSecurityError(
            "ATP requires TLS 1.3 with X25519MLKEM768 (spec §7.7), but " + reason + ". "
            "Run on a Python whose ssl module links OpenSSL 3.5 or later, or pass "
            "ATPConfig(tls_context=...) configured for it."
        )
    if cafile is None:
        import certifi

        cafile = certifi.where()
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    _set_groups(context, ":".join(chosen))
    return context


def is_loopback(url: str) -> bool:
    """True for a URL on this host (development servers over plain HTTP)."""
    host = (urlsplit(url).hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


__all__ = [
    "DEFAULT_GROUPS",
    "PERMITTED_GROUPS",
    "TransportSecurityError",
    "X25519MLKEM768",
    "is_loopback",
    "pq_ssl_context",
    "pq_tls_support",
]
