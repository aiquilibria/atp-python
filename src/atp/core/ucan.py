"""
UCAN 1.0 delegations and invocations — spec v0.3 §7.5, §7.6

ATP carries authority in UCAN 1.0 tokens (https://github.com/ucan-wg/spec): a
**delegation** (``ucan/dlg@1.0.0``) grants a command under a policy, and an
**invocation** (``ucan/inv@1.0.0``) exercises it. Every token is a DAG-CBOR envelope::

    [ <signature bytes>, { "h": <varsig header>, "ucan/dlg@1.0.0": { …payload… } } ]

The signature is by the payload's ``iss`` over the DAG-CBOR bytes of the second
element (the ``SigPayload``, header included), and a token is named by the CIDv1 of
the whole envelope (dag-cbor, sha2-256, base58btc ``zdpu…``).

**Varsig.** The header is Varsig v1 (``0x34 0x01``), the signature algorithm, and
the payload encoding (DAG-CBOR, ``0x71``). The varsig registry has no ML-DSA entry
yet; the provisional headers use the algorithm's public key multicodec as a single
segment, with no hash segment since ML-DSA hashes internally::

    ML-DSA-65   34 01 91 24 71      (mldsa-65-pub, 0x1211)
    ML-DSA-87   34 01 92 24 71      (mldsa-87-pub, 0x1212)

These are the codes of the Rust ``pq-ucan`` crate (docs/wire-format.md) and of the
Go ``ucantone`` library, which registers ``0x1210`` (ML-DSA-44) the same way. They
are replaced by the registered codes once assigned (§7.5 note).

**Strictness.** Decoding rejects anything but strict DAG-CBOR, an envelope of any
other shape, unknown payload fields, an invocation ``aud`` equal to its ``sub`` and
an empty invocation ``meta`` (both forbidden on the wire by UCAN Invocation), and
timestamps outside ±(2^53 − 1).
"""

import os
from dataclasses import dataclass, field
from typing import Any

from atp.core.dagcbor import CID, DAG_CBOR, DagCborError, decode, decode_varint, encode
from atp.core.dagcbor import encode_varint as _varint
from atp.core.exceptions import ATPError, ATPKeyError
from atp.core.keys import (
    SigningKey,
    VerifyingKey,
    algorithm,
    algorithm_for_multicodec,
    b64url_decode,
    b64url_encode,
)
from atp.core.policy import PolicyError, validate_policy

DELEGATION_TAG = "ucan/dlg@1.0.0"
INVOCATION_TAG = "ucan/inv@1.0.0"

VARSIG_PREFIX = 0x34
VARSIG_VERSION = 0x01

NONCE_LENGTH = 12  # UCAN: "a random 12-byte nonce is sufficient"
_MAX_TIME = 2**53 - 1

_DELEGATION_FIELDS = {"iss", "aud", "sub", "cmd", "pol", "nonce", "meta", "nbf", "exp"}
_DELEGATION_REQUIRED = {"iss", "aud", "sub", "cmd", "pol", "nonce", "exp"}
_INVOCATION_FIELDS = {
    "iss",
    "sub",
    "aud",
    "cmd",
    "args",
    "prf",
    "meta",
    "nonce",
    "exp",
    "iat",
    "cause",
}
_INVOCATION_REQUIRED = {"iss", "sub", "cmd", "args", "prf", "nonce", "exp"}


class UCANError(ATPError, ValueError):
    """A UCAN token is malformed, or a field value is not allowed."""


# ---------------------------------------------------------------------------
# Varsig
# ---------------------------------------------------------------------------


def varsig_header(alg: str) -> bytes:
    """The Varsig v1 header for ``alg`` over DAG-CBOR (provisional ML-DSA codes)."""
    return (
        bytes((VARSIG_PREFIX, VARSIG_VERSION))
        + _varint(algorithm(alg).multicodec)
        + bytes((DAG_CBOR,))
    )


def parse_varsig_header(header: bytes) -> str:
    """The signature algorithm a Varsig header names; only DAG-CBOR payloads are accepted."""
    try:
        if len(header) < 3 or header[0] != VARSIG_PREFIX or header[1] != VARSIG_VERSION:
            raise UCANError("not a Varsig v1 header")
        code, i = decode_varint(header, 2)
        encoding, j = decode_varint(header, i)
        alg = algorithm_for_multicodec(code)
    except (DagCborError, ATPKeyError) as e:
        raise UCANError(f"unsupported Varsig header {header.hex()}: {e}") from e
    if encoding != DAG_CBOR or j != len(header):
        raise UCANError(f"Varsig header {header.hex()} does not name a DAG-CBOR payload")
    return alg


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def validate_command(cmd: Any) -> str:
    """A command is lowercase, begins with ``/``, and has no empty or trailing segment."""
    if (
        not isinstance(cmd, str)
        or not cmd.startswith("/")
        or cmd != cmd.lower()
        or (cmd != "/" and (cmd.endswith("/") or "//" in cmd))
    ):
        raise UCANError(f"not a UCAN command: {cmd!r}")
    return cmd


def command_covers(parent: str, child: str) -> bool:
    """True when ``child`` equals ``parent`` or is a sub-path of it (``/`` covers all)."""
    return parent == "/" or child == parent or child.startswith(parent + "/")


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Token:
    """A signed UCAN token: its envelope bytes, payload, and signature algorithm."""

    envelope: bytes = field(repr=False)
    tag: str
    payload: dict[str, Any] = field(repr=False)
    alg: str
    signature: bytes = field(repr=False)
    header: bytes = field(repr=False)

    @property
    def cid(self) -> CID:
        """The token's content identifier (CIDv1 dag-cbor sha2-256 of the envelope)."""
        return CID.of(self.envelope)

    @property
    def signed_bytes(self) -> bytes:
        """The DAG-CBOR bytes the signature covers (the ``SigPayload``)."""
        return encode({"h": self.header, self.tag: self.payload})

    def verify_signature(self, key: VerifyingKey) -> bool:
        """True when ``key`` (of ``alg``) verifies the envelope signature."""
        return key.alg == self.alg and key.verify(self.signature, self.signed_bytes)

    def to_base64url(self) -> str:
        """The envelope as base64url, as ATP transports carry it (§7.5)."""
        return b64url_encode(self.envelope)

    # Common payload fields
    @property
    def iss(self) -> str:
        return str(self.payload["iss"])

    @property
    def sub(self) -> str | None:
        sub = self.payload["sub"]
        return None if sub is None else str(sub)

    @property
    def cmd(self) -> str:
        return str(self.payload["cmd"])

    @property
    def nonce(self) -> bytes:
        return bytes(self.payload["nonce"])

    @property
    def exp(self) -> int | None:
        exp = self.payload["exp"]
        return None if exp is None else int(exp)

    @property
    def meta(self) -> dict[str, Any]:
        meta = self.payload.get("meta")
        return meta if isinstance(meta, dict) else {}

    @property
    def atp_meta(self) -> dict[str, Any]:
        """``meta.atp`` (spec §7.5, §7.6), or ``{}``."""
        atp = self.meta.get("atp")
        return atp if isinstance(atp, dict) else {}


class Delegation(Token):
    """A UCAN 1.0 delegation (``ucan/dlg@1.0.0``)."""

    @property
    def aud(self) -> str:
        return str(self.payload["aud"])

    @property
    def pol(self) -> list[Any]:
        return list(self.payload["pol"])

    @property
    def nbf(self) -> int | None:
        nbf = self.payload.get("nbf")
        return None if nbf is None else int(nbf)


class Invocation(Token):
    """A UCAN 1.0 invocation (``ucan/inv@1.0.0``)."""

    @property
    def aud(self) -> str:
        """The executor: ``aud`` when present, else the subject (UCAN Invocation)."""
        return str(self.payload.get("aud", self.payload["sub"]))

    @property
    def args(self) -> dict[str, Any]:
        return dict(self.payload["args"])

    @property
    def prf(self) -> list[CID]:
        return list(self.payload["prf"])

    @property
    def iat(self) -> int | None:
        iat = self.payload.get("iat")
        return None if iat is None else int(iat)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_time(name: str, value: Any, nullable: bool) -> None:
    if value is None and nullable:
        return
    if not _is_int(value) or not -_MAX_TIME <= value <= _MAX_TIME:
        raise UCANError(f"{name} must be an integer within ±(2^53 - 1)")


def _check_did(name: str, value: Any) -> None:
    if not isinstance(value, str) or not value.startswith("did:"):
        raise UCANError(f"{name} must be a DID")


def _check_delegation(payload: dict[str, Any]) -> None:
    unknown = set(payload) - _DELEGATION_FIELDS
    missing = _DELEGATION_REQUIRED - set(payload)
    if unknown or missing:
        raise UCANError(f"delegation fields: unknown {sorted(unknown)}, missing {sorted(missing)}")
    _check_did("iss", payload["iss"])
    _check_did("aud", payload["aud"])
    if payload["sub"] is not None:
        _check_did("sub", payload["sub"])
    validate_command(payload["cmd"])
    try:
        validate_policy(payload["pol"])
    except PolicyError as e:
        raise UCANError(f"pol: {e}") from e
    if not isinstance(payload["nonce"], bytes):
        raise UCANError("nonce must be bytes")
    if "meta" in payload and not isinstance(payload["meta"], dict):
        raise UCANError("meta must be a map")
    if "nbf" in payload:
        _check_time("nbf", payload["nbf"], nullable=False)
    _check_time("exp", payload["exp"], nullable=True)


def _check_invocation(payload: dict[str, Any]) -> None:
    unknown = set(payload) - _INVOCATION_FIELDS
    missing = _INVOCATION_REQUIRED - set(payload)
    if unknown or missing:
        raise UCANError(f"invocation fields: unknown {sorted(unknown)}, missing {sorted(missing)}")
    _check_did("iss", payload["iss"])
    _check_did("sub", payload["sub"])
    if "aud" in payload:
        _check_did("aud", payload["aud"])
        if payload["aud"] == payload["sub"]:
            raise UCANError("an invocation omits aud when it equals sub")
    validate_command(payload["cmd"])
    if not isinstance(payload["args"], dict):
        raise UCANError("args must be a map")
    if not isinstance(payload["prf"], list) or not all(isinstance(c, CID) for c in payload["prf"]):
        raise UCANError("prf must be a list of CIDs")
    if "meta" in payload and (not isinstance(payload["meta"], dict) or not payload["meta"]):
        raise UCANError("meta must be a non-empty map (omitted when empty)")
    if not isinstance(payload["nonce"], bytes):
        raise UCANError("nonce must be bytes")
    _check_time("exp", payload["exp"], nullable=True)
    if "iat" in payload:
        _check_time("iat", payload["iat"], nullable=False)
    if "cause" in payload and not isinstance(payload["cause"], CID):
        raise UCANError("cause must be a CID")


# ---------------------------------------------------------------------------
# Signing and decoding
# ---------------------------------------------------------------------------


def _sign(key: SigningKey, tag: str, payload: dict[str, Any]) -> dict[str, Any]:
    header = varsig_header(key.alg)
    sig_payload = {"h": header, tag: payload}
    signature = key.sign(encode(sig_payload))
    return {
        "envelope": encode([signature, sig_payload]),
        "tag": tag,
        "payload": payload,
        "alg": key.alg,
        "signature": signature,
        "header": header,
    }


def _nonce(nonce: bytes | None) -> bytes:
    return os.urandom(NONCE_LENGTH) if nonce is None else bytes(nonce)


def sign_delegation(
    key: SigningKey,
    *,
    iss: str,
    aud: str,
    sub: str | None,
    cmd: str,
    pol: list[Any] | None = None,
    exp: int | None,
    nbf: int | None = None,
    meta: dict[str, Any] | None = None,
    nonce: bytes | None = None,
) -> Delegation:
    """Sign a UCAN 1.0 delegation with ``key`` (a registered key of ``iss``)."""
    payload: dict[str, Any] = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "cmd": cmd,
        "pol": list(pol or []),
        "nonce": _nonce(nonce),
        "exp": exp,
    }
    if nbf is not None:
        payload["nbf"] = nbf
    if meta:
        payload["meta"] = meta
    _check_delegation(payload)
    return Delegation(**_sign(key, DELEGATION_TAG, payload))


def sign_invocation(
    key: SigningKey,
    *,
    iss: str,
    sub: str,
    cmd: str,
    args: dict[str, Any],
    prf: list[CID] | None = None,
    exp: int | None,
    iat: int | None = None,
    aud: str | None = None,
    meta: dict[str, Any] | None = None,
    nonce: bytes | None = None,
    cause: CID | None = None,
) -> Invocation:
    """
    Sign a UCAN 1.0 invocation with ``key`` (a registered key of ``iss``).

    ``aud`` is written only when it differs from ``sub``; an invocation whose
    executor is its subject omits it (UCAN Invocation).
    """
    payload: dict[str, Any] = {
        "iss": iss,
        "sub": sub,
        "cmd": cmd,
        "args": args,
        "prf": list(prf or []),
        "nonce": _nonce(nonce),
        "exp": exp,
    }
    if aud is not None and aud != sub:
        payload["aud"] = aud
    if iat is not None:
        payload["iat"] = iat
    if meta:
        payload["meta"] = meta
    if cause is not None:
        payload["cause"] = cause
    _check_invocation(payload)
    return Invocation(**_sign(key, INVOCATION_TAG, payload))


def _decode_envelope(data: bytes) -> tuple[bytes, str, dict[str, Any], str, bytes]:
    try:
        value = decode(data)
    except DagCborError as e:
        raise UCANError(f"not a DAG-CBOR envelope: {e}") from e
    if not isinstance(value, list) or len(value) != 2:
        raise UCANError("a UCAN envelope is [signature, SigPayload]")
    signature, sig_payload = value
    if not isinstance(signature, bytes) or not isinstance(sig_payload, dict):
        raise UCANError("a UCAN envelope is [signature, SigPayload]")
    if len(sig_payload) != 2 or "h" not in sig_payload:
        raise UCANError("a SigPayload has exactly h and one payload")
    header = sig_payload["h"]
    if not isinstance(header, bytes):
        raise UCANError("h must be bytes")
    (tag,) = set(sig_payload) - {"h"}
    payload = sig_payload[tag]
    if not isinstance(payload, dict):
        raise UCANError("the token payload must be a map")
    return signature, tag, payload, parse_varsig_header(header), header


def decode_token(data: bytes | str) -> Delegation | Invocation:
    """
    Decode and structurally validate a delegation or invocation envelope (raw bytes
    or base64url). The signature is not checked here.
    """
    if isinstance(data, str):
        try:
            data = b64url_decode(data)
        except ATPKeyError as e:
            raise UCANError(f"not a base64url envelope: {e}") from e
    signature, tag, payload, alg, header = _decode_envelope(data)
    if tag == DELEGATION_TAG:
        _check_delegation(payload)
        return Delegation(bytes(data), tag, payload, alg, signature, header)
    if tag == INVOCATION_TAG:
        _check_invocation(payload)
        return Invocation(bytes(data), tag, payload, alg, signature, header)
    raise UCANError(f"unknown UCAN payload tag {tag!r}")


def decode_delegation(data: bytes | str) -> Delegation:
    """Decode a delegation envelope (see ``decode_token``)."""
    token = decode_token(data)
    if not isinstance(token, Delegation):
        raise UCANError("not a delegation")
    return token


def decode_invocation(data: bytes | str) -> Invocation:
    """Decode an invocation envelope (see ``decode_token``)."""
    token = decode_token(data)
    if not isinstance(token, Invocation):
        raise UCANError("not an invocation")
    return token


__all__ = [
    "DELEGATION_TAG",
    "Delegation",
    "INVOCATION_TAG",
    "Invocation",
    "Token",
    "UCANError",
    "command_covers",
    "decode_delegation",
    "decode_invocation",
    "decode_token",
    "parse_varsig_header",
    "sign_delegation",
    "sign_invocation",
    "validate_command",
    "varsig_header",
]
