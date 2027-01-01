"""
ATP signing keys — spec v0.3 §4.6, §13.3

Every signature in ATP v0.3 uses a post-quantum algorithm: ML-DSA-65 (FIPS 204) is
required and ML-DSA-87 is permitted. Keys are exchanged in the JOSE algorithm key
pair form (``kty: "AKP"``) of the IETF JOSE/COSE ML-DSA draft::

    {"kty": "AKP", "alg": "ML-DSA-65", "pub": "<base64url public key>"}

and, for local storage only, with the 32-byte private seed as ``priv``. Signatures
use pure ML-DSA with an empty context string; the signing is hedged (randomized),
so two signatures over the same message differ and both verify.

ML-DSA is provided by pyca/cryptography, whose wheels carry an OpenSSL with FIPS 204
support; no system library is needed. SLH-DSA (FIPS 205), also permitted by §13.3,
is not offered by that library and is not supported here.
"""

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from atp.core.exceptions import ATPKeyError

ML_DSA_65 = "ML-DSA-65"
ML_DSA_87 = "ML-DSA-87"

# The algorithm a key uses unless the caller names another (spec §4.6: RECOMMENDED).
DEFAULT_ALGORITHM = ML_DSA_65

SEED_LENGTH = 32

# A key identifier: unique within the system; its DID URL is ``<DID>#<kid>`` (§4.6).
KID_PATTERN = re.compile(r"[A-Za-z0-9._~-]{1,64}")


def validate_kid(kid: Any) -> str:
    """Return ``kid`` unchanged, or raise unless it matches ``[A-Za-z0-9._~-]{1,64}``."""
    if not isinstance(kid, str) or not KID_PATTERN.fullmatch(kid):
        raise ATPKeyError(f"kid must match [A-Za-z0-9._~-]{{1,64}} (spec §4.6): {kid!r}")
    return kid


@dataclass(frozen=True)
class _Algorithm:
    name: str
    private_cls: Any
    public_cls: Any
    public_key_length: int
    signature_length: int
    # Public key multicodec (``mldsa-65-pub`` …); UCAN varsig headers reuse it (§7.5).
    multicodec: int


_ALGORITHMS: dict[str, _Algorithm] = {
    ML_DSA_65: _Algorithm(
        ML_DSA_65, mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309, 0x1211
    ),
    ML_DSA_87: _Algorithm(
        ML_DSA_87, mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627, 0x1212
    ),
}

SUPPORTED_ALGORITHMS = tuple(_ALGORITHMS)


def algorithm(name: str) -> _Algorithm:
    """Return the parameters of a supported signature algorithm (spec §13.3)."""
    try:
        return _ALGORITHMS[name]
    except KeyError, TypeError:
        raise ATPKeyError(
            f"Unsupported signature algorithm {name!r}; ATP v0.3 uses {', '.join(_ALGORITHMS)}"
        ) from None


def algorithm_for_multicodec(code: int) -> str:
    """Return the algorithm whose public key multicodec is ``code``."""
    for alg in _ALGORITHMS.values():
        if alg.multicodec == code:
            return alg.name
    raise ATPKeyError(f"No supported signature algorithm has multicodec 0x{code:x}")


def b64url_encode(data: bytes) -> str:
    """Base64url without padding (RFC 7515 §2)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode unpadded base64url strictly: the url alphabet only, no padding, no whitespace."""
    if not isinstance(text, str) or "=" in text or len(text) % 4 == 1:
        raise ATPKeyError("Malformed base64url")
    try:
        raw = text.encode("ascii")
        data = base64.b64decode(
            raw.replace(b"-", b"+").replace(b"_", b"/") + b"=" * (-len(raw) % 4), validate=True
        )
    except UnicodeEncodeError, binascii.Error, ValueError:
        raise ATPKeyError("Malformed base64url") from None
    if b64url_encode(data) != text:
        raise ATPKeyError("Non-canonical base64url")
    return data


@dataclass(frozen=True)
class VerifyingKey:
    """A public ML-DSA key."""

    alg: str
    public_bytes: bytes = field(repr=False)

    def __post_init__(self) -> None:
        params = algorithm(self.alg)
        if len(self.public_bytes) != params.public_key_length:
            raise ATPKeyError(
                f"{self.alg} public key must be {params.public_key_length} bytes, "
                f"got {len(self.public_bytes)}"
            )

    @classmethod
    def from_jwk(cls, jwk: dict[str, Any]) -> VerifyingKey:
        """Import a JOSE AKP public key (``{"kty": "AKP", "alg": …, "pub": …}``)."""
        if not isinstance(jwk, dict) or jwk.get("kty") != "AKP":
            raise ATPKeyError('A registered key is a JWK with "kty": "AKP"')
        return cls(alg=jwk.get("alg", ""), public_bytes=b64url_decode(jwk.get("pub", "")))

    def to_jwk(self, kid: str | None = None) -> dict[str, Any]:
        """Export as a JOSE AKP public key."""
        jwk: dict[str, Any] = {
            "kty": "AKP",
            "alg": self.alg,
            "pub": b64url_encode(self.public_bytes),
        }
        if kid is not None:
            jwk["kid"] = kid
        return jwk

    def verify(self, signature: bytes, message: bytes) -> bool:
        """True when ``signature`` is a valid ML-DSA signature over ``message``."""
        params = algorithm(self.alg)
        if (
            not isinstance(signature, (bytes, bytearray))
            or len(signature) != params.signature_length
        ):
            return False
        try:
            params.public_cls.from_public_bytes(self.public_bytes).verify(bytes(signature), message)
        except InvalidSignature, ValueError:
            return False
        return True


@runtime_checkable
class Signer(Protocol):
    """
    Anything that signs with a registered key (spec §4.6): ``alg``, ``kid``, its
    ``public_key``, and ``sign``, which returns a pure ML-DSA signature (empty
    context) over ``message``. ``SigningKey`` holds the key in process; a signer
    backed by a key service (a hardware security module, for example) keeps it there.
    """

    alg: str
    kid: str
    public_key: VerifyingKey

    def sign(self, message: bytes) -> bytes: ...


def registration_entry(key: Signer) -> dict[str, str]:
    """A signer's public key as listed in a registration's ``keys`` (spec §4.5)."""
    return {
        "kid": key.kid,
        "alg": key.alg,
        "public_key": b64url_encode(key.public_key.public_bytes),
    }


class SigningKey:
    """
    A private ML-DSA key and its key identifier.

    The private key is held as its 32-byte seed (FIPS 204 ``ξ``); it never leaves
    the system's control (spec §4.6). ``kid`` names the key in registration,
    ``key_proof``, and commit signatures.
    """

    def __init__(self, seed: bytes, *, alg: str = DEFAULT_ALGORITHM, kid: str = "k1"):
        params = algorithm(alg)
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_LENGTH:
            raise ATPKeyError(f"An ML-DSA private seed is {SEED_LENGTH} bytes")
        validate_kid(kid)
        self.alg = alg
        self.kid = kid
        self._seed = bytes(seed)
        self._key = params.private_cls.from_seed_bytes(self._seed)
        self.public_key = VerifyingKey(alg, self._key.public_key().public_bytes_raw())

    def __repr__(self) -> str:
        return f"SigningKey(alg={self.alg!r}, kid={self.kid!r})"

    @classmethod
    def generate(cls, *, alg: str = DEFAULT_ALGORITHM, kid: str = "k1") -> SigningKey:
        """Generate a fresh key."""
        params = algorithm(alg)
        return cls(params.private_cls.generate().private_bytes_raw(), alg=alg, kid=kid)

    @classmethod
    def from_jwk(cls, jwk: dict[str, Any]) -> SigningKey:
        """
        Import a private JOSE AKP key (``priv`` is the base64url seed). The public
        part, when present, must match the seed.
        """
        if not isinstance(jwk, dict) or jwk.get("kty") != "AKP" or "priv" not in jwk:
            raise ATPKeyError('A private key is a JWK with "kty": "AKP" and "priv"')
        key = cls(b64url_decode(jwk["priv"]), alg=jwk.get("alg", ""), kid=jwk.get("kid") or "k1")
        if "pub" in jwk and b64url_decode(jwk["pub"]) != key.public_key.public_bytes:
            raise ATPKeyError("JWK pub does not match its priv")
        return key

    def to_jwk(self, *, private: bool = False) -> dict[str, Any]:
        """Export as a JOSE AKP key; with ``private=True`` the seed is included as ``priv``."""
        jwk = self.public_key.to_jwk(self.kid)
        if private:
            jwk["priv"] = b64url_encode(self._seed)
        return jwk

    def sign(self, message: bytes) -> bytes:
        """Sign ``message`` (pure ML-DSA, empty context, hedged)."""
        signature: bytes = self._key.sign(message)
        return signature

    def registration_entry(self) -> dict[str, str]:
        """This key as listed in a registration's ``keys`` (spec §4.5)."""
        return registration_entry(self)


def signature_object(key: Signer, message: bytes, kid: str | None = None) -> dict[str, str]:
    """
    Sign ``message`` and return the ``{alg, kid, sig}`` object ATP uses for system
    commit signatures and countersignatures (spec §11.4, §11.6).
    """
    return {"kid": kid or key.kid, "alg": key.alg, "sig": b64url_encode(key.sign(message))}


__all__ = [
    "DEFAULT_ALGORITHM",
    "ML_DSA_65",
    "ML_DSA_87",
    "SUPPORTED_ALGORITHMS",
    "Signer",
    "SigningKey",
    "VerifyingKey",
    "algorithm",
    "algorithm_for_multicodec",
    "b64url_decode",
    "b64url_encode",
    "registration_entry",
    "signature_object",
    "validate_kid",
]
