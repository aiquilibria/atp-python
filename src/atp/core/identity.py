"""
ATP system identity — spec v0.3 §4.5, §4.6, §11.4

A registered system's DID is its System URI rewritten by the did:web method::

    System URI:  https://exchange.example.com/systems/a1b2b3
    DID:         did:web:exchange.example.com:systems:a1b2b3
    Document:    https://exchange.example.com/systems/a1b2b3/did.json

The Exchange keeps every key a system registered, with ``valid_from``,
``valid_until``, and ``compromised_since`` times, and serves the history at
``GET /systems/{id}/keys`` as a JWK Set. A signature is valid only if its key was
valid at the signing time the signed object asserts (``iat``) and that time precedes
the key's ``compromised_since``. The Exchange's countersignature keys are published
the same way at ``GET /exchange/keys``.

**Reading keys (v0.3 §4.6, §11.4).** A system's DID document, key history, and
metadata, and the Exchange's countersignature keys, are read with an Exchange
credential (an API key, ``Authorization: Bearer <key>``): an Exchange does not serve
them without one. A generic did:web resolver, which holds
none, cannot resolve these DIDs, and a verifier that is not a participant of a
system's Exchange cannot verify that system's signatures; it refuses them.

``KeyResolver`` answers "which keys of DID D were valid at time t"; the
``ExchangeResolver`` answers it from the verifier's own Exchange with its API key,
caching each history for a short time.
"""

import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlsplit

from atp.core.exceptions import (
    ATPForeignExchangeError,
    ATPKeyError,
    ATPNotFoundError,
    ATPUnrecognizedExchangeError,
)
from atp.core.hashing import canonical_json, parse_timestamp
from atp.core.keys import Signer, VerifyingKey, b64url_decode, b64url_encode, validate_kid

DID_WEB_PREFIX = "did:web:"

# The verification relationships each registered key is referenced from (§4.6).
VERIFICATION_RELATIONSHIPS = (
    "authentication",
    "assertionMethod",
    "capabilityDelegation",
    "capabilityInvocation",
)


# ---------------------------------------------------------------------------
# did:web
# ---------------------------------------------------------------------------


def did_from_system_uri(system_uri: str) -> str:
    """Rewrite a System URI as its did:web DID (spec §4.6); the scheme is dropped."""
    parts = urlsplit(system_uri)
    if not parts.hostname:
        raise ValueError(f"Not a System URI: {system_uri!r}")
    host = parts.hostname.lower()
    if parts.port is not None:
        host += "%3A" + str(parts.port)
    segments = [quote(unquote(s), safe="") for s in parts.path.split("/") if s]
    return ":".join([DID_WEB_PREFIX + host, *segments])


def same_system(a: Any, b: Any) -> bool:
    """
    Whether two System URIs identify the same system (spec §5.1): compared by the
    did:web DID each names (§4.6), not as strings, so that the https URL derived from a
    DID matches the System URI of an Exchange reached at an http:// base, as in
    development. Each must be an http or https URL with a host and no user information,
    query, or fragment; anything else identifies no system and matches nothing.
    """
    x, y = _system_did(a), _system_did(b)
    return x is not None and x == y


def _system_did(system_uri: Any) -> str | None:
    if not isinstance(system_uri, str) or "#" in system_uri or "?" in system_uri:
        return None
    try:
        parts = urlsplit(system_uri)
        if parts.scheme.lower() not in ("http", "https") or "@" in parts.netloc:
            return None
        return did_from_system_uri(system_uri)
    except ValueError:
        return None


def split_did_url(did_url: str) -> tuple[str, str | None]:
    """Split a DID URL into its DID and fragment (``did:web:…#k1`` → ``did:web:…``, ``k1``)."""
    did, _, fragment = did_url.partition("#")
    return did.split("?", 1)[0], (fragment or None)


def system_uri_from_did(did: str) -> str:
    """The https URL a did:web DID names (its System URI for a registered system)."""
    did, _ = split_did_url(did)
    if not did.startswith(DID_WEB_PREFIX):
        raise ValueError(f"Not a did:web DID: {did!r}")
    host, *segments = did[len(DID_WEB_PREFIX) :].split(":")
    if not host:
        raise ValueError(f"Not a did:web DID: {did!r}")
    path = "/".join(quote(unquote(s), safe="") for s in segments)
    return f"https://{unquote(host)}" + (f"/{path}" if path else "")


def did_document_url(did: str) -> str:
    """The URL of a did:web DID document (``…/did.json``)."""
    base = system_uri_from_did(did)
    if urlsplit(base).path in ("", "/"):
        return base.rstrip("/") + "/.well-known/did.json"
    return base + "/did.json"


def same_principal(a: str, b: str) -> bool:
    """DIDs compare without fragments (UCAN principal alignment)."""
    return split_did_url(a)[0] == split_did_url(b)[0]


# ---------------------------------------------------------------------------
# Registered keys and key history
# ---------------------------------------------------------------------------


def _utc(at: datetime) -> datetime:
    return at if at.tzinfo is not None else at.replace(tzinfo=UTC)


def _second(at: datetime) -> datetime:
    """``at`` in UTC, truncated to the whole second: the precision of key validity."""
    return _utc(at).astimezone(UTC).replace(microsecond=0)


def _time(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return _utc(value)
    return parse_timestamp(value)


@dataclass(frozen=True)
class RegisteredKey:
    """
    A key a system (or the Exchange) registered, with its validity (spec §4.6, §11.4).

    ``kid`` is the bare key identifier (the fragment of a DID URL). A key with no
    ``valid_from`` (one read from a DID document, which lists only current keys) is
    treated as valid from the start.
    """

    kid: str
    key: VerifyingKey
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    compromised_since: datetime | None = None

    @property
    def alg(self) -> str:
        return self.key.alg

    def valid_at(self, at: datetime) -> bool:
        """
        True when a signature made at ``at`` with this key is valid: on or after
        ``valid_from``, before ``valid_until``, and before ``compromised_since``
        (not the time the revocation was recorded).

        The comparison is at whole-second precision (spec §4.6): ``at`` and the
        validity times are each truncated to the second, so a signed object whose
        ``iat`` (whole seconds) falls in the second a key became valid is valid,
        even when an Exchange serves ``valid_from`` with a fraction.
        """
        at = _second(at)
        if self.valid_from is not None and at < _second(self.valid_from):
            return False
        if self.valid_until is not None and at >= _second(self.valid_until):
            return False
        return self.compromised_since is None or at < _second(self.compromised_since)


def parse_key_entry(entry: dict[str, Any]) -> RegisteredKey:
    """
    Parse one key of a key history or key set.

    Accepted forms: a JOSE AKP JWK with ``kid`` (``/exchange/keys``); an entry with
    ``publicKeyJwk`` (DID document form); or the registration form
    ``{kid, alg, public_key}`` (§4.5). Validity members are read when present.
    """
    if not isinstance(entry, dict):
        raise ATPKeyError("A key entry is an object")
    jwk = entry.get("publicKeyJwk") or entry.get("jwk")
    if isinstance(jwk, dict):
        key = VerifyingKey.from_jwk(jwk)
        kid = entry.get("kid") or entry.get("id") or jwk.get("kid")
    elif entry.get("kty") == "AKP":
        key = VerifyingKey.from_jwk(entry)
        kid = entry.get("kid")
    elif "public_key" in entry:
        key = VerifyingKey(entry.get("alg", ""), b64url_decode(entry["public_key"]))
        kid = entry.get("kid")
    else:
        raise ATPKeyError("A key entry carries a JWK or a public_key")
    if not isinstance(kid, str) or not kid:
        raise ATPKeyError("A key entry needs a kid")
    kid = validate_kid(kid.rsplit("#", 1)[-1])
    try:
        return RegisteredKey(
            kid=kid,
            key=key,
            valid_from=_time(entry.get("valid_from")),
            valid_until=_time(entry.get("valid_until")),
            compromised_since=_time(entry.get("compromised_since")),
        )
    except ValueError as e:
        raise ATPKeyError(f"Malformed key validity time: {e}") from e


def parse_key_list(data: Any) -> list[RegisteredKey]:
    """Parse a key history or key set: a list of entries, or ``{"keys": [...]}``."""
    entries = data.get("keys") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ATPKeyError('A key list is an array or an object with "keys"')
    return [parse_key_entry(e) for e in entries]


def parse_did_document(document: dict[str, Any], did: str | None = None) -> list[RegisteredKey]:
    """
    The keys of a DID document (spec §4.6): each ``JsonWebKey`` verification method.
    These are the keys currently valid; history is served at ``/systems/{id}/keys``.
    """
    if not isinstance(document, dict):
        raise ATPKeyError("A DID document is an object")
    if did is not None and document.get("id") != split_did_url(did)[0]:
        raise ATPKeyError("DID document id does not match the DID")
    methods = document.get("verificationMethod") or []
    return [parse_key_entry(m) for m in methods if isinstance(m, dict)]


def build_did_document(
    did: str,
    keys: dict[str, VerifyingKey],
    challenge_url: str | None = None,
) -> dict[str, Any]:
    """Build the DID document of §4.6 for ``keys`` (``kid`` → key)."""
    refs = [f"#{kid}" for kid in keys]
    document: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1"],
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#{kid}",
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": key.to_jwk(),
            }
            for kid, key in keys.items()
        ],
    }
    for relationship in VERIFICATION_RELATIONSHIPS:
        document[relationship] = list(refs)
    if challenge_url:
        document["service"] = [
            {"id": "#atp-challenge", "type": "ATPChallenge", "serviceEndpoint": challenge_url}
        ]
    return document


def keys_valid_at(
    keys: list[RegisteredKey], at: datetime, kid: str | None = None
) -> list[RegisteredKey]:
    """The keys of ``keys`` (only ``kid`` when given) valid at ``at``."""
    return [k for k in keys if (kid is None or k.kid == kid) and k.valid_at(at)]


# ---------------------------------------------------------------------------
# Proof of possession (registration and key rotation)
# ---------------------------------------------------------------------------


KEY_PROOF_PREFIX = "atp-key-proof|"


def key_proof_message(request: dict[str, Any]) -> bytes:
    """
    The message each key signs (spec §4.5, §4.6): the UTF-8 encoding of
    ``"atp-key-proof|"`` followed by the canonical JSON of ``request`` without
    ``key_proof``.
    """
    body = {k: v for k, v in request.items() if k != "key_proof"}
    return (KEY_PROOF_PREFIX + canonical_json(body)).encode("utf-8")


def sign_key_proof(request: dict[str, Any], keys: list[Signer]) -> list[dict[str, str]]:
    """
    The ``key_proof`` of a registration (spec §4.5) or key change (§4.6): a
    signature by each of ``keys`` over ``"atp-key-proof|"`` + the canonical JSON
    (RFC 8785) of ``request`` without ``key_proof``, as ``[{"kid": …, "sig": …}]``.
    """
    message = key_proof_message(request)
    return [{"kid": k.kid, "sig": b64url_encode(k.sign(message))} for k in keys]


def verify_key_proof(request: dict[str, Any], keys: dict[str, VerifyingKey]) -> bool:
    """
    True when ``request["key_proof"]`` carries a valid signature by every key of
    ``keys`` (``kid`` → key) over the request without ``key_proof``.
    """
    proofs = request.get("key_proof")
    if not isinstance(proofs, list) or not keys:
        return False
    message = key_proof_message(request)
    signed: set[str] = set()
    for proof in proofs:
        if not isinstance(proof, dict):
            return False
        kid, sig = proof.get("kid"), proof.get("sig")
        key = keys.get(kid) if isinstance(kid, str) else None
        if key is None or not isinstance(sig, str):
            return False
        try:
            if not key.verify(b64url_decode(sig), message):
                return False
        except ATPKeyError:
            return False
        signed.add(kid)  # type: ignore[arg-type]
    return signed == set(keys)


def registration_keys(request: dict[str, Any]) -> dict[str, VerifyingKey]:
    """The ``keys`` of a registration request, ``kid`` → key."""
    entries = request.get("keys")
    if not isinstance(entries, list) or not entries:
        raise ATPKeyError("A registration MUST include keys (spec §4.5)")
    parsed = [parse_key_entry(e) for e in entries]
    return {k.kid: k.key for k in parsed}


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


class KeyResolver(Protocol):
    """
    Resolves registered systems by DID.

    ``key_history`` raises ``ATPNotFoundError`` for a DID that is not a registered
    system, ``ATPUnrecognizedExchangeError`` for a DID at an Exchange the resolver
    does not serve (``ATPForeignExchangeError`` when it recognizes that Exchange but
    holds no credential for it), ``ATPCredentialRequiredError`` when the resolver's
    Exchange requires a credential and refuses it or gets none (spec v0.3 §4.6), and another
    ``ATPError`` when the Exchange cannot be reached.
    """

    async def key_history(self, did: str) -> list[RegisteredKey]: ...

    async def system_type(self, did: str) -> str: ...


@dataclass
class _Entry:
    value: Any
    expires: float


class ExchangeResolver:
    """
    A caching ``KeyResolver`` for systems registered at this client's Exchange.

    Key histories and system records are read with an Exchange credential (spec
    v0.3 §4.6): a system of this client's Exchange is resolved through the client,
    with its API key (``GET /systems/{id}/keys``; ``GET /systems/{id}`` for the
    record, which carries the ``type``). The client must hold a credential: a read
    without one, or one the Exchange refuses, raises ``ATPCredentialRequiredError``,
    and nothing is resolved without it.

    A system of another recognized Exchange cannot be resolved: this resolver holds
    no credential for that Exchange and reads keys at its own Exchange only (reads
    between Exchanges belong to spec §16). Its key history and record raise ``ATPForeignExchangeError``
    (an ``ATPUnrecognizedExchangeError``, refused with -32004) without a request, so
    its signatures are refused as unverifiable rather than accepted; public reads
    between Exchanges belong to interoperation (§16). A DID whose host is not a
    recognized Exchange raises ``ATPUnrecognizedExchangeError`` (-32004). Entries
    are cached for ``ttl_seconds``; a lookup that finds no key valid for a signature
    bypasses the cache once.

    Args:
        client: An ``ATPClient`` for this system's Exchange, holding its API key.
        recognized_exchanges: Base URIs (``https://host[/path]``, the part of a
            System URI before ``/systems/``) of further Exchanges whose DIDs are
            recognized: ``locate`` names their systems, and their key histories and
            records raise ``ATPForeignExchangeError``.
        ttl_seconds: How long resolved entries are reused.
        clock: Monotonic clock (for tests).
    """

    def __init__(
        self,
        client: Any,
        *,
        recognized_exchanges: Iterable[str] = (),
        ttl_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.client = client
        self.recognized_exchanges = [e.rstrip("/") for e in recognized_exchanges]
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._histories: dict[str, _Entry] = {}
        self._types: dict[str, _Entry] = {}

    @staticmethod
    def _under(target: Any, base_uri: str) -> str | None:
        base = urlsplit(base_uri)
        base_path = base.path.rstrip("/") + "/systems/"
        if (target.hostname, target.port) != (base.hostname, base.port) or not (
            target.path.startswith(base_path)
        ):
            return None
        system_id = unquote(target.path[len(base_path) :])
        return system_id if system_id and "/" not in system_id else None

    def locate(self, did: str) -> tuple[str, bool]:
        """
        The system id of a DID and whether it is at this client's Exchange; raises
        ``ATPUnrecognizedExchangeError`` when its host is not a recognized Exchange.
        """
        target = urlsplit(system_uri_from_did(did))
        own = self._under(target, self.client.exchange_base_uri())
        if own is not None:
            return own, True
        for base in self.recognized_exchanges:
            other = self._under(target, base)
            if other is not None:
                return other, False
        raise ATPUnrecognizedExchangeError(f"{did} is not a system of a recognized Exchange")

    def system_id(self, did: str) -> str:
        """The system id of a DID at a recognized Exchange."""
        return self.locate(did)[0]

    async def _cached(
        self,
        cache: dict[str, _Entry],
        did: str,
        fetch: Callable[[str], Awaitable[Any]],
        refresh: bool,
    ) -> Any:
        did = split_did_url(did)[0]
        now = self._clock()
        entry = cache.get(did)
        if entry is not None and entry.expires > now and not refresh:
            return entry.value
        value = await fetch(did)
        cache[did] = _Entry(value, now + self.ttl_seconds)
        return value

    def _own(self, did: str, what: str) -> str:
        """The system id of ``did`` at this client's Exchange; raises for another."""
        system_id, own = self.locate(did)
        if not own:
            raise ATPForeignExchangeError(
                f"cannot read the {what} of {did}: it is a system of another Exchange, "
                "for which this verifier holds no credential; it reads keys and system "
                "records at its own Exchange only (reads between Exchanges belong to "
                "spec §16), so its signatures cannot be verified here"
            )
        return system_id

    async def _fetch_history(self, did: str) -> list[RegisteredKey]:
        system_id = self._own(did, "key history")
        result: list[RegisteredKey] = await self.client.get_key_history(system_id)
        return result

    async def key_history(self, did: str, *, refresh: bool = False) -> list[RegisteredKey]:
        result: list[RegisteredKey] = await self._cached(
            self._histories, did, self._fetch_history, refresh
        )
        return result

    async def system(self, did: str) -> Any:
        """
        The registration record of ``did`` (cached), read with the client's API key
        from this client's Exchange; ``ATPForeignExchangeError`` for a system of
        another Exchange.
        """

        async def fetch(did: str) -> Any:
            system_id = self._own(did, "record")
            return await self.client.get_system(system_id)

        return await self._cached(self._types, did, fetch, False)

    async def system_type(self, did: str) -> str:
        return str((await self.system(did)).type)

    async def keys_valid_at(
        self, did: str, at: datetime, kid: str | None = None
    ) -> list[RegisteredKey]:
        """The keys of ``did`` valid at ``at``, re-fetching the history once if none are."""
        found = keys_valid_at(await self.key_history(did), at, kid)
        if not found:
            found = keys_valid_at(await self.key_history(did, refresh=True), at, kid)
        return found


class StaticResolver:
    """A fixed ``KeyResolver`` (for tests and closed deployments): DID → keys and type."""

    def __init__(
        self,
        keys: dict[str, list[RegisteredKey]],
        types: dict[str, str] | None = None,
    ):
        self._keys = {split_did_url(d)[0]: v for d, v in keys.items()}
        self._types = {split_did_url(d)[0]: v for d, v in (types or {}).items()}

    async def key_history(self, did: str) -> list[RegisteredKey]:
        try:
            return self._keys[split_did_url(did)[0]]
        except KeyError:
            raise ATPNotFoundError(f"{did} is not a registered system") from None

    async def system_type(self, did: str) -> str:
        try:
            return self._types[split_did_url(did)[0]]
        except KeyError:
            raise ATPNotFoundError(f"{did} is not a registered system") from None


async def resolve_keys_valid_at(
    resolver: KeyResolver, did: str, at: datetime, kid: str | None = None
) -> list[RegisteredKey]:
    """The keys of ``did`` valid at ``at`` through any ``KeyResolver``."""
    method = getattr(resolver, "keys_valid_at", None)
    if method is not None:
        result: list[RegisteredKey] = await method(did, at, kid)
        return result
    return keys_valid_at(await resolver.key_history(did), at, kid)


__all__ = [
    "DID_WEB_PREFIX",
    "ExchangeResolver",
    "KeyResolver",
    "RegisteredKey",
    "StaticResolver",
    "build_did_document",
    "did_document_url",
    "did_from_system_uri",
    "key_proof_message",
    "keys_valid_at",
    "parse_did_document",
    "parse_key_entry",
    "parse_key_list",
    "registration_keys",
    "resolve_keys_valid_at",
    "same_principal",
    "sign_key_proof",
    "split_did_url",
    "system_uri_from_did",
    "verify_key_proof",
]
