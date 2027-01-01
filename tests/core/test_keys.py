"""ML-DSA keys, JOSE AKP JWKs, did:web identities, and key history (spec v0.3 §4.6, §13.3)."""

from datetime import UTC, datetime

import pytest

from atp.core.exceptions import (
    ATPCredentialRequiredError,
    ATPForeignExchangeError,
    ATPKeyError,
    ATPNotFoundError,
    ATPUnrecognizedExchangeError,
)
from atp.core.identity import (
    ExchangeResolver,
    StaticResolver,
    build_did_document,
    did_document_url,
    did_from_system_uri,
    parse_did_document,
    parse_key_entry,
    parse_key_list,
    resolve_keys_valid_at,
    same_principal,
    split_did_url,
    system_uri_from_did,
)
from atp.core.keys import (
    ML_DSA_65,
    ML_DSA_87,
    SigningKey,
    VerifyingKey,
    b64url_decode,
    b64url_encode,
    signature_object,
)

SEED = bytes(range(32))
DID = "did:web:exchange.example.com:systems:a1b2b3"


def test_key_from_seed_is_deterministic():
    a, b = SigningKey(SEED), SigningKey(SEED)
    assert a.public_key == b.public_key
    assert a.alg == ML_DSA_65 and len(a.public_key.public_bytes) == 1952


@pytest.mark.parametrize("alg,sig_len", [(ML_DSA_65, 3309), (ML_DSA_87, 4627)])
def test_sign_and_verify(alg, sig_len):
    key = SigningKey.generate(alg=alg)
    sig = key.sign(b"message")
    assert len(sig) == sig_len
    assert key.public_key.verify(sig, b"message")
    assert not key.public_key.verify(sig, b"messagE")
    assert not SigningKey.generate(alg=alg).public_key.verify(sig, b"message")
    assert not key.public_key.verify(sig[:-1], b"message")


def test_jwk_round_trip():
    key = SigningKey(SEED, kid="k7")
    public = key.to_jwk()
    assert set(public) == {"kty", "alg", "pub", "kid"}
    assert public["kty"] == "AKP" and public["alg"] == "ML-DSA-65" and public["kid"] == "k7"
    assert VerifyingKey.from_jwk(public) == key.public_key
    private = key.to_jwk(private=True)
    assert b64url_decode(private["priv"]) == SEED
    again = SigningKey.from_jwk(private)
    assert again.kid == "k7" and again.public_key == key.public_key


@pytest.mark.parametrize(
    "jwk",
    [
        {"kty": "OKP", "alg": "Ed25519", "pub": "AAAA"},
        {"kty": "AKP", "alg": "ML-DSA-44", "pub": b64url_encode(bytes(1312))},
        {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64url_encode(bytes(10))},
        {"kty": "AKP", "alg": "ML-DSA-65", "pub": "not base64url!"},
        {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64url_encode(bytes(1952)) + "="},
    ],
)
def test_bad_public_jwks_are_rejected(jwk):
    with pytest.raises(ATPKeyError):
        VerifyingKey.from_jwk(jwk)


def test_private_jwk_must_match_its_public_part():
    private = SigningKey(SEED).to_jwk(private=True)
    private["pub"] = SigningKey(bytes(32)).to_jwk()["pub"]
    with pytest.raises(ATPKeyError, match="does not match"):
        SigningKey.from_jwk(private)


def test_signature_object():
    key = SigningKey(SEED)
    obj = signature_object(key, b"m", kid=f"{DID}#k1")
    assert obj["alg"] == "ML-DSA-65" and obj["kid"] == f"{DID}#k1"
    assert key.public_key.verify(b64url_decode(obj["sig"]), b"m")


# ---------------------------------------------------------------------------
# did:web
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri,did",
    [
        ("https://exchange.example.com/systems/a1b2b3", DID),
        (
            "https://exchange.example.com/api/v1/systems/a1b2b3",
            "did:web:exchange.example.com:api:v1:systems:a1b2b3",
        ),
        ("http://localhost:8080/systems/x", "did:web:localhost%3A8080:systems:x"),
    ],
)
def test_did_from_system_uri(uri, did):
    assert did_from_system_uri(uri) == did
    assert system_uri_from_did(did) == uri.replace("http://", "https://")


def test_did_document_url_and_fragments():
    assert did_document_url(DID) == "https://exchange.example.com/systems/a1b2b3/did.json"
    assert did_document_url("did:web:example.com") == "https://example.com/.well-known/did.json"
    assert split_did_url(f"{DID}#k1") == (DID, "k1")
    assert same_principal(f"{DID}#k1", DID)
    assert not same_principal(DID, DID + "x")


def test_did_document_round_trip():
    key = SigningKey(SEED)
    doc = build_did_document(DID, {"k1": key.public_key}, "https://agent.example.com")
    assert doc["verificationMethod"][0]["id"] == f"{DID}#k1"
    assert doc["verificationMethod"][0]["publicKeyJwk"] == key.public_key.to_jwk()
    for rel in (
        "authentication",
        "assertionMethod",
        "capabilityDelegation",
        "capabilityInvocation",
    ):
        assert doc[rel] == ["#k1"]
    keys = parse_did_document(doc, DID)
    assert [(k.kid, k.key) for k in keys] == [("k1", key.public_key)]
    with pytest.raises(ATPKeyError):
        parse_did_document(doc, DID + "x")


# ---------------------------------------------------------------------------
# Key history
# ---------------------------------------------------------------------------


def _at(day: int) -> datetime:
    return datetime(2026, 3, day, tzinfo=UTC)


def test_key_validity_window():
    key = SigningKey(SEED)
    entry = parse_key_entry(
        {
            **key.registration_entry(),
            "valid_from": "2026-03-02T00:00:00Z",
            "valid_until": "2026-03-10T00:00:00Z",
        }
    )
    assert not entry.valid_at(_at(1))
    assert entry.valid_at(_at(2)) and entry.valid_at(_at(9))
    assert not entry.valid_at(_at(10))
    assert entry.valid_at(datetime(2026, 3, 5))  # naive times are UTC


def test_key_validity_at_whole_second_precision():
    # Validity times are whole seconds and compared with iat at second precision
    # (spec §4.6): an iat in the second a key became valid is valid, even when an
    # Exchange serves the time with a fraction.
    key = SigningKey(SEED)
    entry = parse_key_entry(
        {
            **key.public_key.to_jwk("k1"),
            "valid_from": "2026-03-02T12:00:00.4Z",
            "valid_until": "2026-03-02T13:00:00.6Z",
            "compromised_since": "2026-03-02T12:30:00.9Z",
        }
    )
    second = datetime(2026, 3, 2, 12, 0, 0, tzinfo=UTC)
    assert entry.valid_at(second)
    assert not entry.valid_at(datetime(2026, 3, 2, 11, 59, 59, 999999, tzinfo=UTC))
    assert entry.valid_at(datetime(2026, 3, 2, 12, 29, 59, 999999, tzinfo=UTC))
    assert not entry.valid_at(datetime(2026, 3, 2, 12, 30, 0, tzinfo=UTC)), (
        "compromised in that second"
    )
    assert not entry.valid_at(datetime(2026, 3, 2, 12, 30, 0, 100000, tzinfo=UTC))
    retired = parse_key_entry(
        {**key.public_key.to_jwk("k1"), "valid_until": "2026-03-02T13:00:00.6Z"}
    )
    assert retired.valid_at(datetime(2026, 3, 2, 12, 59, 59, 999999, tzinfo=UTC))
    assert not retired.valid_at(datetime(2026, 3, 2, 13, 0, 0, tzinfo=UTC)), (
        "retired in that second"
    )


def test_compromised_key_is_invalid_from_compromise():
    key = SigningKey(SEED)
    entry = parse_key_entry(
        {
            **key.public_key.to_jwk("k1"),
            "valid_from": "2026-03-01T00:00:00Z",
            "revoked_at": "2026-03-20T00:00:00Z",
            "compromised_since": "2026-03-05T00:00:00Z",
        }
    )
    assert entry.valid_at(_at(4))
    assert not entry.valid_at(_at(5))
    # Validity follows compromised_since, not the time the revocation was recorded.
    revoked_only = parse_key_entry(
        {**key.public_key.to_jwk("k1"), "revoked_at": "2026-03-20T00:00:00Z"}
    )
    assert revoked_only.valid_at(_at(21))


@pytest.mark.parametrize("kid", ["", "k 1", "k#1", "ключ", "x" * 65, "k/1"])
def test_kid_syntax(kid):
    with pytest.raises(ATPKeyError, match="kid"):
        SigningKey(SEED, kid=kid)
    if "#" not in kid:  # a DID URL's fragment is the kid
        with pytest.raises(ATPKeyError):
            parse_key_entry({**SigningKey(SEED).registration_entry(), "kid": kid})


def test_kid_syntax_accepts_the_unreserved_set():
    assert SigningKey(SEED, kid="Key-2026.12_a~1").kid == "Key-2026.12_a~1"


def test_jwk_set_entries():
    key = SigningKey(SEED, kid="exchange-2026-12")
    keys = parse_key_list(
        {
            "keys": [
                {
                    **key.public_key.to_jwk("exchange-2025-01"),
                    "valid_from": "2025-01-01T00:00:00Z",
                    "valid_until": "2026-01-01T00:00:00Z",
                },
                {**key.public_key.to_jwk("exchange-2026-12"), "valid_from": "2026-12-01T00:00:00Z"},
            ]
        }
    )
    assert [k.kid for k in keys] == ["exchange-2025-01", "exchange-2026-12"]
    assert keys[0].valid_at(_at(1).replace(year=2025)) and not keys[0].valid_at(_at(1))


def test_key_list_forms():
    key = SigningKey(SEED)
    did_form = {"id": f"{DID}#k2", "publicKeyJwk": key.public_key.to_jwk()}
    keys = parse_key_list({"keys": [key.registration_entry(), did_form]})
    assert [k.kid for k in keys] == ["k1", "k2"]
    assert parse_key_list([key.public_key.to_jwk("k3")])[0].kid == "k3"
    with pytest.raises(ATPKeyError):
        parse_key_list({"keys": [{"kid": "k1"}]})
    with pytest.raises(ATPKeyError):
        parse_key_list("nope")


async def test_static_resolver():
    key = SigningKey(SEED)
    entry = parse_key_entry({**key.registration_entry(), "valid_from": "2026-03-02T00:00:00Z"})
    resolver = StaticResolver({DID: [entry]}, {DID: "agent"})
    assert await resolve_keys_valid_at(resolver, f"{DID}#k1", _at(3)) == [entry]
    assert await resolve_keys_valid_at(resolver, DID, _at(1)) == []
    assert await resolver.system_type(DID) == "agent"
    with pytest.raises(ATPNotFoundError):
        await resolver.key_history(DID + "x")


class _Exchange:
    def __init__(self, keys):
        self.keys = keys
        self.calls = 0
        self.public: list[str] = []
        self.records: list[str] = []

    async def get_public_system(self, system_uri: str):
        from types import SimpleNamespace

        self.records.append(system_uri)
        return SimpleNamespace(type="construct")

    async def get_public_key_history(self, system_uri: str):
        self.public.append(system_uri)
        return self.keys

    def exchange_base_uri(self) -> str:
        return "https://exchange.example.com"

    async def get_key_history(self, system_id: str):
        assert system_id == "a1b2b3"
        self.calls += 1
        return self.keys


async def test_exchange_resolver_caches_and_refreshes():
    key = SigningKey(SEED)
    entry = parse_key_entry({**key.registration_entry(), "valid_from": "2026-03-02T00:00:00Z"})
    exchange = _Exchange([entry])
    now = [0.0]
    resolver = ExchangeResolver(exchange, ttl_seconds=60, clock=lambda: now[0])
    assert await resolver.keys_valid_at(DID, _at(3)) == [entry]
    assert await resolver.keys_valid_at(DID, _at(3)) == [entry]
    assert exchange.calls == 1
    now[0] = 61
    await resolver.key_history(DID)
    assert exchange.calls == 2
    # No key valid at the time: the history is fetched again once.
    assert await resolver.keys_valid_at(DID, _at(1)) == []
    assert exchange.calls == 3


async def test_exchange_resolver_refuses_other_exchanges():
    resolver = ExchangeResolver(_Exchange([]))
    with pytest.raises(ATPUnrecognizedExchangeError):
        resolver.system_id("did:web:other.example.com:systems:a1b2b3")
    with pytest.raises(ATPUnrecognizedExchangeError):
        resolver.system_id("did:web:exchange.example.com:users:a1b2b3")
    assert resolver.system_id(DID) == "a1b2b3"


async def test_exchange_resolver_reads_no_keys_at_another_exchange():
    """Spec v0.3 §4.6, §16: keys are read with an Exchange credential, and the resolver
    holds one for its own Exchange only. A system of another recognized Exchange is
    located, but its key history and record raise ATPForeignExchangeError (an
    ATPUnrecognizedExchangeError and an ATPCredentialRequiredError) without a read."""
    key = SigningKey(SEED)
    entry = parse_key_entry(key.registration_entry())
    exchange = _Exchange([entry])
    resolver = ExchangeResolver(exchange, recognized_exchanges=["https://other.example.org/api"])
    other = "did:web:other.example.org:api:systems:x1"
    assert resolver.locate(other) == ("x1", False)
    for read in (resolver.key_history, resolver.system_type):
        with pytest.raises(ATPForeignExchangeError) as refused:
            await read(other)
        assert isinstance(refused.value, ATPUnrecognizedExchangeError)
        assert isinstance(refused.value, ATPCredentialRequiredError)
        assert "credential" in str(refused.value)
    assert exchange.public == [] and exchange.records == [] and exchange.calls == 0
    with pytest.raises(ATPUnrecognizedExchangeError):
        await resolver.key_history("did:web:unknown.example.net:systems:x1")


class _HeldElsewhere:
    """A signer whose private key sits behind an interface (as in a key service)."""

    def __init__(self, key: SigningKey):
        self._key = key
        self.alg, self.kid, self.public_key = key.alg, "remote-1", key.public_key
        self.calls = 0

    def sign(self, message: bytes) -> bytes:
        self.calls += 1
        return self._key.sign(message)


def test_any_signer_signs_delegations_commits_and_key_proofs():
    from atp.core.countersignature import sign_commit, verify_commit_signature
    from atp.core.identity import RegisteredKey, sign_key_proof, verify_key_proof
    from atp.core.keys import Signer, registration_entry
    from atp.core.signed_requests import delegate

    signer = _HeldElsewhere(SigningKey(SEED))
    assert isinstance(signer, Signer)
    did = "did:web:exchange.example.com:systems:c0ffee"
    d = delegate(signer, iss=did, aud=did, cmd="/a", exp=2_000_000_000, root_task_id="r")
    assert d.verify_signature(signer.public_key)
    proof_hash = "ab" * 32
    signature = sign_commit(signer, did, proof_hash)
    assert signature["kid"] == f"{did}#remote-1"
    keys = [RegisteredKey("remote-1", signer.public_key)]
    assert verify_commit_signature(signature, proof_hash, keys, datetime.now(UTC), did=did)
    request = {"name": "c", "keys": [registration_entry(signer)]}
    request["key_proof"] = sign_key_proof(request, [signer])
    assert verify_key_proof(request, {"remote-1": signer.public_key})
    assert signer.calls == 3
