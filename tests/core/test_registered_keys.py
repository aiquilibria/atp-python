"""Registered keys on the client: registration keys and key_proof, key history, DID
documents, key addition, and system commit signatures (spec v0.3 §4.5, §4.6, §11.6)."""

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.countersignature import commit_signature_message, verify_commit_signature
from atp.core.exceptions import (
    ATPCommitError,
    ATPConfigError,
    ATPNotFoundError,
    ATPRegistrationError,
)
from atp.core.identity import (
    build_did_document,
    key_proof_message,
    parse_did_document,
    parse_key_list,
    registration_keys,
    verify_key_proof,
)
from atp.core.keys import SigningKey, b64url_decode
from atp.core.models import ATPMetadata, Cryptography, ProofSketch
from tests.conftest import TEST_SIGNING_KEY

TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
SYSTEM_URI = "https://exchange.example.com/systems/a1b2b3"
DID = "did:web:exchange.example.com:systems:a1b2b3"


def _response(status: int = 200, body=None) -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.json.return_value = body if body is not None else {}
    response.content = json.dumps(response.json.return_value).encode()
    response.text = "{}"
    return response


def _mock_http(client: ATPClient, post=None, get=None):
    http = AsyncMock()
    http.post = AsyncMock(return_value=post or _response())
    http.get = AsyncMock(return_value=get or _response())
    return patch.object(client, "_get_client", return_value=http), http


REGISTERED = {
    "system_uri": SYSTEM_URI,
    "system_id": "a1b2b3",
    "did": DID,
    "registered_at": "2026-02-01T00:00:00Z",
    "status": "active",
    "capabilities_registered": 0,
}


def _client(**config) -> ATPClient:
    return ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com", **config))


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_signing_key_from_env():
    assert _client().signing_key.public_key == TEST_SIGNING_KEY.public_key


def test_signing_key_from_config_takes_precedence():
    key = SigningKey.generate(kid="k9")
    assert _client(signing_key=key).signing_key is key


def test_malformed_signing_key_env_is_a_config_error(monkeypatch):
    monkeypatch.setenv("ATP_SIGNING_KEY", '{"kty": "AKP"}')
    with pytest.raises(ATPConfigError, match="ATP_SIGNING_KEY"):
        _client()


# ---------------------------------------------------------------------------
# Registration (§4.5)
# ---------------------------------------------------------------------------


async def test_registration_sends_keys_and_key_proof():
    client = _client()
    patcher, http = _mock_http(client, post=_response(200, REGISTERED))
    with patcher:
        registration = await client.register_system("Agent", url="https://agent.example.com")
    payload = http.post.call_args[1]["json"]
    assert payload["keys"] == [TEST_SIGNING_KEY.registration_entry()]
    assert payload["keys"][0] == {
        "kid": "k1",
        "alg": "ML-DSA-65",
        "public_key": TEST_SIGNING_KEY.registration_entry()["public_key"],
    }
    assert [p["kid"] for p in payload["key_proof"]] == ["k1"]
    assert verify_key_proof(payload, registration_keys(payload))
    assert registration.did == DID
    assert client.did == DID
    assert client.system_uri == SYSTEM_URI


async def test_key_proof_covers_the_whole_request():
    client = _client()
    patcher, http = _mock_http(client, post=_response(200, REGISTERED))
    with patcher:
        await client.register_system("Agent", url="https://agent.test/challenge")
    payload = http.post.call_args[1]["json"]
    tampered = {**payload, "name": "Other"}
    assert not verify_key_proof(tampered, registration_keys(payload))
    other = SigningKey.generate()
    assert not verify_key_proof(payload, {"k1": other.public_key})


async def test_registration_with_several_keys_proves_each():
    client = _client()
    keys = [SigningKey.generate(kid="a"), SigningKey.generate(kid="b")]
    patcher, http = _mock_http(client, post=_response(200, REGISTERED))
    with patcher:
        await client.register_system("Agent", keys=keys, url="https://agent.test/challenge")
    payload = http.post.call_args[1]["json"]
    assert [k["kid"] for k in payload["keys"]] == ["a", "b"]
    assert verify_key_proof(payload, registration_keys(payload))
    # A key_proof missing one key's signature does not prove possession of all keys.
    partial = {**payload, "key_proof": payload["key_proof"][:1]}
    assert not verify_key_proof(partial, registration_keys(payload))
    assert client.signing_key is keys[0]


async def test_registration_without_a_key_is_refused(monkeypatch):
    monkeypatch.delenv("ATP_SIGNING_KEY")
    client = _client()
    with pytest.raises(ATPRegistrationError, match="signing key"):
        await client.register_system("Agent", url="https://agent.test/challenge")


async def test_registration_refuses_duplicate_kids():
    client = _client()
    with pytest.raises(ATPRegistrationError, match="distinct"):
        await client.register_system(
            "Agent",
            keys=[SigningKey.generate(kid="a"), SigningKey.generate(kid="a")],
            url="https://agent.test/challenge",
        )


# ---------------------------------------------------------------------------
# Key history, DID documents, key addition (§4.6)
# ---------------------------------------------------------------------------


async def test_get_key_history():
    client = _client()
    history = {
        "keys": [
            {
                **TEST_SIGNING_KEY.registration_entry(),
                "valid_from": "2026-02-01T00:00:00Z",
                "valid_until": None,
                "compromised_since": None,
            }
        ]
    }
    patcher, http = _mock_http(client, get=_response(200, history))
    with patcher:
        keys = await client.get_key_history("a1b2b3")
    http.get.assert_awaited_once_with("/api/v1/systems/a1b2b3/keys")
    assert keys[0].kid == "k1" and keys[0].key == TEST_SIGNING_KEY.public_key
    assert keys[0].valid_from == datetime(2026, 2, 1, tzinfo=UTC)


async def test_get_key_history_of_unknown_system():
    client = _client()
    patcher, _ = _mock_http(client, get=_response(404))
    with patcher, pytest.raises(ATPNotFoundError):
        await client.get_key_history("nope")


async def test_get_did_document():
    client = _client()
    document = build_did_document(DID, {"k1": TEST_SIGNING_KEY.public_key})
    patcher, http = _mock_http(client, get=_response(200, document))
    with patcher:
        fetched = await client.get_did_document("a1b2b3")
    http.get.assert_awaited_once_with("/api/v1/systems/a1b2b3/did.json")
    assert parse_did_document(fetched, DID)[0].key == TEST_SIGNING_KEY.public_key


async def test_add_key_is_signed_by_the_new_and_a_current_key():
    client = _client()
    client._registered_systems = {"Agent": "a1b2b3"}
    new_key = SigningKey.generate(kid="k2")
    patcher, http = _mock_http(client, post=_response(201, {"kid": "k2"}))
    with patcher:
        await client.add_key(new_key)
    path = http.post.call_args[0][0]
    payload = http.post.call_args[1]["json"]
    assert path == "/api/v1/systems/a1b2b3/keys"
    assert set(payload) == {"iat", "keys", "key_proof"}
    assert payload["iat"].endswith("Z")
    assert payload["keys"] == [new_key.registration_entry()]
    assert [p["kid"] for p in payload["key_proof"]] == ["k1", "k2"]
    assert verify_key_proof(payload, {"k2": new_key.public_key, "k1": TEST_SIGNING_KEY.public_key})
    assert client.signing_key is new_key


async def test_rotation_retires_the_current_key():
    client = _client()
    client._registered_systems = {"Agent": "a1b2b3"}
    new_key = SigningKey.generate(kid="k2")
    until = datetime(2026, 12, 10, tzinfo=UTC)
    patcher, http = _mock_http(client, post=_response(201, {}))
    with patcher:
        await client.add_key(new_key, retire_current_at=until)
    payload = http.post.call_args[1]["json"]
    assert payload["retire"] == [{"kid": "k1", "valid_until": "2026-12-10T00:00:00Z"}]
    assert key_proof_message(payload).startswith(b"atp-key-proof|{")
    assert verify_key_proof(payload, {"k2": new_key.public_key, "k1": TEST_SIGNING_KEY.public_key})


async def test_retire_key_is_authorized_by_a_current_key():
    client = _client()
    client._registered_systems = {"Agent": "a1b2b3"}
    patcher, http = _mock_http(client, post=_response(200, {}))
    with patcher:
        await client.retire_key("k0", datetime(2026, 12, 10, tzinfo=UTC))
    payload = http.post.call_args[1]["json"]
    assert "keys" not in payload and payload["retire"][0]["kid"] == "k0"
    assert [p["kid"] for p in payload["key_proof"]] == ["k1"]
    assert verify_key_proof(payload, {"k1": TEST_SIGNING_KEY.public_key})
    assert client.signing_key.kid == "k1"


async def test_change_keys_needs_a_change():
    client = _client()
    client._registered_systems = {"Agent": "a1b2b3"}
    with pytest.raises(ATPRegistrationError, match="Nothing"):
        await client.change_keys()


async def test_add_key_refused_keeps_the_current_key():
    client = _client()
    client._registered_systems = {"Agent": "a1b2b3"}
    patcher, _ = _mock_http(client, post=_response(403))
    with patcher, pytest.raises(ATPRegistrationError):
        await client.add_key(SigningKey.generate(kid="k2"))
    assert client.signing_key.kid == "k1"


async def test_add_key_needs_a_registered_system():
    with pytest.raises(ATPRegistrationError):
        await _client().add_key(SigningKey.generate(kid="k2"))


# ---------------------------------------------------------------------------
# System commit signature (§11.6)
# ---------------------------------------------------------------------------


def _sketch() -> ProofSketch:
    return ProofSketch(
        atp_metadata=ATPMetadata(system_uri=SYSTEM_URI, system_type="agent", task_id=TASK_ID),
        cryptography=Cryptography(
            invocation_hash="sha256:" + "a" * 64,
            outcome_hash="sha256:" + "b" * 64,
            dependencies_hash="sha256:" + "c" * 64,
        ),
        timestamp=datetime(2026, 2, 7, 10, 30, tzinfo=UTC),
    )


COMMITTED = {
    "commit_id": "5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d",
    "system_id": "a1b2b3",
    "task_id": TASK_ID,
    "status": "confirmed",
    "signature": {"alg": "ML-DSA-65", "kid": "exchange-2026-12", "sig": "AA"},
    "cataloged_at": "2026-02-07T10:30:00.41Z",
    "created_at": "2026-02-07T10:30:00.4Z",
    "message": "ok",
}


async def test_commit_carries_the_system_signature():
    client = _client()
    client._system_uris = {"a1b2b3": SYSTEM_URI}
    patcher, http = _mock_http(client, post=_response(200, COMMITTED))
    with patcher:
        receipt = await client.create_commit("a1b2b3", TASK_ID, _sketch())
    payload = http.post.call_args[1]["json"]
    signature = payload["system_signature"]
    assert signature["kid"] == f"{DID}#k1"
    assert signature["alg"] == "ML-DSA-65"
    assert TEST_SIGNING_KEY.public_key.verify(
        b64url_decode(signature["sig"]),
        ("atp-commit|" + payload["proof_hash"]).encode(),
    )
    assert commit_signature_message(payload["proof_hash"]).startswith(b"atp-commit|")
    history = parse_key_list([{**TEST_SIGNING_KEY.registration_entry()}])
    at = datetime(2026, 2, 7, tzinfo=UTC)
    assert verify_commit_signature(signature, payload["proof_hash"], history, at)
    assert not verify_commit_signature(signature, "0" * 64, history, at)
    assert receipt.signature == COMMITTED["signature"]


async def test_commit_without_a_signing_key_is_refused(monkeypatch):
    monkeypatch.delenv("ATP_SIGNING_KEY")
    client = _client()
    with pytest.raises(ATPCommitError, match="11.6"):
        await client.create_commit("a1b2b3", TASK_ID, _sketch())


async def test_network_error_on_key_history():
    client = _client()
    http = AsyncMock()
    http.get = AsyncMock(side_effect=httpx.ConnectError("down"))
    with patch.object(client, "_get_client", return_value=http):
        with pytest.raises(Exception, match="Network error"):
            await client.get_key_history("a1b2b3")
