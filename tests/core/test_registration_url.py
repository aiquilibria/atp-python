"""A registration MUST include ``url`` (spec v0.3 §4.5): the endpoint at which the
system's Challenges are answered. Every registration the SDK produces carries one; one
without it is refused before anything is sent."""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from atp.adapters.base import MinimalAdapter
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.exceptions import ATPRegistrationError
from atp.core.identity import registration_keys, verify_key_proof

SYSTEM_URI = "https://exchange.example.com/systems/a1b2b3"
URL = "https://agent.example.com/challenge"
REGISTERED = {
    "system_uri": SYSTEM_URI,
    "system_id": "a1b2b3",
    "did": "did:web:exchange.example.com:systems:a1b2b3",
    "registered_at": "2026-02-01T00:00:00Z",
    "status": "active",
    "capabilities_registered": 0,
    "url": URL,
}


def _client() -> ATPClient:
    return ATPClient(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))


def _mock_http(client: ATPClient):
    response = MagicMock()
    response.status_code = 201
    response.json.return_value = REGISTERED
    response.content = json.dumps(REGISTERED).encode()
    response.text = json.dumps(REGISTERED)
    http = AsyncMock()
    http.post = AsyncMock(return_value=response)
    return patch.object(client, "_get_client", return_value=http), http


async def test_the_registration_carries_url_under_the_key_proof():
    client = _client()
    patcher, http = _mock_http(client)
    with patcher:
        registration = await client.register_system("Agent", url=URL)
    payload = http.post.call_args.kwargs["json"]
    assert payload["url"] == URL
    assert verify_key_proof(payload, registration_keys(payload))
    assert not verify_key_proof(
        {**payload, "url": "https://other.test/"}, registration_keys(payload)
    )
    assert registration.url == URL


@pytest.mark.parametrize("url", [None, "", "   "])
async def test_a_registration_without_url_is_refused_before_sending(url):
    client = _client()
    patcher, http = _mock_http(client)
    with patcher, pytest.raises(ATPRegistrationError, match=r"must include url \(spec §4.5\)"):
        await client.register_system("Agent", url=url)
    http.post.assert_not_awaited()


async def test_a_registration_without_url_is_refused_also_when_cached():
    client = _client()
    patcher, http = _mock_http(client)
    with patcher:
        await client.register_system("Agent", url=URL)
        with pytest.raises(ATPRegistrationError, match="must include url"):
            await client.register_system("Agent")
    assert http.post.await_count == 1


async def test_the_minimal_adapter_requires_url():
    adapter = MinimalAdapter(ATPConfig(api_key="k", exchange_url="https://exchange.example.com"))
    patcher, http = _mock_http(adapter.client)
    with patcher:
        with pytest.raises(ATPRegistrationError, match="must include url"):
            await adapter.register(name="agent")
        http.post.assert_not_awaited()
        answer = await adapter.register(name="agent", url=URL)
    assert http.post.call_args.kwargs["json"]["url"] == URL
    assert answer["url"] == URL
