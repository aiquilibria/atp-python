"""Spec v0.3 §4.6, §11.4, §12.1: a system's DID document, key history, and metadata,
and the Exchange's countersignature keys, are read with an Exchange credential. The
client sends its API key with each, and a refusal (401) is
``ATPCredentialRequiredError``, never a silent success."""

import asyncio

import httpx
import pytest

from atp.core import ATPClient, ATPConfig
from atp.core.exceptions import ATPAuthError, ATPCredentialRequiredError
from atp.core.keys import SigningKey

EXCHANGE = "https://exchange.example.com"
KEY = SigningKey.generate()


def _client(answer) -> tuple[ATPClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return answer(request)

    client = ATPClient(ATPConfig(api_key="the-key", exchange_url=EXCHANGE))
    client._http_client = httpx.AsyncClient(
        base_url=EXCHANGE,
        transport=httpx.MockTransport(handler),
        headers={"Authorization": "Bearer the-key"},
    )
    client._client_loop = asyncio.get_running_loop()
    return client, seen


READS = {
    "key history": lambda c: c.get_key_history("a1b2b3"),
    "DID document": lambda c: c.get_did_document("a1b2b3"),
    "system record": lambda c: c.get_system("a1b2b3"),
    "exchange keys": lambda c: c.get_exchange_keys(),
}


@pytest.mark.parametrize("read", READS.values(), ids=READS.keys())
async def test_a_refused_credential_is_credential_required(read):
    client, seen = _client(lambda r: httpx.Response(401, json={"error": "unauthorized"}))
    with pytest.raises(ATPCredentialRequiredError) as refused:
        await read(client)
    assert isinstance(refused.value, ATPAuthError)  # what callers caught before
    assert "401" in str(refused.value)
    assert seen and seen[0].headers["authorization"] == "Bearer the-key"
    assert "the-key" not in str(refused.value)


async def test_reads_carry_the_api_key():
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/exchange/keys":
            return httpx.Response(200, json={"keys": [KEY.public_key.to_jwk(KEY.kid)]})
        return httpx.Response(200, json={"keys": [KEY.registration_entry()]})

    client, seen = _client(answer)
    assert await client.get_exchange_keys()
    assert await client.get_key_history("a1b2b3")
    assert [r.headers["authorization"] for r in seen] == ["Bearer the-key"] * 2


@pytest.mark.parametrize("status", [401, 403])
async def test_public_reads_say_a_credential_is_required(status, monkeypatch):
    """``get_public_key_history`` and ``get_public_system`` send no credential; a v0.3
    Exchange refuses them, and the refusal says why."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert "authorization" not in request.headers
        return httpx.Response(status, json={"error": "unauthorized"})

    real = httpx.AsyncClient

    def client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        kwargs.pop("verify", None)
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    c = ATPClient(ATPConfig(api_key="k", exchange_url=EXCHANGE))
    for read in (c.get_public_key_history, c.get_public_system):
        with pytest.raises(ATPCredentialRequiredError) as refused:
            await read("https://other.example.org/systems/x1")
        assert "§4.6" in str(refused.value)
