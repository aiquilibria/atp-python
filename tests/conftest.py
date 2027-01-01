"""Shared test setup: every ATPConfig carries a registered signing key (spec v0.3 §4.6)."""

import json

import pytest

from atp.core.keys import SigningKey

TEST_SIGNING_KEY = SigningKey(bytes(range(100, 132)), kid="k1")


@pytest.fixture(autouse=True)
def _signing_key_env(monkeypatch):
    monkeypatch.setenv("ATP_SIGNING_KEY", json.dumps(TEST_SIGNING_KEY.to_jwk(private=True)))


@pytest.fixture(autouse=True)
def _tls_context(monkeypatch):
    """
    Most tests talk to mock https endpoints, and the test interpreter's ssl module may
    lack ML-KEM; give the client a TLS 1.3 context there. ``test_transport.py`` tests
    the real post-quantum context.
    """
    import ssl

    def context():
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        return ctx

    monkeypatch.setattr("atp.core.client.pq_ssl_context", context)
