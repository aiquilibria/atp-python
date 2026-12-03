"""Shared test setup: every ATPConfig carries a registered signing key (spec v0.3 §4.6)."""

import json

import pytest

from atp.core.keys import SigningKey

TEST_SIGNING_KEY = SigningKey(bytes(range(100, 132)), kid="k1")


@pytest.fixture(autouse=True)
def _signing_key_env(monkeypatch):
    monkeypatch.setenv("ATP_SIGNING_KEY", json.dumps(TEST_SIGNING_KEY.to_jwk(private=True)))
