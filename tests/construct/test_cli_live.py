"""
``atp-construct`` against a running Exchange (for example a local aqlbr dataplane).

Skipped unless ``ATP_LIVE_EXCHANGE_URL`` and ``ATP_LIVE_API_KEY`` are set; each run
registers a new Construct there under a unique name.
"""

import json
import os
import uuid

import pytest

from atp.construct import cli

LIVE_URL = os.environ.get("ATP_LIVE_EXCHANGE_URL")
LIVE_KEY = os.environ.get("ATP_LIVE_API_KEY")

pytestmark = pytest.mark.skipif(
    not (LIVE_URL and LIVE_KEY), reason="set ATP_LIVE_EXCHANGE_URL and ATP_LIVE_API_KEY"
)


def test_init_register_rotate_status(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ATP_API_KEY", LIVE_KEY or "")
    name = f"cli-live-{uuid.uuid4().hex[:8]}"
    assert cli.main(["init", "--exchange-url", LIVE_URL or "", "--name", name]) == 0
    assert cli.main(["register"]) == 0
    assert cli.main(["register"]) == 0
    assert "Already registered" in capsys.readouterr().out
    assert cli.main(["rotate-key", "--retire-after", "60"]) == 0
    capsys.readouterr()
    assert cli.main(["status", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["exchange"]["system"]["type"] == "construct"
    assert report["key"]["kid"] == "k2" and report["key"]["registered"] is True
    keys = {k["kid"]: k for k in report["exchange"]["keys"]}
    assert keys["k1"]["valid_until"] and keys["k2"]["valid_now"]
