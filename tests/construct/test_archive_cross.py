"""The Proof archive against the Go implementation's clients (cross-implementation):
aiquilibria-desktop's ``construct.HTTPArchive`` uploads Proofs it built to
``ArchiveService`` served over HTTP on this host and asks it to keep them longer
(``Retain``, spec v0.3 §5.1), and its ``challenge.Client``
retrieves and verifies them against the commits at a local Exchange.

Skipped unless ``ATP_GO_REPO`` names a checkout of aiquilibria-desktop and ``go`` is
installed::

    ATP_GO_REPO=~/Documents/aiquilibria-desktop uv run --extra dev --extra serve \\
        pytest tests/construct/test_archive_cross.py

The Go side is ``tests/go/archive_roundtrip/main.go``, run from inside the
aiquilibria-desktop checkout (``go run <file>``) so that it builds against that
checkout; nothing in aiquilibria-desktop is changed.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

uvicorn = pytest.importorskip("uvicorn")

from atp.construct.app import asgi  # noqa: E402
from atp.construct.archive_service import (  # noqa: E402
    ArchiveService,
    ArchiveSettings,
    ExchangeReader,
)
from atp.construct.local import FileObjectStore, SQLiteKeyValueStore  # noqa: E402

from ._served import Served, exchange_asgi, free_port  # noqa: E402
from ._world import FakeExchange  # noqa: E402

GO_REPO = os.environ.get("ATP_GO_REPO", "")
HELPER = Path(__file__).resolve().parents[1] / "go" / "archive_roundtrip" / "main.go"

pytestmark = pytest.mark.skipif(
    not GO_REPO or shutil.which("go") is None,
    reason="set ATP_GO_REPO to a checkout of aiquilibria-desktop (and install go) to run this",
)


def test_atp_go_uploads_and_challenges(tmp_path: Path) -> None:
    exchange_port, archive_port = free_port(), free_port()
    exchange_url = f"http://127.0.0.1:{exchange_port}"
    archive_url = f"http://127.0.0.1:{archive_port}/archive"
    exchange = FakeExchange(exchange_url)
    objects = FileObjectStore(tmp_path / "objects")
    service = ArchiveService(
        ArchiveSettings(url=archive_url),
        ExchangeReader(exchange_url, api_key="archive-api-key"),
        objects,
        SQLiteKeyValueStore(tmp_path / "archive.db"),
    )
    with Served({exchange_port: exchange_asgi(exchange), archive_port: asgi(service)}):
        done = subprocess.run(
            ["go", "run", str(HELPER)],
            cwd=Path(GO_REPO).expanduser(),
            env={
                **os.environ,
                "ATP_TEST_EXCHANGE_URL": exchange_url,
                "ATP_TEST_ARCHIVE_URL": archive_url,
                "ATP_TEST_ARCHIVE_DID": service.settings.did,
            },
            capture_output=True,
            text=True,
            timeout=600,
        )
    assert done.returncode == 0, done.stderr + done.stdout
    stored = json.loads(done.stdout)["stored"]
    assert [exchange.systems[s["system_id"]]["type"] for s in stored] == ["construct", "agent"]
    for entry in stored:
        # What aiquilibria-desktop uploaded is what the archive holds, byte for byte, and what
        # the Exchange holds a commit for.
        key = f"proofs/{entry['system_id']}/{entry['task_id']}"
        assert objects.get(key) == entry["proof"].encode("utf-8")
        assert exchange.sketch(entry["system_id"], entry["task_id"]) is not None
        assert "409" in entry["refused"]
        # Kept longer at its request (construct.HTTPArchive.Retain, spec v0.3 §5.1):
        # the lock moved, the bytes unchanged.
        lock = objects.retain_until(key)
        assert lock is not None and lock.timestamp() == entry["retain_until"]
    # Only the two systems of the organization stored anything.
    systems = sorted(p.name for p in (tmp_path / "objects" / "proofs").iterdir())
    assert systems == sorted(s["system_id"] for s in stored)
    assert exchange.rejected == []
