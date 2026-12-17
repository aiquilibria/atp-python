"""The Proof archive against atp-go's clients (cross-implementation): atp-go's
``construct.HTTPArchive`` uploads Proofs it built to ``ArchiveService`` served over
HTTP on this host, and atp-go's ``challenge.Client`` retrieves and verifies them
against the commits at a local Exchange.

Skipped unless ``ATP_GO_REPO`` names a checkout of atp-go and ``go`` is installed::

    ATP_GO_REPO=~/Documents/atp-go uv run --extra dev --extra serve \\
        pytest tests/construct/test_archive_cross.py

The Go side is ``tests/go/archive_roundtrip/main.go``, run from inside the atp-go
checkout (``go run <file>``) so that it builds against that checkout; nothing in
atp-go is changed.
"""

import asyncio
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

uvicorn = pytest.importorskip("uvicorn")

from atp.construct.app import asgi  # noqa: E402
from atp.construct.archive_service import (  # noqa: E402
    ArchiveService,
    ArchiveSettings,
    PublicExchange,
)
from atp.construct.local import FileObjectStore, SQLiteKeyValueStore  # noqa: E402

from ._world import FakeExchange  # noqa: E402

GO_REPO = os.environ.get("ATP_GO_REPO", "")
HELPER = Path(__file__).resolve().parents[1] / "go" / "archive_roundtrip" / "main.go"

pytestmark = pytest.mark.skipif(
    not GO_REPO or shutil.which("go") is None,
    reason="set ATP_GO_REPO to a checkout of atp-go (and install go) to run this",
)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def exchange_asgi(exchange: FakeExchange) -> Any:
    """The in-process fake Exchange as an ASGI application."""

    async def application(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        body = b""
        while True:
            event = await receive()
            body += event.get("body", b"")
            if not event.get("more_body"):
                break
        query = scope.get("query_string", b"").decode()
        url = exchange.base + scope["path"] + (f"?{query}" if query else "")
        response = await exchange(httpx.Request(scope["method"], url, content=body))
        await send(
            {
                "type": "http.response.start",
                "status": response.status_code,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": response.content})

    return application


class Served:
    """ASGI applications on local ports, in one background thread."""

    def __init__(self, apps: dict[int, Any]):
        self.servers = [
            uvicorn.Server(
                uvicorn.Config(
                    app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"
                )
            )
            for port, app in apps.items()
        ]
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        async def main() -> None:
            await asyncio.gather(*(s.serve() for s in self.servers))

        asyncio.run(main())

    def __enter__(self) -> "Served":
        self.thread.start()
        deadline = time.monotonic() + 20
        while not all(s.started for s in self.servers):
            if time.monotonic() > deadline:
                raise RuntimeError("the local servers did not start")
            time.sleep(0.05)
        return self

    def __exit__(self, *exc: Any) -> None:
        for server in self.servers:
            server.should_exit = True
        self.thread.join(timeout=20)


def test_atp_go_uploads_and_challenges(tmp_path: Path) -> None:
    exchange_port, archive_port = free_port(), free_port()
    exchange_url = f"http://127.0.0.1:{exchange_port}"
    archive_url = f"http://127.0.0.1:{archive_port}/archive"
    exchange = FakeExchange(exchange_url)
    objects = FileObjectStore(tmp_path / "objects")
    service = ArchiveService(
        ArchiveSettings(url=archive_url),
        PublicExchange(exchange_url),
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
        # What atp-go uploaded is what the archive holds, byte for byte, and what
        # the Exchange holds a commit for.
        key = f"proofs/{entry['system_id']}/{entry['task_id']}"
        assert objects.get(key) == entry["proof"].encode("utf-8")
        assert exchange.sketch(entry["system_id"], entry["task_id"]) is not None
        assert "409" in entry["refused"]
    # Only the two systems of the organization stored anything.
    systems = sorted(p.name for p in (tmp_path / "objects" / "proofs").iterdir())
    assert systems == sorted(s["system_id"] for s in stored)
    assert exchange.rejected == []
