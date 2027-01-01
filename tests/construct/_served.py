"""ASGI applications served on local ports for tests that need real sockets."""

import asyncio
import socket
import threading
import time
from typing import Any

import httpx
import uvicorn

from ._world import FakeExchange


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
        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope["headers"]]
        response = await exchange(
            httpx.Request(scope["method"], url, content=body, headers=headers)
        )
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

    def __enter__(self) -> Served:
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
