"""Mounts: further endpoints of a Construct at paths of their own (``ConstructApp``)."""

import json

import pytest

from atp.construct import ConstructApp, Mount
from atp.construct.ports import HttpRequest, HttpResponse


class Recorder:
    """A mount that answers every request with the path it was handed."""

    def __init__(self, base_path: str = "") -> None:
        self.base_path = base_path
        self.paths: list[str] = []
        self.settled = 0

    async def handle(self, request: HttpRequest, path: str) -> HttpResponse:
        self.paths.append(path)
        return HttpResponse(200, json.dumps({"path": path}).encode())

    async def settle(self) -> None:
        self.settled += 1


class Plain:
    async def handle(self, request: HttpRequest, path: str) -> HttpResponse:
        return HttpResponse(204)


async def test_a_mount_answers_its_paths_whatever_the_method(gateway):
    mount = Recorder()
    app = ConstructApp(gateway.construct, base_path="/c", mounts={"/status": mount})
    for method, path in (("GET", "/c/status"), ("DELETE", "/c/status/x/y"), ("GET", "/status")):
        response = await app.handle(HttpRequest(method, path))
        assert response.status == 200
    assert mount.paths == ["/status", "/status/x/y", "/status"]
    # Anything else is the Construct's: not the mount's, and GET is refused as before.
    response = await app.handle(HttpRequest("GET", "/c/statusx"))
    assert response.status == 405 and mount.paths == ["/status", "/status/x/y", "/status"]
    assert isinstance(mount, Mount) and isinstance(Plain(), Mount)


async def test_a_mount_behind_a_proxy_that_keeps_a_path(gateway):
    mount = Recorder(base_path="/org/c1")
    app = ConstructApp(gateway.construct, mounts={"/status": mount})
    assert (await app.handle(HttpRequest("GET", "/org/c1/status/a"))).status == 200
    assert mount.paths == ["/status/a"]
    # The app's own base path, when it has one, is the one used.
    app = ConstructApp(gateway.construct, base_path="/c", mounts={"/status": mount})
    assert (await app.handle(HttpRequest("GET", "/org/c1/status/a"))).status == 405


async def test_settle_waits_for_every_mount_that_can(gateway):
    first, second = Recorder(), Recorder()
    app = ConstructApp(gateway.construct, mounts={"/a": first, "/b": second, "/plain": Plain()})
    await app.settle()
    assert (first.settled, second.settled) == (1, 1)
    await ConstructApp(gateway.construct).settle()  # nothing mounted: nothing to wait for


@pytest.mark.parametrize("path", ["status", "/", "/status/", "/mcp", "/mcp/crm"])
def test_a_mount_path_is_checked(gateway, path):
    with pytest.raises(ValueError):
        ConstructApp(gateway.construct, mounts={path: Plain()})


async def test_the_served_endpoints_are_unaffected_by_a_mount(gateway):
    app = ConstructApp(gateway.construct, mounts={"/status": Plain()})
    response = await app.handle(
        HttpRequest("POST", "/", {"content-type": "application/json"}, b'{"q": 1}')
    )
    assert response.status == 401  # an unsigned call is refused as without mounts
