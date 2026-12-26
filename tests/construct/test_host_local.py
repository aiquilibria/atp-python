"""
The local host supervisor (``atp.construct.host_local``): the admin API, the
organization's storage, a Construct's process per Construct over real sockets
(registration, MCP through the supervisor, restart, crash, suspension, a key change),
a restarted host, a streamed response passed through unbuffered, and upload grants.

The Exchange is the test world's ``FakeExchange``, served over HTTP so that the
Construct processes reach it.
"""

import asyncio
import json
import os
import signal
import socket
import stat
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

uvicorn = pytest.importorskip("uvicorn")

from atp.construct.host_local import Child, ConstructHost, write_json  # noqa: E402

from ._world import FakeExchange  # noqa: E402

TOKEN = "admin-token-for-tests"
HOSTNAME = "acme.localhost"
LENIENT = "acme.compat.localhost"
ROUTES = [{"cmd": "/echo", "proxy": {"url": "https://echo.example/echo", "method": "POST"}}]
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}},
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Served:
    """An ASGI application under uvicorn on a thread, at ``url``."""

    def __init__(self, app: Any):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = uvicorn.Server(
            uvicorn.Config(
                app, host="127.0.0.1", port=self.port, log_level="warning", lifespan="on"
            )
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 10
        while not self.server.started and time.time() < deadline:
            time.sleep(0.02)
        assert self.server.started

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(30)


def exchange_app(fake: FakeExchange) -> Any:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                m = await receive()
                if m["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                else:
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if not m.get("more_body"):
                break
        query = scope.get("query_string", b"").decode()
        request = httpx.Request(
            scope["method"],
            f"{fake.base}{scope['path']}" + (f"?{query}" if query else ""),
            headers=[(k.decode(), v.decode()) for k, v in scope["headers"]],
            content=body,
        )
        response = await fake(request)
        await send(
            {
                "type": "http.response.start",
                "status": response.status_code,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": response.content})

    return app


@pytest.fixture
def exchange() -> Iterator[FakeExchange]:
    port = free_port()
    fake = FakeExchange(base=f"http://127.0.0.1:{port}")
    server = uvicorn.Server(
        uvicorn.Config(exchange_app(fake), host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    yield fake
    server.should_exit = True
    thread.join(10)


class HostUnderTest:
    def __init__(self, data_dir: Path, exchange: FakeExchange):
        self.data_dir = data_dir
        self.exchange = exchange
        self.start()

    def start(self) -> None:
        self.host = ConstructHost(
            self.data_dir,
            exchange_url=self.exchange.base,
            public_port=8443,
            upstream_host="hosted-tls.atp.internal",
            admin_token=TOKEN,
            console_origins=["http://localhost:3000"],
        )
        self.served = Served(self.host.asgi())
        self.http = httpx.Client(base_url=self.served.url, timeout=60)

    def stop(self) -> None:
        self.http.close()
        self.served.stop()

    def admin(self, method: str, path: str, body: Any = None, **kw: Any) -> httpx.Response:
        return self.http.request(
            method,
            "/_admin" + path,
            json=body,
            headers={"authorization": f"Bearer {TOKEN}"},
            **kw,
        )

    def public(self, method: str, path: str, host: str = HOSTNAME + ":8443", **kw: Any):
        headers = {"host": host, **kw.pop("headers", {})}
        return self.http.request(method, path, headers=headers, **kw)


@pytest.fixture
def host(tmp_path: Path, exchange: FakeExchange) -> Iterator[HostUnderTest]:
    h = HostUnderTest(tmp_path / "data", exchange)
    yield h
    h.stop()


ORG = str(uuid.uuid4())
ALICE = str(uuid.uuid4())
BOB = str(uuid.uuid4())


def setup_org(h: HostUnderTest, *, lenient: bool = False) -> dict[str, Any]:
    body = {"hostname": HOSTNAME, "retention_days": 31, "release": "local"}
    if lenient:
        body["lenient_hostname"] = LENIENT
    r = h.admin("PUT", f"/orgs/{ORG}", body)
    assert r.status_code in (200, 201), r.text
    return r.json()


def setup_user(h: HostUnderTest, user: str = ALICE) -> dict[str, Any]:
    r = h.admin("PUT", f"/orgs/{ORG}/users/{user}", {"release": "local"})
    assert r.status_code in (200, 201), r.text
    u = r.json()
    r = h.admin(
        "POST",
        f"/orgs/{ORG}/secrets/put",
        {"name": u["api_key_secret"], "value": f"exchange-key-{user[:8]}"},
    )
    assert r.status_code == 200, r.text
    return u


def deploy(h: HostUnderTest, cid: str = "c1", user: dict[str, Any] | None = None, **extra: Any):
    user = user or setup_user(h)
    body = {
        "name": f"Construct {cid}",
        "routes": json.dumps(ROUTES),
        "proof_ttl_seconds": 30 * 86400,
        "user_id": user["user_id"],
        "user_key": user["signing_key"],
        "release": "local",
        **extra,
    }
    r = h.admin("PUT", f"/orgs/{ORG}/constructs/{cid}", body)
    assert r.status_code in (200, 201), r.text
    return r.json()


def wait_running(h: HostUnderTest, cid: str = "c1", *, not_pid: int | None = None) -> dict:
    deadline = time.time() + 40
    while time.time() < deadline:
        c = h.admin("GET", f"/orgs/{ORG}/constructs/{cid}").json()
        if c["state"] == "running" and c["pid"] and c["pid"] != not_pid:
            return c
        time.sleep(0.2)
    raise AssertionError(f"construct {cid} is not running: {c}")


def initialize(h: HostUnderTest, cid: str = "c1", host: str = HOSTNAME + ":8443"):
    return h.public("POST", f"/{cid}/mcp/echo", host=host, json=INITIALIZE)


# ---------------------------------------------------------------------------


def test_admin_api_needs_its_token(host: HostUnderTest) -> None:
    assert host.http.get("/_admin/health").status_code == 401
    r = host.http.get("/_admin/health", headers={"authorization": "Bearer wrong"})
    assert r.status_code == 401
    r = host.admin("GET", "/health")
    assert r.status_code == 200 and r.json()["upstream_host"] == "hosted-tls.atp.internal"
    assert host.http.get("/healthz").json() == {"ok": True}


def test_admin_api_off_without_a_token(tmp_path: Path, exchange: FakeExchange) -> None:
    h = ConstructHost(tmp_path, exchange_url=exchange.base)
    served = Served(h.asgi())
    try:
        r = httpx.get(served.url + "/_admin/health", headers={"authorization": "Bearer x"})
        assert r.status_code == 403
    finally:
        served.stop()


def test_organization_unit(host: HostUnderTest) -> None:
    assert host.admin("GET", f"/orgs/{ORG}").status_code == 404
    r = host.admin("PUT", f"/orgs/{ORG}", {"hostname": HOSTNAME, "retention_days": 31})
    assert r.status_code == 201
    o = r.json()
    assert o["hostname"] == HOSTNAME and o["upstream_host"] == "hosted-tls.atp.internal"
    assert o["lenient_hostname"] == "" and o["lenient_upstream_host"] == ""
    # The lenient address is added, then removed; the hostname and retention never change.
    r = host.admin(
        "PUT",
        f"/orgs/{ORG}",
        {"hostname": HOSTNAME, "lenient_hostname": LENIENT, "retention_days": 31},
    )
    assert r.status_code == 200 and r.json()["lenient_upstream_host"] == "hosted-tls.atp.internal"
    assert (
        host.admin("PUT", f"/orgs/{ORG}", {"hostname": "other.localhost", "retention_days": 31})
    ).status_code == 409
    assert (
        host.admin("PUT", f"/orgs/{ORG}", {"hostname": HOSTNAME, "retention_days": 30})
    ).status_code == 409
    other = str(uuid.uuid4())
    r = host.admin("PUT", f"/orgs/{other}", {"hostname": HOSTNAME, "retention_days": 31})
    assert r.status_code == 409, "another organization's hostname"
    assert host.admin("PUT", "/orgs/Not_A_Name", {"hostname": "x.localhost"}).status_code == 400
    audit = (host.data_dir / "orgs" / ORG / "audit.log").read_text()
    assert "organization" in audit


def test_user_unit_key_is_created_once_and_kept_private(host: HostUnderTest) -> None:
    setup_org(host)
    r = host.admin("PUT", f"/orgs/{ORG}/users/{ALICE}", {"release": "local"})
    assert r.status_code == 201
    first = r.json()
    assert first["signing_key"].startswith(f"local-key:{ALICE}:local-")
    assert first["api_key_secret"] == f"/atp/{ALICE}/exchange-api-key"
    r = host.admin("PUT", f"/orgs/{ORG}/users/{ALICE}", {"release": "local2"})
    assert r.status_code == 200 and r.json()["signing_key"] == first["signing_key"]
    key = host.data_dir / "orgs" / ORG / "users" / ALICE / "key.json"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert "priv" in json.loads(key.read_text())
    assert "priv" not in r.text
    # Removing the unit keeps the key for the deletion window, outside users/.
    assert host.admin("DELETE", f"/orgs/{ORG}/users/{ALICE}").status_code == 200
    assert host.admin("GET", f"/orgs/{ORG}/users/{ALICE}").status_code == 404
    kept = list((host.data_dir / "orgs" / ORG / "removed-users").iterdir())
    assert len(kept) == 1 and (kept[0] / "key.json").exists()


def test_secrets_and_upload_grants(host: HostUnderTest) -> None:
    setup_org(host, lenient=True)
    name = f"/atp/{ALICE}/c1/crm-token"
    path = "/orgs/" + ORG + "/secrets"
    assert host.admin("POST", path + "/describe", {"name": name}).json()["value_set"] is False
    assert host.admin("POST", path + "/describe", {"name": "/etc/passwd"}).status_code == 400
    r = host.admin("POST", path + "/upload-grants", {"name": name, "grantee": "alice@example.com"})
    assert r.status_code == 200
    grant = r.json()
    assert grant["protocol"] == "atp-local-secret-put" and grant["target"] == name
    assert grant["endpoint"] == f"https://{HOSTNAME}:8443/_atp-host/secrets"
    token = grant["parameters"]["token"]
    auth = {"authorization": f"Bearer {token}", "origin": "http://localhost:3000"}
    # Preflight from the console's origin.
    r = host.public("OPTIONS", "/_atp-host/secrets", headers={"origin": "http://localhost:3000"})
    assert r.status_code == 204
    assert r.headers["access-control-allow-origin"] == "http://localhost:3000"
    r = host.public("OPTIONS", "/_atp-host/secrets", headers={"origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
    # Refused: another secret, no grant, the lenient address, another host.
    body = {"name": f"/atp/{ALICE}/c1/other", "value": "v"}
    assert host.public("PUT", "/_atp-host/secrets", json=body, headers=auth).status_code == 403
    body = {"name": name, "value": "s3cret"}
    assert host.public("PUT", "/_atp-host/secrets", json=body).status_code == 401
    r = host.public("PUT", "/_atp-host/secrets", host=LENIENT, json=body, headers=auth)
    assert r.status_code == 404
    r = host.public("PUT", "/_atp-host/secrets", host="nobody.localhost", json=body, headers=auth)
    assert r.status_code == 404
    r = host.public("PUT", "/_atp-host/secrets", json=body, headers=auth)
    assert (
        r.status_code == 204 and r.headers["access-control-allow-origin"] == "http://localhost:3000"
    )
    assert host.admin("POST", path + "/describe", {"name": name}).json()["value_set"] is True
    stored = host.data_dir / "orgs" / ORG / "secrets"
    (only,) = list(stored.iterdir())
    assert only.read_text() == "s3cret" and stat.S_IMODE(only.stat().st_mode) == 0o600
    audit = (host.data_dir / "orgs" / ORG / "audit.log").read_text()
    assert "alice@example.com" in audit and "s3cret" not in audit
    assert host.admin("POST", path + "/delete", {"name": name}).status_code == 200
    assert host.admin("POST", path + "/describe", {"name": name}).json()["value_set"] is False


def test_tls_ask_names_known_hostnames_only(host: HostUnderTest) -> None:
    setup_org(host, lenient=True)
    for name, status in ((HOSTNAME, 200), (LENIENT, 200), ("nobody.localhost", 404)):
        assert host.http.get("/_atp-host/tls-ask", params={"domain": name}).status_code == status


def test_construct_process_registers_serves_restarts_and_suspends(
    host: HostUnderTest, exchange: FakeExchange
) -> None:
    setup_org(host)
    c = deploy(host)
    assert c["url"] == f"https://{HOSTNAME}:8443/c1"
    assert c["function"] == "c1" and c["runtime"] == f"local-runtime:{ALICE}/c1"
    c = wait_running(host)
    # The register event: the Construct registers with its member's key and url.
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", {"atp_construct": "register"})
    assert r.status_code == 200, r.text
    reg = r.json()["result"]
    assert reg["registered"] is True and reg["url"] == f"https://{HOSTNAME}:8443/c1"
    system = exchange.systems[reg["system_id"]]
    assert system["type"] == "construct" and system["url"] == reg["url"]
    assert reg["key"]["kid"].startswith("local-")
    # MCP through the supervisor, by Host and path.
    r = initialize(host)
    assert r.status_code == 200, r.text
    assert r.json()["result"]["protocolVersion"]
    assert initialize(host, host="nobody.localhost:8443").status_code == 404
    assert host.public("POST", "/zz/mcp/echo", json=INITIALIZE).status_code == 404
    # The process's control path is not reachable through the supervisor.
    r = host.public("POST", "/c1/_atp-host/control", json={"atp_construct": "register"})
    assert "registered" not in r.text
    # A restart (graceful, then as a crash): a new process, which serves again.
    pid = c["pid"]
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/restart", {})
    assert r.status_code == 200 and r.json()["pid"] != pid
    c = wait_running(host)
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/restart", {"kill": True})
    c = wait_running(host, not_pid=c["pid"])
    assert initialize(host).status_code == 200
    # A process that dies on its own is started again.
    os.kill(c["pid"], signal.SIGKILL)
    c2 = wait_running(host, not_pid=c["pid"])
    assert c2["restarts"] >= 1
    assert initialize(host).status_code == 200
    # Suspended, it runs no call; resumed, it serves again.
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/serving", {"serving": False})
    assert r.json()["serving"] is False and r.json()["state"] == "stopped"
    assert initialize(host).status_code == 503
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", {"atp_construct": "register"})
    assert r.status_code == 409
    host.admin("POST", f"/orgs/{ORG}/constructs/c1/serving", {"serving": True})
    wait_running(host)
    assert initialize(host).status_code == 200
    # The same registration every time (idempotent at the Exchange).
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", {"atp_construct": "register"})
    assert r.json()["result"]["system_id"] == reg["system_id"]


def test_change_key_to_another_member_and_move(host: HostUnderTest, exchange: FakeExchange):
    setup_org(host)
    alice = setup_user(host, ALICE)
    deploy(host, user=alice)
    wait_running(host)
    reg = host.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", {"atp_construct": "register"})
    system_id = reg.json()["result"]["system_id"]
    bob = setup_user(host, BOB)
    # A Construct moves to another member only with the move.
    body = {"user_id": BOB, "user_key": bob["signing_key"], "routes": json.dumps(ROUTES)}
    assert host.admin("PUT", f"/orgs/{ORG}/constructs/c1", body).status_code == 409
    event = {"atp_construct": "change_key", "new_key_arn": bob["signing_key"], "retire_old": True}
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", event)
    assert r.status_code == 200, r.text
    changed = r.json()["result"]
    assert changed["changed"] is True and changed["system_id"] == system_id
    assert changed["key"]["kid"] == bob["kid"] and changed["previous_key"]["kid"] == alice["kid"]
    kids = {k["kid"]: k for k in exchange.systems[system_id]["keys"]}
    assert set(kids) == {alice["kid"], bob["kid"]} and kids[alice["kid"]].get("valid_until")
    r = host.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", event)
    assert r.json()["result"]["changed"] is False
    c = deploy(host, user=bob, moving=True)
    assert c["user_id"] == BOB
    wait_running(host)
    assert initialize(host).status_code == 200
    # A member whose Construct still runs as them keeps their unit.
    assert host.admin("DELETE", f"/orgs/{ORG}/users/{BOB}").status_code == 409
    assert host.admin("DELETE", f"/orgs/{ORG}/users/{ALICE}").status_code == 200


def test_restarted_host_starts_every_construct_again(
    tmp_path: Path, exchange: FakeExchange
) -> None:
    h = HostUnderTest(tmp_path / "data", exchange)
    try:
        setup_org(h, lenient=True)
        deploy(h, lenient_hostname=LENIENT)
        first = wait_running(h)
        h.admin("POST", f"/orgs/{ORG}/constructs/c1/invoke", {"atp_construct": "register"})
    finally:
        h.stop()
    with pytest.raises(ProcessLookupError):
        os.kill(first["pid"], 0)  # the host stopped its Constructs
    h.start()
    try:
        again = wait_running(h)
        assert again["pid"] != first["pid"]
        assert initialize(h).status_code == 200
        # On the lenient address, a call without a lenient token is refused by the
        # Construct itself (spec §7.7): the supervisor routes it there.
        r = initialize(h, host=LENIENT + ":8443")
        assert r.status_code in (200, 403)
    finally:
        h.stop()


def test_removed_construct_keeps_its_proofs(host: HostUnderTest) -> None:
    setup_org(host)
    deploy(host)
    wait_running(host)
    proofs = host.data_dir / "orgs" / ORG / "objects" / "proofs" / "c1"
    proofs.mkdir(parents=True)
    (proofs / "t1").write_text("{}")
    assert host.admin("DELETE", f"/orgs/{ORG}/constructs/c1").status_code == 200
    assert host.admin("GET", f"/orgs/{ORG}/constructs/c1").status_code == 404
    assert (proofs / "t1").exists()
    assert initialize(host).status_code == 404


def test_streamed_response_passes_through_unbuffered(host: HostUnderTest) -> None:
    setup_org(host)
    user = setup_user(host)

    async def sse(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/event-stream")],
            }
        )
        await send({"type": "http.response.body", "body": b"data: one\n\n", "more_body": True})
        await asyncio.sleep(1.5)
        await send({"type": "http.response.body", "body": b"data: two\n\n", "more_body": True})
        await send({"type": "http.response.body", "body": b""})

    upstream = Served(sse)
    try:
        conf = {
            "construct_id": "s1",
            "name": "s1",
            "routes": "[]",
            "user_id": ALICE,
            "user_key": user["signing_key"],
            "serving": True,
        }
        write_json(host.data_dir / "orgs" / ORG / "constructs" / "s1" / "construct.json", conf)
        child = Child(ORG, "s1", port=upstream.port, state="running")
        child.ready.set()
        host.host.children[(ORG, "s1")] = child
        started = time.monotonic()
        with host.http.stream(
            "POST", "/s1/mcp/x", headers={"host": HOSTNAME + ":8443"}, content=b"{}"
        ) as r:
            assert r.headers["content-type"] == "text/event-stream"
            chunks = []
            for chunk in r.iter_raw():
                chunks.append((time.monotonic() - started, chunk))
        assert b"".join(c for _, c in chunks) == b"data: one\n\ndata: two\n\n"
        assert chunks[0][0] < 1.0, "the first event arrived before the stream ended"
        assert chunks[-1][0] >= 1.4
    finally:
        upstream.stop()


def test_construct_process_is_told_who_it_is(host: HostUnderTest) -> None:
    setup_org(host)
    user = setup_user(host)
    host.host.console_url = "http://localhost:3000"
    body = {"user_id": ALICE, "user_key": user["signing_key"], "routes": json.dumps(ROUTES)}
    body["name"] = "Gateway"
    body["agents"] = [{"did": "did:web:agent.example", "url": "https://agent.example"}]
    write_json(
        host.data_dir / "orgs" / ORG / "constructs" / "g1" / "construct.json",
        {**body, "construct_id": "g1", "agents": json.dumps(body["agents"])},
    )
    env = host.host.construct_env(ORG, "g1")
    assert env["ATP_CONSTRUCT_URL"] == f"https://{HOSTNAME}:8443/g1"
    assert env["ATP_CONSTRUCT_OWNER_USER_ID"] == ALICE
    assert env["ATP_CONSTRUCT_OWNER_TYPE"] == "user"
    assert env["ATP_ORGANIZATION_ID"] == ORG
    assert env["ATP_CONSTRUCT_NAME"] == "Gateway"
    assert env["ATP_CONSOLE_URL"] == "http://localhost:3000"
    assert json.loads(env["ATP_CONSTRUCT_AGENTS"])[0]["did"] == "did:web:agent.example"


def test_construct_unit_names_its_conversation_inputs(host: HostUnderTest) -> None:
    # The organization unit's exchange_url is how Constructs reach the Exchange
    # (inside the container network); the construct unit names the Exchange as
    # browsers reach it, the grants' issuer, and the console, which win.
    r = host.admin(
        "PUT",
        f"/orgs/{ORG}",
        {
            "hostname": HOSTNAME,
            "retention_days": 31,
            "release": "local",
            "exchange_url": "http://nginx",
        },
    )
    assert r.status_code in (200, 201), r.text
    host.host.console_url = "http://console.host-setting"
    user = setup_user(host)
    agents = json.dumps(
        [{"did": "did:web:agent.example", "url": "https://agent.example", "transport": "a2a"}]
    )
    inputs = {
        "organization_id": ORG,
        "console_url": "http://localhost:3000/",
        "exchange_public_url": "http://localhost:8080",
        "agents": agents,
    }
    c = deploy(host, "g2", user, **inputs)
    assert c["console_url"] == "http://localhost:3000"
    assert c["exchange_public_url"] == "http://localhost:8080"
    assert c["organization_id"] == ORG
    assert c["agents"] == agents
    env = host.host.construct_env(ORG, "g2")
    assert env["ATP_CONSOLE_URL"] == "http://localhost:3000"
    assert env["ATP_EXCHANGE_PUBLIC_URL"] == "http://localhost:8080"
    assert env["ATP_ORGANIZATION_ID"] == ORG
    assert env["ATP_CONSTRUCT_AGENTS"] == agents

    # A change of agents is a change of the unit: the process starts again.
    first = wait_running(host, "g2")
    other = json.dumps(
        [{"token": {"label": "Bot", "lenient": False}, "url": "https://bot.example"}]
    )
    deploy(host, "g2", user, **{**inputs, "agents": other})
    wait_running(host, "g2", not_pid=first["pid"])
    assert host.host.construct_env(ORG, "g2")["ATP_CONSTRUCT_AGENTS"] == other

    # Without them, the host's settings and the organization unit's address.
    c = deploy(host, "g2", user)
    assert c["agents"] == "" and c["console_url"] == ""
    env = host.host.construct_env(ORG, "g2")
    assert env["ATP_CONSOLE_URL"] == "http://console.host-setting"
    assert env["ATP_EXCHANGE_PUBLIC_URL"] == "http://nginx"
    assert "ATP_CONSTRUCT_AGENTS" not in env

    # What is refused.
    base = {
        "routes": json.dumps(ROUTES),
        "user_id": user["user_id"],
        "user_key": user["signing_key"],
    }
    for extra, status in (
        ({"organization_id": str(uuid.uuid4())}, 409),
        ({"console_url": "javascript:alert(1)"}, 400),
        ({"exchange_public_url": "not a url"}, 400),
        ({"agents": "{not json"}, 400),
        ({"agents": "3"}, 400),
        ({"agents": "x" * 5000}, 400),
        ({"console_url": 7}, 400),
    ):
        r = host.admin("PUT", f"/orgs/{ORG}/constructs/g2", {**base, **extra})
        assert r.status_code == status, (extra, r.text)


def test_settings_from_env() -> None:
    """The host's environment sets each Construct's timings; the agent's commit bound
    is 300 s by default and never more."""
    from atp.construct.host_local import settings_from_env

    default = settings_from_env({})
    assert (default.hold_seconds, default.poll_seconds, default.agent_commit_seconds) == (
        5.0,
        0.25,
        300.0,
    )
    short = settings_from_env(
        {"ATP_AGENT_COMMIT_SECONDS": "20", "ATP_POLL_SECONDS": "0.5"}, "x.compat.localhost"
    )
    assert (short.agent_commit_seconds, short.poll_seconds, short.lenient_hosts) == (
        20.0,
        0.5,
        ("x.compat.localhost",),
    )
    assert settings_from_env({"ATP_AGENT_COMMIT_SECONDS": "900"}).agent_commit_seconds == 300.0
