"""
``atp-construct`` against the fake Exchange: init, register, rotate-key, serve, and
status; and the extension points of a program built on it.
"""

import asyncio
import json
import ssl
import stat
import sys
import types
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from atp.construct import cli
from atp.construct.grants import load_grants
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.keys import SigningKey
from atp.core.proof import build_invocation, build_outcome, build_proof, new_task_id

from ._world import EXCHANGE, FakeExchange


@pytest.fixture
def workdir(tmp_path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ATP_API_KEY", "test-key")
    monkeypatch.delenv("ATP_CONSTRUCT_CONFIG", raising=False)
    return tmp_path


def run(*argv: str) -> int:
    return cli.main(list(argv))


def config(workdir: Path) -> dict[str, Any]:
    return json.loads((workdir / "atp-construct.json").read_text())


def init(*extra: str, url: str | None = "https://gateway.example/") -> int:
    """``init``; with the ``url`` a registration MUST include (spec §4.5) unless given."""
    if url is not None and "--url" not in extra:
        extra = (*extra, "--url", url)
    return run("init", "--exchange-url", EXCHANGE, "--name", "gateway", *extra)


def key_history(exchange: FakeExchange, system_id: str) -> dict[str, dict[str, Any]]:
    return {k["kid"]: k for k in exchange.systems[system_id]["keys"]}


# -- init ---------------------------------------------------------------------


def test_init_writes_key_config_and_grants(workdir, capsys) -> None:
    assert init("--url", "https://gateway.example/") == 0
    data = config(workdir)
    assert data["version"] == 1
    assert data["exchange_url"] == EXCHANGE
    assert data["name"] == "gateway"
    assert "backend" not in data
    assert data["key"] == {"kind": "file", "kid": "k1", "path": "keys/k1.jwk.json"}
    assert data["registration"] is None

    key_file = workdir / "keys" / "k1.jwk.json"
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    jwk = json.loads(key_file.read_text())
    assert jwk["kty"] == "AKP" and jwk["alg"] == "ML-DSA-65" and "priv" in jwk
    assert SigningKey.from_jwk(jwk).kid == "k1"

    load_grants(workdir / "grants.json")  # the skeleton validates
    out = capsys.readouterr().out
    assert "atp-construct register" in out and "atp-construct serve" in out


def test_init_refuses_to_rewrite_and_keeps_the_key(workdir, capsys) -> None:
    assert init() == 0
    before = (workdir / "keys" / "k1.jwk.json").read_text()
    assert init() == 1
    assert "--force" in capsys.readouterr().err
    assert init("--force") == 0
    assert (workdir / "keys" / "k1.jwk.json").read_text() == before


def test_init_refuses_a_key_file_others_can_read(workdir, capsys) -> None:
    assert init() == 0
    (workdir / "keys" / "k1.jwk.json").chmod(0o644)
    assert run("status") == 0  # needs no key
    assert run("register") == 1
    assert "chmod 600" in capsys.readouterr().err


def test_init_writes_a_toml_grants_skeleton(workdir) -> None:
    assert init("--grants", "grants.toml") == 0
    load_grants(workdir / "grants.toml")  # the TOML skeleton validates


# -- register -----------------------------------------------------------------


def test_register_without_a_url_is_refused(workdir, exchange, capsys) -> None:
    """Spec §4.5: a registration MUST include url; nothing is sent without one."""
    assert init(url=None) == 0
    assert "url" not in config(workdir) or config(workdir)["url"] is None
    assert run("register") == 1
    assert "must include url (spec §4.5)" in capsys.readouterr().err
    assert exchange.systems == {}
    # --url supplies it and records it in the config.
    assert run("register", "--url", "https://gateway.example/") == 0
    assert config(workdir)["url"] == "https://gateway.example/"
    (system,) = exchange.systems.values()
    assert system["url"] == "https://gateway.example/"


def test_serve_without_a_url_is_refused(workdir, monkeypatch, capsys) -> None:
    assert init(url=None) == 0
    fake = _FakeUvicorn()
    monkeypatch.setitem(sys.modules, "uvicorn", fake)
    assert run("serve") == 1
    assert "must include url (spec §4.5)" in capsys.readouterr().err
    assert fake.configs == []


def test_register_records_the_system_and_is_idempotent(workdir, exchange, capsys) -> None:
    assert init("--url", "https://gateway.example/") == 0
    assert run("register") == 0
    data = config(workdir)
    system_id = data["registration"]["system_id"]
    assert data["registration"]["did"] == f"did:web:exchange.test:systems:{system_id}"
    assert data["registration"]["system_uri"] == f"{EXCHANGE}/systems/{system_id}"
    system = exchange.systems[system_id]
    assert system["type"] == "construct"
    assert system["url"] == "https://gateway.example/"
    key = SigningKey.from_jwk(json.loads((workdir / "keys" / "k1.jwk.json").read_text()))
    assert key_history(exchange, system_id)["k1"]["pub"] == key.to_jwk()["pub"]
    assert "Registered: gateway" in capsys.readouterr().out

    assert run("register") == 0
    assert config(workdir)["registration"]["system_id"] == system_id
    assert "Already registered" in capsys.readouterr().out
    assert len(exchange.systems) == 1


def test_register_needs_an_api_key(workdir, monkeypatch, capsys) -> None:
    assert init() == 0
    monkeypatch.delenv("ATP_API_KEY")
    assert run("register") == 1
    assert "ATP_API_KEY" in capsys.readouterr().err


def test_register_with_a_key_the_exchange_does_not_hold(workdir, exchange, capsys) -> None:
    assert init() == 0
    assert run("register") == 0
    # A fresh key under the same name: re-registration leaves keys unchanged (§4.5).
    assert init("--force", "--kid", "other") == 0
    assert run("register") == 1
    assert "not a currently valid key" in capsys.readouterr().err


def test_register_refuses_another_system_id(workdir, exchange, capsys) -> None:
    assert init() == 0
    assert run("register") == 0
    data = config(workdir)
    data["registration"]["system_id"] = "ffffff"
    (workdir / "atp-construct.json").write_text(json.dumps(data))
    assert run("register") == 1
    assert "--force" in capsys.readouterr().err
    assert run("register", "--force") == 0
    assert config(workdir)["registration"]["system_id"] != "ffffff"


def test_register_refuses_a_name_held_by_an_agent(workdir, exchange, capsys) -> None:
    agent = ATPClient(
        ATPConfig(api_key="k", exchange_url=EXCHANGE, signing_key=SigningKey.generate())
    )
    asyncio.run(agent.register_system("gateway", "agent", url="https://agent.test/challenge"))
    assert init() == 0
    assert run("register") == 1
    assert "registered with type agent" in capsys.readouterr().err


# -- rotate-key ---------------------------------------------------------------


def test_rotate_key_adds_and_retires(workdir, exchange, capsys) -> None:
    assert init() == 0
    assert run("register") == 0
    system_id = config(workdir)["registration"]["system_id"]
    assert run("rotate-key", "--retire-after", "600") == 0

    data = config(workdir)
    assert data["key"] == {"kind": "file", "kid": "k2", "path": "keys/k2.jwk.json"}
    assert data["previous_keys"][0]["kid"] == "k1"
    assert data["previous_keys"][0]["valid_until"]
    assert stat.S_IMODE((workdir / "keys" / "k2.jwk.json").stat().st_mode) == 0o600
    history = key_history(exchange, system_id)
    assert set(history) == {"k1", "k2"}
    assert history["k1"]["valid_until"] == data["previous_keys"][0]["valid_until"]
    assert "valid_until" not in history["k2"]
    out = capsys.readouterr().out
    assert "Added: key k2" in out and "Retiring: key k1" in out

    # The new key is now a registered key: register still checks out, and a second
    # rotation is signed by k2.
    assert run("register") == 0
    assert run("rotate-key", "--keep-current") == 0
    assert set(key_history(exchange, system_id)) == {"k1", "k2", "k3"}
    assert "valid_until" not in key_history(exchange, system_id)["k2"]
    assert config(workdir)["previous_keys"][1] == {
        "kind": "file",
        "kid": "k2",
        "path": "keys/k2.jwk.json",
        "valid_until": None,
    }


def test_rotate_key_after_a_lost_reply(workdir, exchange, capsys, monkeypatch) -> None:
    assert init() == 0
    assert run("register") == 0
    original = cli.ConstructConfig.save
    calls = []

    def fail_once(self):  # the Exchange accepted the change; recording it failed
        calls.append(1)
        if len(calls) == 1:
            raise cli.CLIError("disk full")
        original(self)

    monkeypatch.setattr(cli.ConstructConfig, "save", fail_once)
    assert run("rotate-key") == 1
    assert config(workdir)["key"]["kid"] == "k1"
    assert run("rotate-key") == 0  # finds k2 already registered and records it
    assert config(workdir)["key"]["kid"] == "k2"
    assert "Already added: key k2" in capsys.readouterr().out


def test_rotate_key_needs_registration(workdir, capsys) -> None:
    assert init() == 0
    assert run("rotate-key") == 1
    assert "register" in capsys.readouterr().err


def test_next_kid() -> None:
    assert cli.next_kid("k1", set()) == "k2"
    assert cli.next_kid("hsm-1", {"hsm-2"}) == "hsm-3"
    assert cli.next_kid("key", set()) == "key-2"


# -- serve --------------------------------------------------------------------


async def _lifespan(app: Any) -> list[dict[str, Any]]:
    events = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return events.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app({"type": "lifespan"}, receive, send)
    return sent


async def _post(app: Any, body: dict[str, Any], path: str = "/") -> tuple[int, dict[str, Any]]:
    sent: list[dict[str, Any]] = []
    chunks = [{"type": "http.request", "body": json.dumps(body).encode()}]

    async def receive() -> dict[str, Any]:
        return chunks.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": path, "headers": []}
    await app(scope, receive, send)
    return sent[0]["status"], json.loads(sent[1]["body"])


def test_serve_app_registers_on_startup_and_answers(workdir, exchange) -> None:
    assert init("--url", "https://gateway.example/") == 0
    assert run("register") == 0
    conf = cli.ConstructConfig.load(workdir / "atp-construct.json")
    construct = cli.build_construct(conf, "test-key")
    assert [r.cmd for r in construct.routes] == ["/contacts", "/kb"]
    assert construct.settings.challenge_probability == 0.1
    app = cli.serve_app(construct, conf)

    async def scenario() -> None:
        assert await _lifespan(app) == [
            {"type": "lifespan.startup.complete"},
            {"type": "lifespan.shutdown.complete"},
        ]
        assert construct.system_id == conf.system_id
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        status, body = await _post(app, request, "/mcp/contacts")
        assert status == 200 and body["result"] == {"tools": []}  # no chain, no tools

    asyncio.run(scenario())
    assert (workdir / ".atp-construct" / "construct.db").exists()


def test_serve_app_fails_startup_on_another_system(workdir, exchange) -> None:
    assert init() == 0
    assert run("register") == 0
    data = config(workdir)
    data["registration"]["system_id"] = "ffffff"
    (workdir / "atp-construct.json").write_text(json.dumps(data))
    conf = cli.ConstructConfig.load(workdir / "atp-construct.json")
    sent = asyncio.run(_lifespan(cli.serve_app(cli.build_construct(conf, "test-key"), conf)))
    assert sent[0]["type"] == "lifespan.startup.failed"
    assert "ffffff" in sent[0]["message"]


class _FakeUvicorn(types.ModuleType):
    def __init__(self) -> None:
        super().__init__("uvicorn")
        self.configs: list[Any] = []
        fake = self

        class Config:
            def __init__(self, app: Any, **kwargs: Any) -> None:
                self.app, self.kwargs, self.ssl = app, kwargs, None
                fake.configs.append(self)

            def load(self) -> None:
                if self.kwargs.get("ssl_certfile"):
                    self.ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

        class Server:
            started = True

            def __init__(self, config: Any) -> None:
                self.config = config

            def run(self) -> None:
                pass

        self.Config = Config
        self.Server = Server


class _FakeServer:
    started = True

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    def run(self) -> None:
        pass


def test_serve_runs_uvicorn_with_tls_settings(workdir, monkeypatch, capsys) -> None:
    assert init() == 0
    monkeypatch.setitem(sys.modules, "uvicorn", _FakeUvicorn())
    servers: list[_FakeServer] = []

    def server(app: Any, **kwargs: Any) -> _FakeServer:
        servers.append(_FakeServer(app=app, **kwargs))
        return servers[-1]

    monkeypatch.setattr(cli, "uvicorn_server", server)
    assert (
        run(
            "serve",
            "--host",
            "0.0.0.0",
            "--port",
            "8443",
            "--ssl-certfile",
            "cert.pem",
            "--ssl-keyfile",
            "key.pem",
        )
        == 0
    )
    (served,) = servers
    assert served.kwargs["host"] == "0.0.0.0" and served.kwargs["port"] == 8443
    assert served.kwargs["certfile"] == "cert.pem" and served.kwargs["keyfile"] == "key.pem"
    assert served.kwargs["lifespan"] == "on"
    captured = capsys.readouterr()
    assert "https://0.0.0.0:8443/" in captured.out
    assert "warning" not in captured.err


def test_serve_refuses_tls_without_ml_kem(workdir, monkeypatch, capsys) -> None:
    """The strict context is built before listening: no ML-KEM, no server."""
    assert init() == 0
    monkeypatch.setitem(sys.modules, "uvicorn", _FakeUvicorn())
    monkeypatch.setattr("atp.core.tls_server.ssl.OPENSSL_VERSION_INFO", (3, 0, 16, 0, 0))
    assert run("serve", "--ssl-certfile", "cert.pem", "--ssl-keyfile", "key.pem") == 1
    assert "OpenSSL" in capsys.readouterr().err


def test_serve_warns_on_plain_http_beyond_this_host(workdir, monkeypatch, capsys) -> None:
    assert init() == 0
    monkeypatch.setitem(sys.modules, "uvicorn", _FakeUvicorn())
    assert run("serve", "--host", "0.0.0.0") == 0
    assert "plain HTTP" in capsys.readouterr().err


def test_serve_without_uvicorn(workdir, monkeypatch, capsys) -> None:
    assert init() == 0
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    assert run("serve") == 1
    assert "atp-python[serve]" in capsys.readouterr().err


# -- local servers ------------------------------------------------------------


def _with_local_server(workdir: Path) -> None:
    (workdir / "project").mkdir()
    grants = json.loads((workdir / "grants.json").read_text())
    grants["capabilities"].append({"cmd": "/shell", "local": "shell", "cwd": "project"})
    (workdir / "grants.json").write_text(json.dumps(grants))


def test_serve_app_runs_local_servers_and_ends_them_on_shutdown(workdir, exchange) -> None:
    assert init("--url", "https://gateway.example/") == 0
    assert run("register") == 0
    _with_local_server(workdir)
    data = config(workdir)
    data.update(max_local_servers=3, local_server_grace_seconds=1.5)
    (workdir / "atp-construct.json").write_text(json.dumps(data))
    conf = cli.ConstructConfig.load(workdir / "atp-construct.json")
    assert conf.to_json()["max_local_servers"] == 3
    construct = cli.build_construct(conf, "test-key")
    assert construct.settings.max_local_servers == 3
    assert construct.local_servers.limit == 3 and construct.local_servers.grace == 1.5
    assert construct.replica is None
    app = cli.serve_app(construct, conf)
    pids: list[int] = []

    async def scenario() -> None:
        sent: list[dict[str, Any]] = []
        events: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        lifespan = asyncio.ensure_future(app({"type": "lifespan"}, events.get, send))
        await events.put({"type": "lifespan.startup"})
        while not sent:
            await asyncio.sleep(0.01)
        from atp.construct import AgentTarget, Grant, TokenAccess

        opened = await construct.open_task(
            AgentTarget(token=TokenAccess("bot")),
            "work",
            [Grant("/shell")],
            deadline=datetime.fromtimestamp(datetime.now(UTC).timestamp() + 60, tz=UTC),
        )
        session = construct.local_session(opened.task_id, "/shell")
        assert session is not None
        assert [t["name"] for t in await session.list_tools()][0] == "run"
        assert session.process is not None
        pids.append(session.process.pid)
        await events.put({"type": "lifespan.shutdown"})
        await lifespan
        assert sent[-1] == {"type": "lifespan.shutdown.complete"}
        assert session.process is None and construct.local_servers.live == 0

    asyncio.run(scenario())
    with pytest.raises(ProcessLookupError):
        import os

        os.kill(pids[0], 0)


def _recording_uvicorn(monkeypatch) -> dict[str, Any]:
    served: dict[str, Any] = {}

    class Server:
        started = True

        def __init__(self, config: Any) -> None:
            served["config"] = config

        def run(self) -> None:
            pass

    class Config:
        ssl = None

        def __init__(self, app: Any, **kwargs: Any) -> None:
            self.app = app

        def load(self) -> None:
            pass

    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(Config=Config, Server=Server))
    return served


def test_serve_names_local_servers(workdir, monkeypatch, capsys) -> None:
    assert init() == 0
    _with_local_server(workdir)
    _recording_uvicorn(monkeypatch)
    assert run("serve") == 0
    out = capsys.readouterr().out
    assert "Local servers: /shell" in out
    assert "Proof replica" not in out


# -- extension points ---------------------------------------------------------


def test_members_the_module_does_not_read_are_kept(workdir) -> None:
    assert init() == 0
    path = workdir / "atp-construct.json"
    data = config(workdir)
    data.update(backend="local", other={"a": 1})
    path.write_text(json.dumps(data))
    conf = cli.ConstructConfig.load(path)
    assert conf.extra == {"backend": "local", "other": {"a": 1}}
    conf.save()
    assert config(workdir)["other"] == {"a": 1} and config(workdir)["backend"] == "local"
    # init --force of the same Construct keeps them too.
    assert init("--force") == 0
    assert config(workdir)["other"] == {"a": 1}


def test_a_key_of_an_unknown_kind_is_refused_when_used(workdir, capsys) -> None:
    assert init() == 0
    path = workdir / "atp-construct.json"
    data = config(workdir)
    data["key"] = {"kind": "hsm", "kid": "hsm-1", "slot": 3}
    path.write_text(json.dumps(data))
    assert run("status") == 0  # needs no key
    assert "slot=3" in capsys.readouterr().out
    assert run("register") == 1
    assert "kind 'hsm'" in capsys.readouterr().err
    data["key"] = {"kid": "k1"}
    path.write_text(json.dumps(data))
    assert run("status") == 1
    assert "register_key_kind" in capsys.readouterr().err
    with pytest.raises(ValueError):
        cli.register_key_kind("file", lambda config, ref: SigningKey.generate())


@pytest.fixture
def hsm(monkeypatch) -> tuple[dict[str, SigningKey], Any]:
    """A key kind ``hsm`` whose keys a dictionary holds, by slot, and the command
    adder that gives ``init`` and ``rotate-key`` the option ``--hsm``."""
    held: dict[str, SigningKey] = {}

    def load(conf: cli.ConstructConfig, ref: dict[str, Any]) -> SigningKey:
        try:
            return held[ref["slot"]]
        except KeyError:
            raise cli.CLIError(f"no key in slot {ref['slot']}") from None

    def new_key(args, conf, kid):
        kid = kid or "hsm-1"
        slot = f"slot-{len(held) + 1}"
        held[slot] = SigningKey.generate(kid=kid)
        return {"kind": "hsm", "kid": kid, "slot": slot}, held[slot], [f"Key:     {slot}"]

    monkeypatch.setitem(cli.KEY_KINDS, "hsm", load)

    def add(commands, common, exchange) -> None:
        for name in ("init", "rotate-key"):
            commands.choices[name].add_argument("--hsm", action="store_true")
            base = commands.choices[name].get_default("func")

            def func(args, base=base):
                if args.hsm:
                    args.new_key = new_key
                return base(args)

            commands.choices[name].set_defaults(func=func)

    return held, add


def test_a_registered_key_kind_creates_registers_and_rotates(workdir, exchange, hsm, capsys):
    held, add = hsm

    def main(*argv: str) -> int:
        return cli.main(list(argv), commands=[add], prog="extended")

    url = "https://gateway.example/"
    assert main("init", "--exchange-url", EXCHANGE, "--name", "gateway", "--url", url, "--hsm") == 0
    assert config(workdir)["key"] == {"kind": "hsm", "kid": "hsm-1", "slot": "slot-1"}
    assert not (workdir / "keys").exists()
    assert "Keep it private" not in capsys.readouterr().out
    assert main("register") == 0
    system_id = config(workdir)["registration"]["system_id"]
    assert key_history(exchange, system_id)["hsm-1"]["pub"] == held["slot-1"].to_jwk()["pub"]
    assert main("rotate-key", "--hsm", "--retire-after", "0") == 0
    assert config(workdir)["key"] == {"kind": "hsm", "kid": "hsm-2", "slot": "slot-2"}
    assert config(workdir)["previous_keys"][0]["kid"] == "hsm-1"
    assert "hsm-2" in key_history(exchange, system_id)
    # The plain command loads the kind as long as it is registered.
    assert run("status") == 0


def test_serve_with_a_replica_and_mounts(workdir, monkeypatch, capsys) -> None:
    assert init() == 0
    served = _recording_uvicorn(monkeypatch)
    made: list[Any] = []

    class Replica:
        url = "https://replica.example/"

        async def put(self, task_id: str, proof: bytes) -> None:
            return None

    class Mount:
        async def handle(self, request: Any, path: str) -> Any:
            from atp.construct.ports import HttpResponse

            return HttpResponse(200, b"{}")

    def add(commands, common, exchange) -> None:
        base = commands.choices["serve"].get_default("func")

        def func(args):
            args.replica_factory = lambda client, signer: made.append(client) or Replica()
            args.mounts_factory = lambda construct: {"/status": Mount()}
            return base(args)

        commands.choices["serve"].set_defaults(func=func)

    assert cli.main(["serve"], commands=[add]) == 0
    out = capsys.readouterr().out
    assert "Proof replica: https://replica.example/" in out
    assert "Also served: /status" in out
    assert made and served["config"].app is not None


def test_a_program_adds_its_own_subcommand(workdir, capsys) -> None:
    def add(commands, common, exchange) -> None:
        extra = commands.add_parser("hello", parents=[common], help="say hello")
        extra.set_defaults(func=lambda args: print("hello") or 0)

    assert cli.main(["hello"], commands=[add], prog="extended") == 0
    assert capsys.readouterr().out == "hello\n"
    with pytest.raises(SystemExit):
        cli.main(["--help"], commands=[add], prog="extended")
    assert "hello" in capsys.readouterr().out


# -- status -------------------------------------------------------------------


def test_status_shows_registration_keys_and_tasks(workdir, exchange, capsys) -> None:
    assert init() == 0
    assert run("status") == 0
    assert "Not registered" in capsys.readouterr().out

    assert run("register") == 0
    conf = cli.ConstructConfig.load(workdir / "atp-construct.json")
    key = cli.load_signer(conf)

    async def commit() -> str:
        client = cli.make_client(conf, "test-key", key)
        await client.register_system(
            "gateway", "construct", url="https://gateway.example/", keys=[key]
        )
        task_id = new_task_id()
        proof = build_proof(
            system_uri=client.system_uri,
            task_id=task_id,
            invocation=build_invocation({"q": 1}),
            outcome=build_outcome({"a": 2}),
            ttl_seconds=3600,
            system_type="construct",
        )
        await client.create_commit(client.system_id, task_id, proof.to_sketch())
        await client.close()
        return task_id

    task_id = asyncio.run(commit())
    capsys.readouterr()
    assert run("status", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert report["registration"]["system_id"] == conf.system_id
    assert report["key"]["registered"] is True
    assert report["exchange"]["system"]["type"] == "construct"
    assert [k["kid"] for k in report["exchange"]["keys"]] == ["k1"]
    assert report["exchange"]["keys"][0]["valid_now"] is True
    assert [t["task_id"] for t in report["exchange"]["tasks"]] == [task_id]

    assert run("rotate-key", "--retire-after", "0") == 0
    capsys.readouterr()
    assert run("status") == 0
    out = capsys.readouterr().out
    assert f"System    {conf.system_id} (construct)" in out
    assert "* k2" in out and "  k1" in out and "not valid" in out
    assert task_id in out


def test_status_time_is_canonical(workdir, exchange, capsys) -> None:
    assert init() == 0
    assert run("register") == 0
    capsys.readouterr()
    assert run("status", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    valid_from = report["exchange"]["keys"][0]["valid_from"]
    assert valid_from.endswith("Z")
    assert datetime.fromisoformat(valid_from.replace("Z", "+00:00")) < datetime.now(UTC)


def test_help_names_every_command(capsys) -> None:
    with pytest.raises(SystemExit):
        run("--help")
    out = capsys.readouterr().out
    for command in ("init", "register", "rotate-key", "serve", "status"):
        assert command in out
    assert "deploy" not in out
