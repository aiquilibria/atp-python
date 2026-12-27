"""The Proof archive on one computer (``atp.construct.archive_local``): the directory
object store, tenants and the admin API, uploads by the SDK's client
(``HttpProofArchive``) and Challenges by ``ATPClient.challenge``, and the
``atp-archive`` command serving over real sockets."""

import json
import os
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from atp.construct import HttpProofArchive, HttpRequest
from atp.construct.app import asgi
from atp.construct.archive_local import (
    ADMIN_TOKEN_ENV,
    DirectoryObjectStore,
    LocalArchive,
    TenantError,
    check_public_url,
    list_tenants,
    main,
    put_tenant,
)
from atp.construct.archive_service import ExchangeReader
from atp.construct.local import SQLiteKeyValueStore
from atp.construct.ports import ArchiveError, ConditionFailedError
from atp.core.exceptions import ATPStorageError
from atp.core.proof import build_invocation, build_outcome, build_proof, new_task_id
from atp.core.signed_requests import SignedEnvelopes, challenge_invocation, with_jsonrpc_params

from ._world import EXCHANGE, FakeExchange, Participant

HOST = "localhost:8090"
PUBLIC = f"http://{HOST}"
TOKEN = "admin-token-for-tests"
# Each organization's Exchange credential (spec v0.3 §4.6): a tenant reads with its own.
ACME_KEY = "acme-exchange-api-key"
GLOBEX_KEY = "globex-exchange-api-key"
TTL = 3600


def later(seconds: float) -> datetime:
    return datetime.now(UTC) + timedelta(seconds=seconds)


# ---------------------------------------------------------------------------
# The directory object store
# ---------------------------------------------------------------------------


def test_an_object_is_written_once_and_read_back(tmp_path):
    store = DirectoryObjectStore(tmp_path)
    assert store.put("proofs/s1/t1", b"first", retain_until=later(60)) is None
    assert store.get("proofs/s1/t1") == b"first"
    assert store.read("proofs/s1/t1").version is None
    with pytest.raises(ConditionFailedError):
        store.put("proofs/s1/t1", b"second", retain_until=later(60))
    assert store.get("proofs/s1/t1") == b"first"
    assert store.get("proofs/s1/absent") is None
    # Read-only on disk, and nothing temporary is left beside it.
    path = tmp_path / "proofs" / "s1" / "t1"
    assert stat.S_IMODE(path.stat().st_mode) & 0o222 == 0
    assert sorted(p.name for p in path.parent.iterdir()) == ["t1", "t1.retention"]


def test_keys_stay_inside_the_store(tmp_path):
    store = DirectoryObjectStore(tmp_path / "objects")
    for key in ("../outside", "/etc/passwd", "a/../../b", "a/b.retention", "a/.tmp-x"):
        with pytest.raises(ValueError):
            store.put(key, b"x", retain_until=later(60))


def test_retention_refuses_deletion_until_its_date(tmp_path, clock):
    store = DirectoryObjectStore(tmp_path, clock=clock)
    store.put("a", b"kept", retain_until=later(100))
    store.put("b", b"longer", retain_until=later(1000))
    assert abs((store.retain_until("a") - later(100)).total_seconds()) < 2
    with pytest.raises(PermissionError):
        store.delete("a")
    assert store.sweep() == 0
    clock.advance(200)
    assert store.sweep() == 1  # what a bucket's lifecycle does
    assert store.get("a") is None and store.get("b") == b"longer"
    assert not (tmp_path / "a.retention").exists()
    with pytest.raises(PermissionError):
        store.delete("b")
    clock.advance(1000)
    store.delete("b")
    assert store.get("b") is None
    store.delete("b")  # absent: nothing to do


@pytest.mark.parametrize("immutable", [False, True])
def test_a_retention_is_extended_never_shortened_and_the_bytes_kept(tmp_path, clock, immutable):
    """Spec v0.3 §5.1: a Proof cited as evidence is kept longer; what S3's
    PutObjectRetention does in COMPLIANCE mode. The object's bytes and its recorded
    SHA-256 are unchanged; the sweep keeps it until the later date."""
    store = DirectoryObjectStore(tmp_path, clock=clock, immutable=immutable)
    store.put("proofs/s/t", b"evidence", retain_until=later(100))
    lock = json.loads((tmp_path / "proofs/s/t.retention").read_text())
    store.extend_retention("proofs/s/t", later(1000))
    store.extend_retention("proofs/s/t", later(10))  # never earlier
    extended = json.loads((tmp_path / "proofs/s/t.retention").read_text())
    assert extended["sha256"] == lock["sha256"] and extended["size"] == lock["size"]
    assert abs((store.retain_until("proofs/s/t") - later(1000)).total_seconds()) < 2
    clock.advance(200)
    assert store.sweep() == 0
    with pytest.raises(PermissionError):
        store.delete("proofs/s/t")
    assert store.get("proofs/s/t") == b"evidence"
    clock.advance(1000)
    assert store.sweep() == 1
    with pytest.raises(KeyError):
        store.extend_retention("proofs/s/t", later(5000))


def test_an_object_without_a_recorded_date_is_kept(tmp_path, clock):
    store = DirectoryObjectStore(tmp_path, clock=clock)
    store.put("a", b"kept", retain_until=later(10))
    (tmp_path / "a.retention").chmod(0o600)
    (tmp_path / "a.retention").unlink()  # as if the writer stopped before recording it
    clock.advance(10**9)
    assert store.sweep() == 0
    with pytest.raises(PermissionError):
        store.delete("a")
    assert store.get("a") == b"kept"
    # The key is still taken.
    with pytest.raises(ConditionFailedError):
        store.put("a", b"again", retain_until=later(10))


def test_a_changed_file_is_not_returned(tmp_path):
    store = DirectoryObjectStore(tmp_path)
    store.put("a", b"the proof", retain_until=later(60))
    path = tmp_path / "a"
    path.chmod(0o600)  # what the file's owner can always do
    path.write_bytes(b"another proof")
    with pytest.raises(ATPStorageError):
        store.get("a")


def test_stale_temporary_files_are_swept(tmp_path):
    store = DirectoryObjectStore(tmp_path)
    old, new = tmp_path / ".tmp-old", tmp_path / ".tmp-new"
    old.write_bytes(b"x")
    new.write_bytes(b"x")
    os.utime(old, (time.time() - 7200, time.time() - 7200))
    assert store.sweep() == 0
    assert not old.exists() and new.exists()


@pytest.mark.skipif(not hasattr(os, "chflags"), reason="no file flags on this platform")
def test_the_immutable_flag_where_the_platform_has_one(tmp_path, clock):
    store = DirectoryObjectStore(tmp_path, clock=clock, immutable=True)
    store.put("a", b"flagged", retain_until=later(10))
    path = tmp_path / "a"
    try:
        assert path.stat().st_flags & stat.UF_IMMUTABLE
        with pytest.raises(PermissionError):
            path.unlink()
    finally:
        clock.advance(100)
        # A store opened without the option still removes what an earlier one flagged.
        assert DirectoryObjectStore(tmp_path, clock=clock).sweep() == 1
    assert not path.exists()


def test_expired_records_are_purged(tmp_path, clock):
    kv = SQLiteKeyValueStore(tmp_path / "kv.db", clock=clock)
    kv.put("gone", {"a": 1}, expect=None, expires_at=clock() + 10)
    kv.put("kept", {"a": 1}, expect=None, expires_at=clock() + 1000)
    kv.put("forever", {"a": 1}, expect=None)
    clock.advance(100)
    assert kv.purge_expired() == 1
    assert kv.get("kept") is not None and kv.get("forever") is not None


# ---------------------------------------------------------------------------
# Tenants and the admin API
# ---------------------------------------------------------------------------


def test_the_public_url_is_https_or_loopback_http():
    assert check_public_url("http://localhost:8090/") == "http://localhost:8090"
    assert check_public_url("http://127.0.0.1:8090") == "http://127.0.0.1:8090"
    assert check_public_url("https://archive.example") == "https://archive.example"
    for url in (
        "http://archive.example:8090",  # plain http off this computer
        "http://10.0.0.5:8090",
        "http://localhost:8090/base",  # a path
        "ftp://localhost",
        "localhost:8090",
        "http://user@localhost:8090",
    ):
        with pytest.raises(ValueError):
            check_public_url(url)
    with pytest.raises(ValueError):
        LocalArchive("/nonexistent", "http://archive.example", ExchangeReader(EXCHANGE))


def test_a_tenant_keeps_the_retention_it_was_created_with(tmp_path):
    tenant, created = put_tenant(tmp_path, "acme", 31, "r1")
    assert created and tenant.retention_days == 31 and tenant.release == "r1"
    again, created = put_tenant(tmp_path, "acme", 31, "r2")
    assert not created and again.release == "r2" and again.created_at == tenant.created_at
    with pytest.raises(TenantError) as refused:
        put_tenant(tmp_path, "acme", 30)
    assert refused.value.status == 409
    for name in ("", "Acme", "a/b", "..", "-a", "healthz", "a" * 64, "_admin"):
        with pytest.raises(TenantError) as bad:
            put_tenant(tmp_path, name, 31)
        assert bad.value.status == 400
    for days in (0, 3651, "31", True, 1.5):
        with pytest.raises(TenantError):
            put_tenant(tmp_path, "other", days)
    assert [t.name for t in list_tenants(tmp_path)] == ["acme"]


@pytest.fixture
def local(tmp_path, router, exchange, clock) -> LocalArchive:
    archive = LocalArchive(
        tmp_path / "data", PUBLIC, ExchangeReader(EXCHANGE), admin_token=TOKEN, clock=clock
    )
    router.mount_asgi(HOST, asgi(archive))
    return archive


async def admin(
    local: LocalArchive, method: str, path: str, body: Any = None, token: str | None = TOKEN
) -> tuple[int, Any]:
    headers = {"authorization": f"Bearer {token}"} if token else {}
    data = json.dumps(body).encode() if body is not None else b""
    response = await local.handle(HttpRequest(method, "/_admin" + path, headers, data, HOST))
    return response.status, json.loads(response.body)


async def test_the_admin_api_creates_and_reports_tenants(local):
    status, tenant = await admin(
        local, "PUT", "/tenants/acme", {"retention_days": 31, "release": "local"}
    )
    assert status == 201
    assert tenant["name"] == "acme"
    assert tenant["archive_url"] == "http://localhost:8090/acme/archive"
    assert tenant["archive_did"] == "did:web:localhost%3A8090:acme:archive"
    assert tenant["upstream_host"] == "localhost:8090"
    assert tenant["retention_days"] == 31 and tenant["release"] == "local"
    assert (await admin(local, "GET", "/tenants/acme")) == (200, tenant)
    # Again with the same retention: accepted; with another: refused.
    status, again = await admin(local, "PUT", "/tenants/acme", {"retention_days": 31})
    assert (status, again) == (200, tenant)
    status, refused = await admin(local, "PUT", "/tenants/acme", {"retention_days": 7})
    assert status == 409 and "31 days" in refused["error"]["message"]
    assert (await admin(local, "GET", "/tenants/acme"))[1]["retention_days"] == 31
    assert (await admin(local, "GET", "/tenants/absent"))[0] == 404
    assert (await admin(local, "PUT", "/tenants/Not_A_Name", {"retention_days": 31}))[0] == 400
    assert (await admin(local, "PUT", "/tenants/acme", {"retention_days": "x"}))[0] == 400
    assert (await admin(local, "DELETE", "/tenants/acme"))[0] == 405
    assert tenant["exchange_credential"] is False
    status, listing = await admin(local, "GET", "/tenants")
    assert status == 200 and [t["name"] for t in listing["tenants"]] == ["acme"]
    assert (await admin(local, "GET", "/health")) == (200, {"ok": True, "public_url": PUBLIC})


async def test_the_admin_api_needs_its_token(local, tmp_path):
    for token in (None, "wrong", TOKEN + "x"):
        status, _ = await admin(local, "PUT", "/tenants/acme", {"retention_days": 31}, token)
        assert status == 401
    assert list_tenants(local.data_dir) == []
    # Without a configured token there is no admin API at all.
    closed = LocalArchive(tmp_path / "closed", PUBLIC, ExchangeReader(EXCHANGE))
    status, answer = await admin(closed, "PUT", "/tenants/acme", {"retention_days": 31})
    assert status == 403 and ADMIN_TOKEN_ENV in answer["error"]["message"]
    # Health without a token says nothing about the archive.
    response = await local.handle(HttpRequest("GET", "/healthz", {}, b"", HOST))
    assert (response.status, json.loads(response.body)) == (200, {"ok": True})


async def test_a_path_of_no_tenant_is_not_found(local):
    for path in ("/", "/acme/archive/did.json", "/acme", "/_adminx", "/../x/archive"):
        response = await local.handle(HttpRequest("GET", path, {}, b"", HOST))
        assert response.status == 404, path


async def test_a_tenant_created_on_disk_is_served_without_a_restart(local):
    put_tenant(local.data_dir, "later", 5)
    response = await local.handle(HttpRequest("GET", "/later/archive/did.json", {}, b"", HOST))
    assert response.status == 200
    document = json.loads(response.body)
    assert document["id"] == "did:web:localhost%3A8090:later:archive"
    assert document["service"][0]["serviceEndpoint"] == "http://localhost:8090/later/archive"
    # On another hostname the archive is not found, as in the cloud.
    response = await local.handle(
        HttpRequest("GET", "/later/archive/did.json", {}, b"", "other.test")
    )
    assert response.status == 404


# ---------------------------------------------------------------------------
# Uploads and Challenges, with the SDK's own clients
# ---------------------------------------------------------------------------


def tenant_url(name: str) -> str:
    return f"{PUBLIC}/{name}/archive"


def tenant_did(name: str) -> str:
    return f"did:web:localhost%3A8090:{name}:archive"


def make_proof(who: Participant, task_id: str, ttl: int = TTL):
    return build_proof(
        system_uri=who.system_uri,
        task_id=task_id,
        invocation=build_invocation({"q": "höchst — 東京"}, source="agent"),
        outcome=build_outcome({"answer": "höchst — 東京"}),
        ttl_seconds=ttl,
        system_type=who.system_type,
    )


def uploader(who: Participant, tenant: str) -> HttpProofArchive:
    return HttpProofArchive(
        tenant_url(tenant), tenant_did(tenant), client=who.client, signer=who.key
    )


@pytest.fixture
async def acme(local) -> str:
    local.create_tenant("acme", 31, api_key=ACME_KEY)
    local.create_tenant("globex", 31, api_key=GLOBEX_KEY)
    return "acme"


@pytest.fixture
async def construct(exchange, acme) -> Participant:
    return await Participant("laptop", "construct", url=tenant_url(acme)).register()


@pytest.fixture
async def challenger(exchange) -> Participant:
    return await Participant("reviewer", "agent", url="https://reviewer.test").register()


async def test_store_then_commit_then_challenge(local, construct, challenger, exchange):
    task_id = new_task_id()
    proof = make_proof(construct, task_id)
    raw = json.dumps(proof.model_dump(mode="json"), indent=1, ensure_ascii=False).encode()
    await uploader(construct, "acme").put(task_id, raw)
    # The bytes as uploaded, in the tenant's directory, under the system and the Task.
    path = local.data_dir / "tenants" / "acme" / "objects" / "proofs" / construct.system_id
    assert (path / task_id).read_bytes() == raw
    lock = json.loads((path / f"{task_id}.retention").read_text())
    assert abs(lock["retain_until"] - proof.expires_at.timestamp()) < 1
    assert not (local.data_dir / "tenants" / "globex" / "objects" / "proofs").exists()
    # The same bytes again are accepted; other bytes for the Task are not.
    await uploader(construct, "acme").put(task_id, raw)
    with pytest.raises(ArchiveError) as conflict:
        await uploader(construct, "acme").put(task_id, raw + b" ")
    assert not conflict.value.retryable
    # Committed, the Task is challenged at the registered url: the archive.
    await construct.client.create_commit(construct.system_id, task_id, proof.to_sketch())
    registered = await challenger.client.get_system(construct.system_id)
    assert registered.url == tenant_url("acme")
    answered, verified, message = await challenger.client.challenge(
        registered.url, task_id, target_system_id=construct.system_id
    )
    assert verified, message
    assert answered.task_id == task_id


async def test_a_tenant_stores_only_its_own_organizations_systems(local, construct):
    """A system registered at one tenant's address is no member of another."""
    task_id = new_task_id()
    raw = make_proof(construct, task_id).model_dump_json().encode()
    with pytest.raises(ArchiveError) as refused:
        await uploader(construct, "globex").put(task_id, raw)
    assert not refused.value.retryable
    assert not (local.data_dir / "tenants" / "globex" / "objects" / "proofs").exists()
    # Nor does a signature for one tenant pass at the other (aud is the tenant's DID).
    url, headers = uploader(construct, "acme").request(task_id, raw)
    response = await local.handle(
        HttpRequest("PUT", f"/globex/archive/proofs/{task_id}", headers, raw, HOST)
    )
    assert response.status in (401, 403)


async def test_a_proof_beyond_the_tenants_retention_is_refused(local, exchange):
    local.create_tenant("short", 2, api_key=ACME_KEY)
    who = await Participant("brief", "construct", url=tenant_url("short")).register()
    task_id = new_task_id()
    raw = make_proof(who, task_id, ttl=3 * 86400).model_dump_json().encode()
    with pytest.raises(ArchiveError) as refused:
        await uploader(who, "short").put(task_id, raw)
    assert "422" in str(refused.value) and not refused.value.retryable
    await uploader(who, "short").put(task_id, make_proof(who, task_id).model_dump_json().encode())


async def test_an_expired_proof_is_swept_and_reported_expired(local, construct, challenger, clock):
    task_id = new_task_id()
    raw = make_proof(construct, task_id).model_dump_json().encode()
    await uploader(construct, "acme").put(task_id, raw)
    path = local.data_dir / "tenants" / "acme" / "objects" / "proofs" / construct.system_id
    assert local.sweep() == 0 and (path / task_id).exists()
    clock.advance(TTL + 60)
    assert local.sweep() == 1
    assert not (path / task_id).exists()
    invocation = challenge_invocation(
        challenger.key,
        iss=challenger.did,
        target=construct.did,
        task_id=task_id,
        now=int(clock()),
    )
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "atp.challenge",
            "params": with_jsonrpc_params({"task_id": task_id}, SignedEnvelopes.of(invocation)),
            "id": 1,
        }
    ).encode()
    response = await local.handle(HttpRequest("POST", "/acme/archive", {}, body, HOST))
    assert json.loads(response.body)["error"]["code"] == -32002  # expired, not unknown


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def test_tenant_commands(tmp_path, capsys):
    data = str(tmp_path / "data")
    assert main(["tenant", "add", "acme", "--data-dir", data, "--public-url", PUBLIC]) == 0
    assert "Created http://localhost:8090/acme/archive  retention 31 days" in (
        capsys.readouterr().out
    )
    assert main(["tenant", "add", "acme", "--data-dir", data]) == 0
    assert capsys.readouterr().out.startswith("Exists: acme")
    assert main(["tenant", "add", "acme", "--data-dir", data, "--retention-days", "3"]) == 2
    assert "31 days" in capsys.readouterr().err
    assert main(["tenant", "add", "x", "--data-dir", data, "--public-url", "http://a.test"]) == 2
    assert "loopback" in capsys.readouterr().err
    assert main(["tenant", "list", "--data-dir", data]) == 0
    assert capsys.readouterr().out.startswith("acme  retention 31 days")
    assert main(["sweep", "--data-dir", data]) == 0
    assert "Removed 0" in capsys.readouterr().out
    assert main(["tenant", "list"]) == 2  # no data directory


def test_serve_refuses_plain_http_off_this_computer(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ATP_EXCHANGE_URL", raising=False)
    args = ["serve", "--data-dir", str(tmp_path), "--public-url", "http://archive.example:8090"]
    assert main(args) == 2  # no Exchange
    assert main([*args, "--exchange-url", "https://exchange.test"]) == 2
    assert "loopback" in capsys.readouterr().err


def test_atp_archive_serves_uploads_and_challenges_over_http(tmp_path):
    """``atp-archive serve`` as a process: a tenant created through the admin API,
    a Proof uploaded by ``HttpProofArchive``, and a Challenge answered and verified
    by ``ATPClient.challenge``, against an Exchange on this computer."""
    pytest.importorskip("uvicorn")
    import asyncio

    from ._served import Served, exchange_asgi, free_port

    exchange_port, archive_port = free_port(), free_port()
    exchange_url = f"http://127.0.0.1:{exchange_port}"
    public = f"http://127.0.0.1:{archive_port}"
    exchange = FakeExchange(exchange_url)
    with Served({exchange_port: exchange_asgi(exchange)}):
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "atp.construct.archive_local",
                "serve",
                "--data-dir",
                str(tmp_path / "data"),
                "--public-url",
                public,
                "--exchange-url",
                exchange_url,
                "--log-level",
                "warning",
            ],
            env={**os.environ, ADMIN_TOKEN_ENV: TOKEN},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            deadline = time.monotonic() + 30
            while True:
                try:
                    if httpx.get(f"{public}/healthz", timeout=2).status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                if process.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError(f"atp-archive did not start: {process.stdout.read()}")
                time.sleep(0.1)
            created = httpx.put(
                f"{public}/_admin/tenants/acme",
                json={"retention_days": 31, "release": "local", "exchange_api_key": ACME_KEY},
                headers={"authorization": f"Bearer {TOKEN}"},
            )
            assert created.status_code == 201, created.text
            tenant = created.json()
            assert tenant["archive_url"] == f"{public}/acme/archive"
            assert tenant["archive_did"] == f"did:web:127.0.0.1%3A{archive_port}:acme:archive"
            assert httpx.put(f"{public}/_admin/tenants/x", json={}).status_code == 401

            async def run() -> None:
                url, did = tenant["archive_url"], tenant["archive_did"]
                construct = await Participant(
                    "laptop", "construct", url=url, base=exchange_url
                ).register()
                agent = await Participant(
                    "claude-code", "agent", url=url, base=exchange_url
                ).register()
                reviewer = await Participant("reviewer", "agent", base=exchange_url).register()
                for who in (construct, agent):
                    task_id = new_task_id()
                    proof = make_proof(who, task_id)
                    raw = proof.model_dump_json().encode()
                    await HttpProofArchive(url, did, client=who.client, signer=who.key).put(
                        task_id, raw
                    )
                    await who.client.create_commit(who.system_id, task_id, proof.to_sketch())
                    answered, verified, message = await reviewer.client.challenge(
                        url, task_id, target_system_id=who.system_id
                    )
                    assert verified, message
                    assert answered.task_id == task_id
                    stored = tmp_path / "data/tenants/acme/objects/proofs" / who.system_id
                    assert (stored / task_id).read_bytes() == raw
                # A system registered elsewhere stores nothing here.
                task_id = new_task_id()
                with pytest.raises(ArchiveError):
                    await HttpProofArchive(
                        url, did, client=reviewer.client, signer=reviewer.key
                    ).put(task_id, make_proof(reviewer, task_id).model_dump_json().encode())

            asyncio.run(run())
        finally:
            process.terminate()
            process.wait(timeout=20)
    assert exchange.rejected == []


def test_atp_archive_serves_tls_with_ml_kem_only(tmp_path):
    """``atp-archive serve --ssl-certfile`` as a process: TLS 1.3 with X25519MLKEM768
    for the SDK's client, the alert insufficient_security for a classical client
    (spec §7.7)."""
    pytest.importorskip("uvicorn")
    import socket
    import ssl

    from atp.core.transport import pq_ssl_context
    from tests._tls import write_certificate

    from ._served import free_port

    key, cert = write_certificate(tmp_path)
    port = free_port()
    public = f"https://localhost:{port}"
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "atp.construct.archive_local",
            "serve",
            "--data-dir",
            str(tmp_path / "data"),
            "--public-url",
            public,
            "--exchange-url",
            "http://127.0.0.1:9",
            "--ssl-certfile",
            cert,
            "--ssl-keyfile",
            key,
            "--log-level",
            "warning",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        verify = pq_ssl_context(cafile=cert)
        deadline = time.monotonic() + 30
        while True:
            try:
                if httpx.get(f"{public}/healthz", timeout=2, verify=verify).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if process.poll() is not None or time.monotonic() > deadline:
                raise AssertionError(f"atp-archive did not start: {process.stdout.read()}")
            time.sleep(0.1)
        classical = ssl.create_default_context(cafile=cert)
        classical.set_groups("X25519:secp256r1")
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with pytest.raises(ssl.SSLError) as caught:
                classical.wrap_socket(raw, server_hostname="localhost")
        assert caught.value.reason == "TLSV1_ALERT_INSUFFICIENT_SECURITY"
    finally:
        process.terminate()
        process.wait(timeout=20)


async def test_a_tenant_keeps_its_exchange_credential_apart(local):
    """The admin API takes a tenant's Exchange API key, keeps it beside tenant.json
    (0600, never in it), reports only whether there is one, and replaces it when given
    again (rotation)."""
    status, tenant = await admin(
        local, "PUT", "/tenants/acme", {"retention_days": 31, "exchange_api_key": ACME_KEY}
    )
    assert status == 201 and tenant["exchange_credential"] is True
    assert ACME_KEY not in json.dumps(tenant)
    directory = local.data_dir / "tenants" / "acme"
    key_file = directory / "exchange-api-key"
    assert key_file.read_text() == ACME_KEY
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert ACME_KEY not in (directory / "tenant.json").read_text()
    listing = (await admin(local, "GET", "/tenants"))[1]
    assert ACME_KEY not in json.dumps(listing)
    status, again = await admin(
        local, "PUT", "/tenants/acme", {"retention_days": 31, "exchange_api_key": "rotated"}
    )
    assert status == 200 and key_file.read_text() == "rotated"
    assert local.service("acme").exchange.with_api_key  # rebuilt with the new key
    for bad in ("", "   ", 7, "a\nb"):
        status, _ = await admin(
            local, "PUT", "/tenants/acme", {"retention_days": 31, "exchange_api_key": bad}
        )
        assert status == 400
    assert key_file.read_text() == "rotated"


async def test_each_tenant_reads_the_exchange_with_its_own_key(local, router, construct, exchange):
    task_id = new_task_id()
    raw = make_proof(construct, task_id).model_dump_json().encode()
    before = len(router.requests)
    await uploader(construct, "acme").put(task_id, raw)
    reads = [
        r for r in router.requests[before:] if r.url.host == "exchange.test" and r.method == "GET"
    ]
    assert reads and all(r.headers["authorization"] == f"Bearer {ACME_KEY}" for r in reads)


async def test_a_tenant_without_a_credential_refuses_what_it_cannot_verify(local, router, exchange):
    local.create_tenant("bare", 31)
    who = await Participant("laptop", "construct", url=tenant_url("bare")).register()
    task_id = new_task_id()
    raw = make_proof(who, task_id).model_dump_json().encode()
    before = len(router.requests)
    with pytest.raises(ArchiveError) as refused:
        await uploader(who, "bare").put(task_id, raw)
    assert "503" in str(refused.value) and refused.value.retryable
    assert not (local.data_dir / "tenants" / "bare" / "objects" / "proofs").exists()
    # Its reads carry no credential, and this Exchange (as the AIquilibria Exchange)
    # refuses them: requiring one is the Exchange's choice (spec §4.6).
    sent = [r for r in router.requests[before:] if r.url.host == "exchange.test"]
    assert sent and not [r for r in sent if "authorization" in r.headers]
    # Given its key, it stores.
    local.create_tenant("bare", 31, api_key=ACME_KEY)
    await uploader(who, "bare").put(task_id, raw)
