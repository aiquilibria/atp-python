"""Request context within a Task (spec v0.3 §7.2) and requests signed by a Task (§7.5)."""

import pytest

from atp.core import ATPClient, ATPConfig, InMemoryProofStore
from atp.core.identity import RegisteredKey, StaticResolver
from atp.core.keys import SigningKey
from atp.core.proof import build_request_context
from atp.core.signed_requests import RequestVerifier, delegate
from atp.core.utils import ATPTaskContext
from tests.conftest import TEST_SIGNING_KEY

X = "did:web:exchange.example.com:systems:"
ME, CONSTRUCT = X + "a1b2b3", X + "c0ffee"
R = "9b2e6f40-1c3d-4e5f-8a7b-6c5d4e3f2a10"


def test_build_request_context():
    context = build_request_context(
        R,
        requester_system_uri="https://exchange.example.com/systems/abc123",
        dependencies=[{"system_uri": "s", "task_id": "t", "challenge_url": "u"}],
        requirements={"verify_dependencies": {"evaluation_type": "quality"}},
    )
    meta = context["atp_metadata"]
    assert meta["caller_task_id"] == R
    assert meta["context"] == {
        "dependencies": [{"system_uri": "s", "task_id": "t", "challenge_url": "u"}]
    }
    assert set(meta) == {"requester_system_uri", "caller_task_id", "context", "requirements"}
    assert build_request_context(R) == {"atp_metadata": {"caller_task_id": R}}


@pytest.mark.parametrize("bad", ["", "task-1", R.upper()])
def test_caller_task_id_is_a_v4_uuid(bad):
    with pytest.raises(ValueError):
        build_request_context(bad)


@pytest.fixture
async def task():
    config = ATPConfig(api_key="k", exchange_url="https://exchange.example.com")
    client = ATPClient(config)
    client._registered_systems = {"me": "a1b2b3"}
    client._system_uris = {"a1b2b3": "https://exchange.example.com/systems/a1b2b3"}
    store = InMemoryProofStore(config)
    yield ATPTaskContext(client, store, query="q")
    await store.stop()


async def test_task_request_context(task):
    meta = task.request_context()["atp_metadata"]
    assert meta == {
        "requester_system_uri": "https://exchange.example.com/systems/a1b2b3",
        "caller_task_id": task.atp_task_id,
    }


async def test_task_signs_a_delegated_call(task):
    construct_key = SigningKey(bytes([9]) * 32)
    root = delegate(
        construct_key, iss=CONSTRUCT, aud=ME, cmd="/crm/read", exp=2**40, root_task_id=R
    )
    signed = task.sign_request(aud=CONSTRUCT, cmd="/crm/read", args={"id": 1}, chain=[root])
    resolver = StaticResolver(
        {
            ME: [RegisteredKey("k1", TEST_SIGNING_KEY.public_key)],
            CONSTRUCT: [RegisteredKey("k1", construct_key.public_key)],
        },
        {CONSTRUCT: "construct"},
    )
    verified = await RequestVerifier(resolver, CONSTRUCT).verify(signed, args={"id": 1})
    assert verified.caller_task_id == task.atp_task_id and verified.root_task_id == R


async def test_task_signs_an_mcp_tools_call(task):
    """The MCP binding (§7.5): a Construct server's endpoint /mcp/crm takes cmd /crm."""
    construct_key = SigningKey(bytes([9]) * 32)
    root = delegate(
        construct_key,
        iss=CONSTRUCT,
        aud=ME,
        cmd="/crm",
        pol=[["==", ".name", "getContact"]],
        exp=2**40,
        root_task_id=R,
    )
    params = task.sign_mcp_tools_call(
        aud=CONSTRUCT, name="getContact", arguments={"id": 1}, cmd="/crm", chain=[root]
    )
    assert params["name"] == "getContact" and params["arguments"] == {"id": 1}
    assert params["_meta"]["atp_metadata"]["caller_task_id"] == task.atp_task_id
    resolver = StaticResolver(
        {
            ME: [RegisteredKey("k1", TEST_SIGNING_KEY.public_key)],
            CONSTRUCT: [RegisteredKey("k1", construct_key.public_key)],
        },
        {CONSTRUCT: "construct"},
    )
    verified = await RequestVerifier(resolver, CONSTRUCT).verify_mcp_tools_call(params, cmd="/crm")
    assert verified.invocation.args == {"name": "getContact", "arguments": {"id": 1}}
    assert verified.chain == [root]
    # To a system without commands: cmd "/".
    params = task.sign_mcp_tools_call(aud=CONSTRUCT, name="search")
    verified = await RequestVerifier(resolver, CONSTRUCT).verify_mcp_tools_call(params)
    assert verified.invocation.cmd == "/" and verified.chain == []
