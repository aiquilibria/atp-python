"""The classification of a Construct's records (spec v0.3 §6.2, ontology v0.3.0): each use
it records is classified ``tool-use`` under ontology v0.3.0 unless a more specific
identifier applies; its own Task ``R`` keeps its classification (``unclassified`` by
default)."""

import pytest

from atp.construct import HttpProxy, Route
from atp.construct.runtime import routes_from_config
from atp.core.models import (
    ONTOLOGY_URI_0_2_1,
    ONTOLOGY_URI_0_3_0,
    TOOL_USE_CLASSIFICATION,
    Capability,
    Ontology,
    check_classification,
    classification_of,
)

from .test_runtime import CRM, agent_task, open_crm, sketch

TRIAGE = Capability(
    description="Contact triage",
    ontology=Ontology(
        ontology_version="0.2.1",
        ontology_uri=ONTOLOGY_URI_0_2_1,
        capabilities=["text-classification"],
    ),
)
LOGS = classification_of(["log-analysis"])


def ontology(exchange, system_id, task_id):
    return sketch(exchange, system_id, task_id)["atp_metadata"]["classification"]["ontology"]


async def run_task(gateway, agent, exchange, clock, uses=2):
    opened = await open_crm(gateway, agent, clock)
    _, used, response = await agent_task(agent, gateway, opened, clock, uses=uses)
    await gateway.construct.close_task(opened.task_id, response)
    return opened.task_id, used


async def test_uses_are_tool_use_under_v0_3_0_and_r_stays_unclassified(
    gateway, agent, exchange, clock
):
    r, used = await run_task(gateway, agent, exchange, clock)
    construct_id = gateway.construct.system_id
    for use in used:
        recorded = ontology(exchange, construct_id, use)
        assert recorded == {
            "ontology_version": "0.3.0",
            "ontology_uri": ONTOLOGY_URI_0_3_0,
            "capabilities": ["tool-use"],
        }
        # The Proof kept for Challenges carries the same, valid classification.
        proof = await gateway.construct.proofs.get(use)
        assert proof.atp_metadata.classification_record() == {"ontology": recorded}
        assert check_classification(proof.atp_metadata.classification_record())[0]
    # R, the Construct's own Task: unchanged, unclassified under ontology v0.2.1.
    assert ontology(exchange, construct_id, r) == {
        "ontology_version": "0.2.1",
        "ontology_uri": ONTOLOGY_URI_0_2_1,
        "capabilities": ["unclassified"],
    }


async def test_a_configured_classification_applies_to_r_and_its_uses(
    make_gateway, router, agent, exchange, clock
):
    from atp.construct import asgi

    gateway = await make_gateway(classification=TRIAGE)
    router.mount_asgi("construct.test", asgi(gateway.app))
    r, used = await run_task(gateway, agent, exchange, clock, uses=1)
    construct_id = gateway.construct.system_id
    assert ontology(exchange, construct_id, r)["capabilities"] == ["text-classification"]
    assert ontology(exchange, construct_id, used[0])["capabilities"] == ["text-classification"]


async def test_use_classification_applies_to_uses_only(
    make_gateway, router, agent, exchange, clock
):
    from atp.construct import asgi

    gateway = await make_gateway(use_classification=LOGS)
    router.mount_asgi("construct.test", asgi(gateway.app))
    r, used = await run_task(gateway, agent, exchange, clock, uses=1)
    construct_id = gateway.construct.system_id
    assert ontology(exchange, construct_id, r)["capabilities"] == ["unclassified"]
    assert ontology(exchange, construct_id, used[0]) == {
        "ontology_version": "0.2.1",
        "ontology_uri": ONTOLOGY_URI_0_2_1,
        "capabilities": ["log-analysis"],
    }


async def test_a_server_may_declare_a_more_specific_classification(
    make_gateway, router, agent, exchange, clock
):
    from atp.construct import asgi

    routes = [
        Route(
            CRM,
            HttpProxy("https://crm.test/contacts", "GET", secret="crm"),
            classification=LOGS,
        )
    ]
    gateway = await make_gateway(routes=routes)
    router.mount_asgi("construct.test", asgi(gateway.app))
    r, used = await run_task(gateway, agent, exchange, clock, uses=1)
    construct_id = gateway.construct.system_id
    assert ontology(exchange, construct_id, used[0])["capabilities"] == ["log-analysis"]
    assert ontology(exchange, construct_id, r)["capabilities"] == ["unclassified"]


def test_use_classification_order(gateway):
    construct = gateway.construct
    assert construct.use_classification() == TOOL_USE_CLASSIFICATION
    route = Route("/x", HttpProxy("https://x.test/", "GET"), classification=LOGS)
    assert construct.use_classification(route) == LOGS
    assert construct.use_classification(construct.routes[0]) == TOOL_USE_CLASSIFICATION


def test_routes_from_config_takes_a_classification():
    base = {"cmd": "/logs/search", "proxy": {"url": "https://logs.test/", "method": "GET"}}
    (plain,) = routes_from_config([base])
    assert plain.classification is None
    (listed,) = routes_from_config([{**base, "classification": ["log-analysis"]}])
    assert listed.classification == LOGS
    (tool,) = routes_from_config([{**base, "classification": ["tool-use"]}])
    assert tool.classification == TOOL_USE_CLASSIFICATION
    record = {
        "description": "Log search",
        "ontology": {"ontology_uri": ONTOLOGY_URI_0_3_0, "capabilities": ["log-analysis"]},
    }
    (given,) = routes_from_config([{**base, "classification": record}])
    assert given.classification is not None
    assert given.classification.description == "Log search"


@pytest.mark.parametrize(
    "classification",
    [
        ["code-review"],  # not an identifier of any accepted version
        {"ontology": {"ontology_uri": ONTOLOGY_URI_0_2_1, "capabilities": ["tool-use"]}},
        "tool-use",
    ],
)
def test_an_invalid_server_classification_is_refused(classification):
    base = {"cmd": "/logs/search", "proxy": {"url": "https://logs.test/", "method": "GET"}}
    with pytest.raises(ValueError, match="classification"):
        routes_from_config([{**base, "classification": classification}])


async def test_a_construct_without_a_url_does_not_register(make_gateway, exchange, monkeypatch):
    """Spec §4.5: ``Construct.start`` registers only with a url."""
    from atp.core.exceptions import ATPRegistrationError

    gateway = await make_gateway(name="first")
    before = dict(exchange.systems)
    with pytest.raises(ATPRegistrationError, match="must include url"):
        await gateway.construct.start("another")
    assert exchange.systems == before
