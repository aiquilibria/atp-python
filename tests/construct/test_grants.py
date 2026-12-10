"""The grants file of a Construct: its format and its validation."""

import json

import pytest

from atp.construct import AgentTarget, HttpProxy, Link, McpProxy, TokenAccess
from atp.construct.grants import GrantsError, load_grants, parse_grants, skeleton


def _one(**entry):
    return {"capabilities": [entry]}


def test_skeleton_is_valid_and_builds_routes() -> None:
    grants = parse_grants(skeleton())
    routes = grants.routes()
    assert [r.cmd for r in routes] == ["/contacts", "/kb"]
    assert isinstance(routes[0].forward, HttpProxy) and routes[0].forward.secret == "crm"
    assert isinstance(routes[1].forward, Link)
    assert grants.secrets() == ["crm"]
    assert grants.grants()[0].pol == [["==", ".region", "EU"]]
    assert grants.grants()[0].max_depth == 1


def test_all_three_ways_of_serving() -> None:
    grants = parse_grants(
        {
            "version": 1,
            "capabilities": [
                {"cmd": "/a", "proxy": {"url": "https://a.example/x"}},
                {"cmd": "/b", "mcp": {"url": "https://b.example/mcp", "tool": "t", "secret": "b"}},
                {
                    "cmd": "/c",
                    "description": "linked",
                    "link": {
                        "url": "https://c.example/",
                        "did": "did:web:exchange.test:systems:c1",
                        "transport": "mcp",
                        "tool": "search",
                    },
                },
            ],
        }
    )
    a, b, c = grants.routes()
    assert isinstance(a.forward, HttpProxy) and a.forward.method == "POST"
    assert isinstance(b.forward, McpProxy) and b.forward.tool == "t"
    assert isinstance(c.forward, Link) and c.forward.transport == "mcp"
    assert c.description == "linked"
    # The entries are what routes_from_config (and ATP_ROUTES on AWS) take.
    assert grants.route_entries()[0] == {"cmd": "/a", "proxy": {"url": "https://a.example/x"}}


def test_toml(tmp_path) -> None:
    path = tmp_path / "grants.toml"
    path.write_text(
        'version = 1\n[[capabilities]]\ncmd = "/x/y"\nmax_depth = 0\n'
        '[capabilities.proxy]\nurl = "http://127.0.0.1:9/x"\nmethod = "get"\n'
    )
    grants = load_grants(path)
    assert grants.grants()[0].max_depth == 0


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "an object"),
        ({"capabilities": {}}, "is a list"),
        ({"version": 2, "capabilities": []}, "version"),
        ({"extra": 1}, "unknown member extra"),
        (_one(cmd="/A", proxy={"url": "https://a.example"}), "lowercase command"),
        (_one(cmd="/", proxy={"url": "https://a.example"}), "names every server"),
        (_one(cmd="/a"), "exactly one of proxy, mcp, link"),
        (
            _one(cmd="/a", proxy={"url": "https://a.example"}, link={"url": "x", "did": "y"}),
            "exactly one",
        ),
        (_one(cmd="/a", proxy={"url": "ftp://a.example"}), "http(s) URL"),
        (_one(cmd="/a", proxy={"url": "https://a.example", "verb": "GET"}), "unknown member"),
        (_one(cmd="/a", proxy={"url": "https://a.example", "method": "TRACE"}), "method"),
        (_one(cmd="/a", proxy={"url": "https://a.example", "secret": "a/b"}), "secret"),
        (_one(cmd="/a", proxy={"url": "https://a.example", "timeout": 0}), "timeout"),
        (_one(cmd="/a", mcp={"url": "https://a.example", "tool": ""}), "a tool name"),
        (_one(cmd="/a", link={"url": "https://a.example", "did": "did:key:z"}), "did:web"),
        (
            _one(
                cmd="/a",
                link={"url": "https://a.example", "did": "did:web:x", "transport": "grpc"},
            ),
            "transport",
        ),
        (_one(cmd="/a", proxy={"url": "https://a.example"}, pol=[["~", ".x", 1]]), "pol"),
        (_one(cmd="/a", proxy={"url": "https://a.example"}, max_depth=-1), "max_depth"),
        (_one(cmd="/a", proxy={"url": "https://a.example"}, max_depth=True), "max_depth"),
        (_one(cmd="/a", proxy={"url": "https://a.example"}, grant="x"), "unknown member grant"),
        (
            {
                "capabilities": [
                    {"cmd": "/a", "proxy": {"url": "https://a.example"}},
                    {"cmd": "/a", "proxy": {"url": "https://b.example"}},
                ]
            },
            "listed twice",
        ),
    ],
)
def test_invalid(data, message) -> None:
    with pytest.raises(GrantsError, match=message.replace("(", r"\(").replace(")", r"\)")):
        parse_grants(data)


def test_load_names_the_file(tmp_path) -> None:
    path = tmp_path / "grants.json"
    path.write_text(json.dumps(_one(cmd="/a")))
    with pytest.raises(GrantsError, match="grants.json"):
        load_grants(path)
    path.write_text("{not json")
    with pytest.raises(GrantsError, match="grants.json"):
        load_grants(path)
    with pytest.raises(GrantsError, match="missing.json"):
        load_grants(tmp_path / "missing.json")


# ---------------------------------------------------------------------------
# Agents: an ATP agent by its DID, or token access for an agent that is not
# ATP-compliant (never both)
# ---------------------------------------------------------------------------


def _agents(*agents):
    return {"capabilities": [], "agents": list(agents)}


def test_agent_entries() -> None:
    grants = parse_grants(
        _agents(
            {"did": "did:web:x.example:systems:planner", "url": "https://planner.example/"},
            {"token": {"label": "Support bot"}},
            {
                "token": {"label": "Chat client", "lenient": True},
                "url": "https://chat.example/run",
                "transport": "a2a",
            },
        )
    )
    planner, bot, chat = grants.agents
    assert planner.did == "did:web:x.example:systems:planner" and planner.token is None
    assert bot.did is None and bot.token == TokenAccess("Support bot", False)
    assert chat.token == TokenAccess("Chat client", True) and chat.transport == "a2a"
    assert grants.lenient_agents() == [chat]
    assert parse_grants({"capabilities": []}).agents == ()


@pytest.mark.parametrize(
    ("agent", "message"),
    [
        ({"did": "did:web:x", "token": {"label": "x"}}, "exactly one of did"),
        ({}, "exactly one of did"),
        ({"did": "did:key:z"}, "did:web"),
        ({"token": "abc"}, "an object"),
        ({"token": {"label": ""}}, "label"),
        ({"token": {"label": "x" * 129}}, "label"),
        ({"token": {"label": "x", "lenient": "yes"}}, "lenient"),
        ({"token": {"label": "x", "secret": "y"}}, "unknown member secret"),
        ({"token": {"label": "x"}, "url": "ftp://x"}, "http(s) URL"),
        ({"token": {"label": "x"}, "transport": "mcp"}, "transport"),
        ({"token": {"label": "x"}, "name": "x"}, "unknown member name"),
        ("agent", "an object"),
    ],
)
def test_invalid_agents(agent, message) -> None:
    with pytest.raises(GrantsError, match=message.replace("(", r"\(").replace(")", r"\)")):
        parse_grants(_agents(agent))


def test_agents_listed_twice_and_not_a_list() -> None:
    with pytest.raises(GrantsError, match="listed twice"):
        parse_grants(_agents({"token": {"label": "bot"}}, {"token": {"label": "bot"}}))
    with pytest.raises(GrantsError, match="listed twice"):
        parse_grants(_agents({"did": "did:web:a"}, {"did": "did:web:a"}))
    with pytest.raises(GrantsError, match="'agents' is a list"):
        parse_grants({"capabilities": [], "agents": {}})


def test_an_agent_target_never_has_both_a_did_and_a_token() -> None:
    with pytest.raises(ValueError, match="never issued a token"):
        AgentTarget(did="did:web:a", token=TokenAccess("a"))
    with pytest.raises(ValueError, match="identified by its DID, or given token access"):
        AgentTarget(url="https://a.example/")
    with pytest.raises(ValueError, match="label"):
        TokenAccess(" ")


def test_proxy_name_names_the_single_tool() -> None:
    grants = parse_grants(
        _one(cmd="/crm/contacts", proxy={"url": "https://a.example", "name": "readContacts"})
    )
    [route] = grants.routes()
    assert route.single_tool == "readContacts"
    [route] = parse_grants(_one(cmd="/crm/contacts", proxy={"url": "https://a.example"})).routes()
    assert route.single_tool == "contacts"
    with pytest.raises(GrantsError, match="operationId"):
        parse_grants(_one(cmd="/a", proxy={"openapi": "https://a.example/o.json", "name": "x"}))
    with pytest.raises(GrantsError, match="a tool name"):
        parse_grants(_one(cmd="/a", proxy={"url": "https://a.example", "name": ""}))
