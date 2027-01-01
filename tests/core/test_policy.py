"""UCAN 1.0 policy language: selectors, operators, and the specification's examples."""

import pytest

from atp.core.policy import (
    FAIL,
    PolicyError,
    evaluate,
    evaluate_name,
    glob_match,
    holds_for_name,
    resolve,
    validate_policy,
)

EMAIL = {
    "from": "alice@example.com",
    "to": ["bob@example.com", "carol@not.example.com", "dan@example.com"],
    "cc": ["fraud@example.com"],
    "title": "Meeting Confirmation",
    "body": "I'll see you on Tuesday",
}


@pytest.mark.parametrize(
    "selector,expected",
    [
        (".", EMAIL),
        (".title", "Meeting Confirmation"),
        (".cc", ["fraud@example.com"]),
        (".to[1]", "carol@not.example.com"),
        (".to[-1]", "dan@example.com"),
        (".to[99]?", None),
        (".to[99]", FAIL),
        ('.["title"]', "Meeting Confirmation"),
        (".to[0:2]", ["bob@example.com", "carol@not.example.com"]),
        (".to[1:]", ["carol@not.example.com", "dan@example.com"]),
        (".to[:-2]", ["bob@example.com"]),
        (".missing", None),
        (".missing.deeper", FAIL),
        (".missing.deeper?", None),
        (".title.x?", None),
        (".title[0]", FAIL),
        (".to[]", EMAIL["to"]),
        (".to???", EMAIL["to"]),
    ],
)
def test_selectors(selector, expected):
    assert (
        resolve(selector, EMAIL) == expected
        if expected is not FAIL
        else (resolve(selector, EMAIL) is FAIL)
    )


def test_selecting_into_bytes():
    assert resolve(".[3]", bytes.fromhex("d6a9c18cf8c4")) == 140
    assert resolve(".[1:3]", bytes.fromhex("d6a9c18cf8c4")) == bytes.fromhex("a9c1")


def test_map_values():
    assert resolve(".[]", {"a": 1, "b": 2}) == [1, 2]
    assert resolve(".[]", "text") is FAIL


@pytest.mark.parametrize("selector", ["", "foo", "..", ".a..b", ".a.", "?", ".[", '.["x', ".a b"])
def test_malformed_selectors(selector):
    with pytest.raises(PolicyError):
        validate_policy([["==", selector, 1]])


# The glob examples of the UCAN Delegation specification.
PATTERN = "Alice\\*, Bob*, Carol."


@pytest.mark.parametrize(
    "text",
    [
        "Alice*, Bob, Carol.",
        "Alice*, Bob, Dan, Erin, Carol.",
        "Alice*, Bob  , Carol.",
        "Alice*, Bob*, Carol.",
    ],
)
def test_glob_matches(text):
    assert glob_match(PATTERN, text)


@pytest.mark.parametrize(
    "text",
    [
        "Alice*, Bob, Carol",
        "Alice*, Bob*, Carol!",
        "Alice, Bob, Carol.",
        "Alice Cooper, Bob, Carol.",
        " Alice*, Bob, Carol. ",
    ],
)
def test_glob_rejects(text):
    assert not glob_match(PATTERN, text)


KATIE = {"name": "Katie", "age": 35, "nationalities": ["Canadian", "South African"]}


@pytest.mark.parametrize(
    "policy,expected",
    [
        ([["and", []]], True),
        ([["and", [["==", ".name", "Katie"], [">=", ".age", 21]]]], True),
        (
            [
                [
                    "and",
                    [
                        ["==", ".name", "Katie"],
                        [">=", ".age", 21],
                        ["==", ".nationalities", ["American"]],
                    ],
                ]
            ],
            False,
        ),
        ([["or", []]], True),
        ([["or", [["==", ".name", "Katie"], [">", ".age", 45]]]], True),
        (
            [
                [
                    "not",
                    [
                        "and",
                        [["==", ".name", "Katie"], ["==", ".nationalities", ["American"]]],
                    ],
                ]
            ],
            True,
        ),
        ([["==", ".age", 35.0]], True),
        ([["<", ".age", 35.5]], True),
        ([["<", ".name", 1]], False),
        ([["like", ".age", "*"]], False),
        ([["!=", ".name", "Bob"]], True),
        ([["all", ".name", ["==", ".", "x"]]], False),
        ([["==", ".missing", None]], True),
        ([["!=", ".missing", 1]], True),
        ([["!=", ".missing.deeper", 1]], False),
        ([["not", ["==", ".missing.deeper", 1]]], True),
        ([["any", ".nationalities[5:9]", ["==", ".", "x"]]], True),
    ],
)
def test_operators(policy, expected):
    assert evaluate(policy, KATIE) is expected


def test_quantifiers_from_the_specification():
    args = {"a": [{"b": 1}, {"b": 2}, {"z": [7, 8, 9]}]}
    assert evaluate([["all", ".a", [">", ".b", 0]]], args) is False
    assert evaluate([["any", ".a", ["==", ".b", 2]]], args) is True
    assert evaluate([["all", ".a", [">", ".b?", 0]]], {"a": {"x": {"b": 1}, "y": {"b": 5}}})


def test_validation_example_from_the_specification():
    policy = [["==", ".from", "alice@example.com"], ["any", ".to", ["like", ".", "*@example.com"]]]
    args = {"from": "alice@example.com", "to": ["bob@example.com", "carol@elsewhere.example.com"]}
    assert evaluate(policy, args)
    assert not evaluate(policy, {**args, "to": ["carol@elsewhere.example.com"]})


def test_numbers_and_booleans_are_distinct():
    assert not evaluate([["==", ".", 1]], True)
    assert not evaluate([[">", ".", 0]], True)
    assert evaluate([["==", ".", [1, {"a": 2.0}]]], [1.0, {"a": 2}])


@pytest.mark.parametrize(
    "policy",
    [
        "not a list",
        [["~=", ".a", 1]],
        [["==", ".a"]],
        [["<", ".a", "1"]],
        [["like", ".a", 1]],
        [["and", ["==", ".a", 1]]],
        [["and", "x"]],
        [["all", ".a"]],
        [[]],
    ],
)
def test_malformed_policies(policy):
    with pytest.raises(PolicyError):
        validate_policy(policy)


# ---------------------------------------------------------------------------
# Partial evaluation with only .name known (listings, spec v0.3 §7.5)
# ---------------------------------------------------------------------------

UNKNOWN = None


@pytest.mark.parametrize(
    ("statement", "name", "expected"),
    [
        (["==", ".name", "getContact"], "getContact", True),
        (["==", ".name", "getContact"], "getcontact", False),
        (["==", '.["name"]', "a.b"], "a.b", True),
        (["==", ".name?", "a"], "a", True),
        (["!=", ".name", "getContact"], "getContact", False),
        (["!=", ".name", "getContact"], "listContacts", True),
        (["like", ".name", "contacts.*"], "contacts.read", True),
        (["like", ".name", "contacts.*"], "deals.list", False),
        (["like", ".name", "*Contact"], "getContact", True),
        # Selectors other than .name are unknown.
        (["==", ".arguments.q", "x"], "a", UNKNOWN),
        (["like", ".arguments.q", "atp*"], "a", UNKNOWN),
        (["==", ".", {"name": "a"}], "a", UNKNOWN),
        (["==", ".name.first", "a"], "a", UNKNOWN),
        (["==", ".region", "EU"], "a", UNKNOWN),
        (["<", ".arguments.limit", 10], "a", UNKNOWN),
        (["any", ".arguments.tags", ["==", ".", "x"]], "a", UNKNOWN),
        (["all", ".", ["==", ".", "x"]], "a", UNKNOWN),
        # any/all on .name: a string is neither list nor map, as in a call.
        (["any", ".name", ["==", ".", "a"]], "a", False),
        (["all", ".name", ["==", ".", "a"]], "a", False),
        # not: Kleene negation.
        (["not", ["==", ".name", "a"]], "a", False),
        (["not", ["==", ".name", "a"]], "b", True),
        (["not", ["==", ".arguments.x", 1]], "a", UNKNOWN),
        # and: false if some is false, else unknown if some is unknown.
        (["and", [["==", ".name", "a"], ["==", ".arguments.x", 1]]], "a", UNKNOWN),
        (["and", [["==", ".name", "a"], ["==", ".arguments.x", 1]]], "b", False),
        (["and", [["==", ".name", "a"], ["like", ".name", "a*"]]], "a", True),
        (["and", []], "a", True),
        # or: true if some is true, else unknown if some is unknown; empty is true.
        (["or", [["==", ".name", "a"], ["==", ".arguments.x", 1]]], "a", True),
        (["or", [["==", ".name", "a"], ["==", ".arguments.x", 1]]], "b", UNKNOWN),
        (["or", [["==", ".name", "a"], ["==", ".name", "b"]]], "c", False),
        (["or", []], "a", True),
        (["not", ["or", [["==", ".name", "a"], ["==", ".arguments.x", 1]]]], "b", UNKNOWN),
        (["not", ["and", [["==", ".name", "a"], ["==", ".arguments.x", 1]]]], "b", True),
    ],
)
def test_holds_for_name(statement, name, expected):
    assert holds_for_name(statement, name) is expected


def test_evaluate_name_is_a_three_valued_and():
    assert evaluate_name([], "a") is True
    assert evaluate_name([["==", ".name", "a"]], "a") is True
    assert evaluate_name([["==", ".name", "a"], ["==", ".arguments.q", 1]], "a") is UNKNOWN
    assert evaluate_name([["==", ".name", "a"], ["==", ".arguments.q", 1]], "b") is False
    assert evaluate_name([["==", ".arguments.q", 1], ["==", ".name", "b"]], "a") is False
    with pytest.raises(PolicyError):
        evaluate_name([["~", ".name", "a"]], "a")


def test_partial_evaluation_agrees_with_evaluation_when_known():
    """Where the name decides, the three-valued result is the call's result."""
    policies = [
        [["==", ".name", "a"]],
        [["like", ".name", "contacts.*"], ["not", ["==", ".name", "contacts.delete"]]],
        [["or", [["==", ".name", "x"], ["like", ".name", "y*"]]]],
    ]
    for policy in policies:
        for name in ("a", "contacts.read", "contacts.delete", "x", "yz", "q"):
            known = evaluate_name(policy, name)
            assert known is not None
            assert known == evaluate(policy, {"name": name, "arguments": {}})
