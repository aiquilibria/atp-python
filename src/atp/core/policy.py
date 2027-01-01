"""
UCAN 1.0 policy language — the ``pol`` of a delegation (spec v0.3 §7.6, §9.4 step 6)

A policy is a list of statements, implicitly joined by ``and``; a request is within
a delegation only if its ``args`` satisfy every statement, and within a chain only if
they satisfy every delegation's policy. Statements, as the UCAN Delegation
specification defines them:

=========================  =================================================
``["==", sel, value]``     selected value deep-equals ``value``
``["!=", sel, value]``     selected value does not deep-equal ``value``
``["<", sel, n]`` …        ``<``, ``<=``, ``>``, ``>=``: numeric comparison
``["like", sel, glob]``    glob match on a string (``*`` wildcard, ``\\*`` literal)
``["and", [stmts]]``       every statement holds (empty: true)
``["or", [stmts]]``        some statement holds (empty: true)
``["not", stmt]``          negation
``["all", sel, stmt]``     ``stmt`` holds for every element of a list or map
``["any", sel, stmt]``     ``stmt`` holds for some element (empty: true)
=========================  =================================================

Selectors are the jq-like paths of the specification: ``.``, ``.name``,
``.["key"]``, ``.[]``, ``.[i]`` (negative from the end), ``.[a:b]``, and the
optional suffix ``?``. A missing map key selects ``null``; any other failure to
resolve makes the statement false (never an error), unless the failing segment is
optional, which yields ``null``. Integers and floats compare by value; a comparison
with a non-number is false.

The specification also calls ``!=`` equivalent to ``["not", ["==", …]]``; the two
readings differ only when the selector cannot be resolved, and this implementation
follows the validation rule (the statement is false), which fails closed.

**Partial evaluation.** A listing of an MCP server's tools (spec v0.3 §7.5, capability
listings) knows each tool's name but not the arguments of a future call.
``evaluate_name(policy, name)`` evaluates a policy against the MCP binding's ``args``
(``{"name": …, "arguments": …}``) with only ``.name`` known, in three-valued (Kleene)
logic: a statement whose selector is ``.name`` (``.["name"]``, ``.name?``) is true or
false for ``name``; a statement on any other selector is unknown (``None``); ``and``
is false if some statement is false, else unknown if some is unknown; ``or`` is true if
some statement is true, else unknown if some is unknown (empty: true); ``not`` keeps
unknown. A tool is listed unless some policy is definitely false for its name.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from atp.core.exceptions import ATPError


class PolicyError(ATPError, ValueError):
    """A policy or selector is not well formed."""


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FAIL = object()


@dataclass(frozen=True)
class _Segment:
    kind: str  # "key", "values", "index", "slice"
    key: str | None = None
    index: int | None = None
    start: int | None = None
    stop: int | None = None
    optional: bool = False


def _quoted(text: str, i: int) -> tuple[str, int]:
    """Parse a JSON-style quoted string starting after the opening quote."""
    escapes = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r"}
    escapes["t"] = "\t"
    out: list[str] = []
    while i < len(text):
        c = text[i]
        if c == '"':
            return "".join(out), i + 1
        if c == "\\":
            i += 1
            e = text[i] if i < len(text) else ""
            if e == "u":
                digits = text[i + 1 : i + 5]
                if len(digits) != 4 or not all(d in "0123456789abcdefABCDEF" for d in digits):
                    raise PolicyError("bad \\u escape in selector")
                out.append(chr(int(digits, 16)))
                i += 5
                continue
            if e not in escapes:
                raise PolicyError("bad escape in selector")
            out.append(escapes[e])
            i += 1
            continue
        out.append(c)
        i += 1
    raise PolicyError("unterminated string in selector")


def _integer(text: str, i: int) -> tuple[int | None, int]:
    m = re.compile(r"-?[0-9]+").match(text, i)
    if not m:
        return None, i
    return int(m.group()), m.end()


def _bracket(text: str, i: int) -> tuple[_Segment, int]:
    """Parse the inside of ``[...]`` starting just after ``[``."""
    c = text[i] if i < len(text) else ""
    if c == "]":
        return _Segment("values"), i + 1
    if c == '"':
        key, i = _quoted(text, i + 1)
        if text[i : i + 1] != "]":
            raise PolicyError("expected ] in selector")
        return _Segment("key", key=key), i + 1
    if c == "-" or c == ":" or c.isdigit():
        first, i = _integer(text, i)
        if text[i : i + 1] == ":":
            second, i = _integer(text, i + 1)
            segment = _Segment("slice", start=first, stop=second)
        elif first is None:
            raise PolicyError("bad index in selector")
        else:
            segment = _Segment("index", index=first)
        if text[i : i + 1] != "]":
            raise PolicyError("expected ] in selector")
        return segment, i + 1
    raise PolicyError(f"unexpected character in selector at {i}")


def parse_selector(text: str) -> tuple[_Segment, ...]:
    """Parse a selector; ``.`` is the identity (no segments)."""
    if not isinstance(text, str) or not text.startswith("."):
        raise PolicyError(f"a selector begins with '.': {text!r}")
    segments: list[_Segment] = []
    dot_pending = True
    i = 1
    while i < len(text):
        c = text[i]
        if c == ".":
            if dot_pending:
                raise PolicyError(f"'..' in selector {text!r}")
            dot_pending = True
            i += 1
        elif c == "[":
            segment, i = _bracket(text, i + 1)
            segments.append(segment)
            dot_pending = False
        elif c == "?":
            if dot_pending or not segments:
                raise PolicyError(f"dangling '?' in selector {text!r}")
            last = segments[-1]
            segments[-1] = _Segment(
                last.kind, last.key, last.index, last.start, last.stop, optional=True
            )
            i += 1
        else:
            m = _IDENT.match(text, i)
            if not m or not dot_pending:
                raise PolicyError(f"unexpected character in selector {text!r} at {i}")
            segments.append(_Segment("key", key=m.group()))
            dot_pending = False
            i = m.end()
    if dot_pending and segments:
        raise PolicyError(f"trailing '.' in selector {text!r}")
    return tuple(segments)


def _index(length: int, i: int) -> int | None:
    j = length + i if i < 0 else i
    return j if 0 <= j < length else None


def _bounds(length: int, start: int | None, stop: int | None) -> tuple[int, int]:
    def clamp(i: int) -> int:
        return max(length + i, 0) if i < 0 else min(i, length)

    s = 0 if start is None else clamp(start)
    e = length if stop is None else clamp(stop)
    return s, max(e, s)


def _step(value: Any, segment: _Segment) -> Any:
    kind = segment.kind
    if kind == "key":
        return value.get(segment.key) if isinstance(value, dict) else _FAIL
    if kind == "values":
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            return list(value.values())
        return _FAIL
    if isinstance(value, (bytes, list)):
        if kind == "index":
            j = _index(len(value), segment.index or 0)
            return _FAIL if j is None else value[j]
        s, e = _bounds(len(value), segment.start, segment.stop)
        return value[s:e]
    return _FAIL


def resolve(selector: str | tuple[_Segment, ...], value: Any) -> Any:
    """Resolve a selector against ``value``; returns ``FAIL`` when it cannot be resolved."""
    segments = parse_selector(selector) if isinstance(selector, str) else selector
    current = value
    for segment in segments:
        nxt = _step(current, segment)
        if nxt is _FAIL:
            return None if segment.optional else _FAIL
        current = nxt
    return current


FAIL = _FAIL


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


def _is_number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def equal(a: Any, b: Any) -> bool:
    """Deep equality of IPLD values, in which ``1``, ``1.0``, and ``1.00`` are equal."""
    if _is_number(a) and _is_number(b):
        return bool(a == b)
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, dict)) or isinstance(b, (list, dict)):
        return False
    return type(a) is type(b) and bool(a == b)


def glob_match(pattern: str, text: str) -> bool:
    """Whole-string glob: ``*`` matches any run of characters, ``\\*`` is a literal ``*``."""
    tokens: list[str | None] = []  # None is the wildcard
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and pattern[i + 1 : i + 2] == "*":
            tokens.append("*")
            i += 2
            continue
        if c == "*":
            if not tokens or tokens[-1] is not None:
                tokens.append(None)
        else:
            tokens.append(c)
        i += 1
    s = t = 0
    star: tuple[int, int] | None = None
    while s < len(text):
        if t < len(tokens) and tokens[t] is None:
            star = (t, s)
            t += 1
        elif t < len(tokens) and tokens[t] == text[s]:
            s += 1
            t += 1
        elif star is not None:
            t, s = star[0] + 1, star[1] + 1
            star = (star[0], star[1] + 1)
        else:
            return False
    while t < len(tokens) and tokens[t] is None:
        t += 1
    return t == len(tokens)


# ---------------------------------------------------------------------------
# Statements
# ---------------------------------------------------------------------------

_COMPARE: dict[str, Callable[[Any, Any], bool]] = {
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
}


def validate_statement(statement: Any) -> None:
    """Raise ``PolicyError`` unless ``statement`` is a well-formed statement."""
    if not isinstance(statement, list) or not statement or not isinstance(statement[0], str):
        raise PolicyError(f"a statement is [operator, …]: {statement!r}")
    op = statement[0]
    if op in ("==", "!="):
        if len(statement) != 3:
            raise PolicyError(f"{op} takes a selector and a value")
        parse_selector(statement[1])
    elif op in _COMPARE:
        if len(statement) != 3 or not _is_number(statement[2]):
            raise PolicyError(f"{op} takes a selector and a number")
        parse_selector(statement[1])
    elif op == "like":
        if len(statement) != 3 or not isinstance(statement[2], str):
            raise PolicyError("like takes a selector and a pattern")
        parse_selector(statement[1])
    elif op in ("and", "or"):
        if len(statement) != 2 or not isinstance(statement[1], list):
            raise PolicyError(f"{op} takes a list of statements")
        for inner in statement[1]:
            validate_statement(inner)
    elif op == "not":
        if len(statement) != 2:
            raise PolicyError("not takes a statement")
        validate_statement(statement[1])
    elif op in ("all", "any"):
        if len(statement) != 3:
            raise PolicyError(f"{op} takes a selector and a statement")
        parse_selector(statement[1])
        validate_statement(statement[2])
    else:
        raise PolicyError(f"unknown policy operator {op!r}")


def validate_policy(policy: Any) -> None:
    """Raise ``PolicyError`` unless ``policy`` is a list of well-formed statements."""
    if not isinstance(policy, list):
        raise PolicyError("a policy is a list of statements")
    for statement in policy:
        validate_statement(statement)


def holds(statement: list[Any], args: Any) -> bool:
    """Whether a (well-formed) statement holds for ``args``."""
    op = statement[0]
    if op in ("==", "!="):
        found = resolve(statement[1], args)
        if found is _FAIL:
            return False  # a selector that cannot be resolved makes its statement false
        same = equal(found, statement[2])
        return same if op == "==" else not same
    if op in _COMPARE:
        found = resolve(statement[1], args)
        return _is_number(found) and _COMPARE[op](found, statement[2])
    if op == "like":
        found = resolve(statement[1], args)
        return isinstance(found, str) and glob_match(statement[2], found)
    if op == "and":
        return all(holds(s, args) for s in statement[1])
    if op == "or":
        return not statement[1] or any(holds(s, args) for s in statement[1])
    if op == "not":
        return not holds(statement[1], args)
    if op in ("all", "any"):
        found = resolve(statement[1], args)
        if isinstance(found, dict):
            items = list(found.values())
        elif isinstance(found, list):
            items = found
        else:
            return False
        if op == "all":
            return all(holds(statement[2], item) for item in items)
        return not items or any(holds(statement[2], item) for item in items)
    raise PolicyError(f"unknown policy operator {op!r}")


def _names_only(selector: str) -> bool:
    """Whether ``selector`` selects exactly ``.name`` of the args."""
    segments = parse_selector(selector)
    return len(segments) == 1 and segments[0].kind == "key" and segments[0].key == "name"


def holds_for_name(statement: list[Any], name: str) -> bool | None:
    """
    Whether a (well-formed) statement holds for the MCP binding's ``args`` with only
    ``.name`` known: ``True``, ``False``, or ``None`` (unknown); see the module docstring.
    """
    op = statement[0]
    if op in ("and", "or"):
        values = [holds_for_name(s, name) for s in statement[1]]
        if op == "and":
            if False in values:
                return False
            return None if None in values else True
        if not values or True in values:
            return True
        return None if None in values else False
    if op == "not":
        value = holds_for_name(statement[1], name)
        return None if value is None else not value
    if not _names_only(statement[1]):
        return None  # a statement on anything but .name: the arguments are not known
    return holds(statement, {"name": name})


def evaluate_name(policy: list[Any], name: str) -> bool | None:
    """
    A policy (raises if malformed) against the MCP binding's ``args`` with only
    ``.name`` known: ``False`` when some statement is false for ``name``, else
    ``None`` when some is unknown, else ``True`` (three-valued ``and``).
    """
    validate_policy(policy)
    return holds_for_name(["and", list(policy)], name)


def evaluate(policy: list[Any], args: Any) -> bool:
    """Whether ``args`` satisfy every statement of ``policy`` (raises if malformed)."""
    validate_policy(policy)
    return all(holds(s, args) for s in policy)


__all__ = [
    "FAIL",
    "PolicyError",
    "equal",
    "evaluate",
    "evaluate_name",
    "glob_match",
    "holds",
    "holds_for_name",
    "parse_selector",
    "resolve",
    "validate_policy",
    "validate_statement",
]
