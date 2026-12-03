"""
Strict DAG-CBOR and content identifiers — the encoding UCAN 1.0 signs (spec v0.3 §7.5)

UCAN envelopes are DAG-CBOR (https://ipld.io/specs/codecs/dag-cbor/spec/) and are
named by CIDv1 content identifiers (dag-cbor codec, sha2-256 multihash, base58btc
text, ``zdpu…``). This module implements exactly that subset, strictly in both
directions:

* Emitted: definite lengths; integers and lengths in their shortest form; floats as
  64-bit (NaN and infinities refused); map keys are strings sorted by encoded length,
  then bytewise; links as tag 42 over the CID bytes with a ``0x00`` prefix.
* Rejected on decode, besides the inverse of each rule above: indefinite lengths,
  non-minimal heads, duplicate, unsorted, or non-string map keys, tags other than
  42, simple values other than ``false``/``true``/``null``, invalid UTF-8, and
  trailing bytes.

Decoding then re-encoding a value reproduces its bytes, so a signature checked over
decoded data covers exactly the bytes received.

Python values: ``None``, ``bool``, ``int``, ``float``, ``str``, ``bytes``, ``list``,
``dict`` (string keys), and ``CID``.
"""

import base64
import hashlib
import math
import struct
from typing import Any

import base58

from atp.core.exceptions import ATPError

DAG_CBOR = 0x71
SHA2_256 = 0x12
CID_TAG = 42
MAX_DEPTH = 128

_INT_MIN = -(2**64)
_INT_MAX = 2**64 - 1


class DagCborError(ATPError, ValueError):
    """Data is not strict DAG-CBOR, or a value cannot be encoded as DAG-CBOR."""


# ---------------------------------------------------------------------------
# Varints (unsigned LEB128, as multiformats use them)
# ---------------------------------------------------------------------------


def encode_varint(value: int) -> bytes:
    """Unsigned LEB128."""
    if value < 0:
        raise DagCborError("varints are unsigned")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a minimally encoded unsigned LEB128 at ``offset``; return (value, next offset)."""
    value = shift = 0
    for i in range(offset, min(len(data), offset + 9)):
        byte = data[i]
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte == 0 and i > offset:
                raise DagCborError("non-minimal varint")
            return value, i + 1
    raise DagCborError("truncated or oversized varint")


# ---------------------------------------------------------------------------
# CIDs
# ---------------------------------------------------------------------------


class CID:
    """
    A CIDv1 content identifier.

    ``CID.of(data)`` names DAG-CBOR bytes as UCAN does (dag-cbor, sha2-256); its
    text form is base58btc (``z…``). Any CIDv1 is accepted on decode; base32
    (``b…``) text is accepted on parse.
    """

    __slots__ = ("raw", "codec", "hash_code", "digest")

    def __init__(self, raw: bytes):
        raw = bytes(raw)
        version, i = decode_varint(raw, 0)
        if version != 1:
            raise DagCborError("only CIDv1 is supported")
        codec, i = decode_varint(raw, i)
        hash_code, i = decode_varint(raw, i)
        length, i = decode_varint(raw, i)
        if len(raw) - i != length:
            raise DagCborError("CID multihash length mismatch")
        self.raw = raw
        self.codec = codec
        self.hash_code = hash_code
        self.digest = raw[i:]

    @classmethod
    def of(cls, data: bytes, codec: int = DAG_CBOR) -> "CID":
        """The CIDv1 (sha2-256) of ``data``."""
        digest = hashlib.sha256(data).digest()
        return cls(
            encode_varint(1)
            + encode_varint(codec)
            + encode_varint(SHA2_256)
            + encode_varint(len(digest))
            + digest
        )

    @classmethod
    def parse(cls, text: str) -> "CID":
        """Parse a multibase CID string: base58btc (``z…``) or base32 lower (``b…``)."""
        if not isinstance(text, str) or len(text) < 2:
            raise DagCborError(f"not a CID: {text!r}")
        prefix, body = text[0], text[1:]
        try:
            if prefix == "z":
                raw = base58.b58decode(body)
            elif prefix == "b" and body == body.lower():
                raw = base64.b32decode(body.upper() + "=" * (-len(body) % 8))
            else:
                raise DagCborError(f"unsupported multibase for CID: {text!r}")
        except ValueError as e:
            raise DagCborError(f"not a CID: {text!r}") from e
        return cls(raw)

    def __str__(self) -> str:
        return "z" + base58.b58encode(self.raw).decode("ascii")

    def __repr__(self) -> str:
        return f"CID({str(self)!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CID) and other.raw == self.raw

    def __hash__(self) -> int:
        return hash(self.raw)


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def _head(major: int, value: int, out: bytearray) -> None:
    if value < 24:
        out.append(major << 5 | value)
    elif value < 0x100:
        out += bytes((major << 5 | 24, value))
    elif value < 0x10000:
        out.append(major << 5 | 25)
        out += value.to_bytes(2, "big")
    elif value < 0x100000000:
        out.append(major << 5 | 26)
        out += value.to_bytes(4, "big")
    else:
        out.append(major << 5 | 27)
        out += value.to_bytes(8, "big")


def _key_order(key: bytes) -> tuple[int, bytes]:
    return (len(key), key)


def _encode(value: Any, out: bytearray, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise DagCborError("value nests too deeply")
    if value is None:
        out.append(0xF6)
    elif value is True:
        out.append(0xF5)
    elif value is False:
        out.append(0xF4)
    elif isinstance(value, int):
        if not _INT_MIN <= value <= _INT_MAX:
            raise DagCborError("integer out of the 64-bit range")
        if value >= 0:
            _head(0, value, out)
        else:
            _head(1, -1 - value, out)
    elif isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise DagCborError("NaN and infinities are not DAG-CBOR")
        out.append(0xFB)
        out += struct.pack(">d", value)
    elif isinstance(value, str):
        data = value.encode("utf-8")
        _head(3, len(data), out)
        out += data
    elif isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(value)
        _head(2, len(data), out)
        out += data
    elif isinstance(value, CID):
        _head(6, CID_TAG, out)
        data = b"\x00" + value.raw
        _head(2, len(data), out)
        out += data
    elif isinstance(value, (list, tuple)):
        _head(4, len(value), out)
        for item in value:
            _encode(item, out, depth + 1)
    elif isinstance(value, dict):
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise DagCborError("map keys must be strings")
            items.append((key.encode("utf-8"), item))
        items.sort(key=lambda kv: _key_order(kv[0]))
        _head(5, len(items), out)
        for key_bytes, item in items:
            _head(3, len(key_bytes), out)
            out += key_bytes
            _encode(item, out, depth + 1)
    else:
        raise DagCborError(f"cannot encode {type(value).__name__} as DAG-CBOR")


def encode(value: Any) -> bytes:
    """Encode ``value`` as canonical DAG-CBOR."""
    out = bytearray()
    _encode(value, out, 0)
    return bytes(out)


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise DagCborError("truncated DAG-CBOR")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def head(self) -> tuple[int, int, int]:
        initial = self.take(1)[0]
        major, info = initial >> 5, initial & 0x1F
        if info < 24:
            return major, info, info
        if info in (24, 25, 26, 27):
            size = 1 << (info - 24)
            value = int.from_bytes(self.take(size), "big")
            minimum = (24, 0x100, 0x10000, 0x100000000)[info - 24]
            if major != 7 and value < minimum:
                raise DagCborError("non-minimal integer or length")
            return major, info, value
        if info == 31:
            raise DagCborError("indefinite lengths are not DAG-CBOR")
        raise DagCborError("reserved additional information")


def _decode(reader: _Reader, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise DagCborError("data nests too deeply")
    major, info, value = reader.head()
    if major == 0:
        return value
    if major == 1:
        return -1 - value
    if major == 2:
        return reader.take(value)
    if major == 3:
        try:
            return reader.take(value).decode("utf-8")
        except UnicodeDecodeError:
            raise DagCborError("invalid UTF-8") from None
    if major == 4:
        return [_decode(reader, depth + 1) for _ in range(value)]
    if major == 5:
        result: dict[str, Any] = {}
        previous: tuple[int, bytes] | None = None
        for _ in range(value):
            key_major, _, key_len = reader.head()
            if key_major != 3:
                raise DagCborError("map keys must be strings")
            key_bytes = reader.take(key_len)
            order = _key_order(key_bytes)
            if previous is not None and order <= previous:
                raise DagCborError("map keys duplicated or out of canonical order")
            previous = order
            try:
                key = key_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raise DagCborError("invalid UTF-8") from None
            result[key] = _decode(reader, depth + 1)
        return result
    if major == 6:
        if value != CID_TAG:
            raise DagCborError(f"tag {value} is not DAG-CBOR")
        inner_major, _, length = reader.head()
        if inner_major != 2:
            raise DagCborError("a link is tag 42 over bytes")
        raw = reader.take(length)
        if not raw or raw[0] != 0:
            raise DagCborError("a link's bytes start with 0x00")
        return CID(raw[1:])
    # major 7
    if info == 20:
        return False
    if info == 21:
        return True
    if info == 22:
        return None
    if info == 27:
        number = struct.unpack(">d", value.to_bytes(8, "big"))[0]
        if math.isnan(number) or math.isinf(number):
            raise DagCborError("NaN and infinities are not DAG-CBOR")
        return number
    if info in (25, 26):
        raise DagCborError("floats are 64-bit in DAG-CBOR")
    raise DagCborError("simple values other than false, true, null are not DAG-CBOR")


def decode(data: bytes) -> Any:
    """Decode strict DAG-CBOR; the whole input must be one value."""
    reader = _Reader(bytes(data))
    value = _decode(reader, 0)
    if reader.pos != len(reader.data):
        raise DagCborError("trailing bytes after DAG-CBOR value")
    return value


__all__ = [
    "CID",
    "DAG_CBOR",
    "DagCborError",
    "SHA2_256",
    "decode",
    "decode_varint",
    "encode",
    "encode_varint",
]
