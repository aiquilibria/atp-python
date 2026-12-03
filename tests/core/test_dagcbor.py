"""Strict DAG-CBOR and CIDs (the encoding UCAN 1.0 signs; spec v0.3 §7.5)."""

import pytest

from atp.core.dagcbor import CID, DagCborError, decode, encode

# The UCAN working group's delegation fixture (rs-ucan, via pq-ucan tests/interop.rs):
# an rc.1 powerline delegation signed with Ed25519 by the JavaScript implementation.
WG_FIXTURE = bytes.fromhex(
    "825840d2b89cb798709e25e7879e18edbd2ffd910335294f741c74aeca160d80b6625bfe5330ebd34b3ba233"
    "ec7ef370ae87ea288b4af75d5918982065291e4080770ea26168483401ed01ed011371737563616e2f646c67"
    "40312e302e302d72632e31a96361756478386469643a6b65793a7a364d6b66464a4278534246676f41715451"
    "4c533762546650384d67794479707661356936434c35504a4e38524a5a7263636d64612f63657870f6636973"
    "7378386469643a6b65793a7a364d6b72417371314d3774456650765735645232554643775a537a524d4e5859"
    "6554573874475a534b76556d39455a636e62661a6924f1a763706f6c8063737562f6646d657461a0656e6f6e"
    "63654c5640c579a6fee7ca7c48ca56"
)
WG_FIXTURE_CID = "zdpuArQp5MJCq5msG542vnzaNHnx2AUyb8U7FqqRGBhV1dGX9"


def test_working_group_fixture_round_trips_and_names():
    value = decode(WG_FIXTURE)
    payload = value[1]["ucan/dlg@1.0.0-rc.1"]
    assert list(payload) == ["aud", "cmd", "exp", "iss", "nbf", "pol", "sub", "meta", "nonce"]
    assert payload["nonce"].hex() == "5640c579a6fee7ca7c48ca56"
    assert encode(value) == WG_FIXTURE
    assert str(CID.of(WG_FIXTURE)) == WG_FIXTURE_CID


@pytest.mark.parametrize(
    "value,hex_",
    [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65536, "1a00010000"),
        (2**32, "1b0000000100000000"),
        (-1, "20"),
        (-25, "3818"),
        (1.0, "fb3ff0000000000000"),
        (None, "f6"),
        (True, "f5"),
        (False, "f4"),
        ("a", "6161"),
        (b"\x01", "4101"),
        ([], "80"),
        ({"b": 1, "aa": 2, "a": 3}, "a3616103616201626161" + "02"),
    ],
)
def test_canonical_encoding(value, hex_):
    assert encode(value).hex() == hex_
    assert decode(bytes.fromhex(hex_)) == value


@pytest.mark.parametrize(
    "hex_,reason",
    [
        ("1817", "non-minimal integer"),
        ("5f4101ff", "indefinite length"),
        ("a2616201616101", "keys out of order"),
        ("a2616101616102", "duplicate keys"),
        ("a10101", "non-string key"),
        ("f93c00", "16-bit float"),
        ("fa3f800000", "32-bit float"),
        ("fb7ff8000000000000", "NaN"),
        ("c100", "tag other than 42"),
        ("f7", "undefined"),
        ("6261ff", "invalid UTF-8"),
        ("0000", "trailing bytes"),
        ("62", "truncated"),
        ("d82a4101", "link without 0x00 prefix"),
    ],
)
def test_strict_decoding_rejects(hex_, reason):
    with pytest.raises(DagCborError):
        decode(bytes.fromhex(hex_))


def test_unencodable_values():
    for value in (float("nan"), float("inf"), {1: "x"}, object(), 2**64):
        with pytest.raises(DagCborError):
            encode(value)


def test_cid_links_round_trip():
    cid = CID.of(b"hello")
    assert str(cid).startswith("zdpu")
    assert CID.parse(str(cid)) == cid
    data = encode({"prf": [cid]})
    assert data.hex().startswith("a163707266" + "81d82a5825" + "00")
    assert decode(data) == {"prf": [cid]}
    # Base32 text is accepted on parse.
    import base64

    b32 = "b" + base64.b32encode(cid.raw).decode().lower().rstrip("=")
    assert CID.parse(b32) == cid
    with pytest.raises(DagCborError):
        CID.parse("Qmnope")
