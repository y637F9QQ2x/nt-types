import pytest

from nt_types.core.errors import ParseError
from nt_types.core.reader import ByteReader, as_bytes


def test_reads():
    reader = ByteReader(bytes(range(16)))
    assert reader.u8(1) == 1
    assert reader.u16(0) == 0x0100
    assert reader.u32(0) == 0x03020100
    assert reader.i32(12) == 0x0F0E0D0C
    assert ByteReader(b"\xff\xff\xff\xff").i32(0) == -1
    assert reader.u64(8) == 0x0F0E0D0C0B0A0908
    assert reader.uint(2, 2) == 0x0302 and reader.uint(0, 8) == reader.u64(0) and reader.uint(15, 1) == 15
    assert reader.bytes_at(14, 2) == b"\x0e\x0f"
    assert reader.has(0, 16) and not reader.has(1, 16) and not reader.has(-1, 1) and not reader.has(0, -1)


@pytest.mark.parametrize("call", [
    lambda r: r.u8(4), lambda r: r.u16(3), lambda r: r.u32(1), lambda r: r.i32(-1), lambda r: r.u64(0),
    lambda r: r.bytes_at(0, 5), lambda r: r.bytes_at(2, -1), lambda r: r.uint(3, 2), lambda r: r.require(5, 0),
])
def test_out_of_bounds_reads_raise_parse_error(call):
    with pytest.raises(ParseError, match="outside"):
        call(ByteReader(b"\x00\x01\x02\x03"))


def test_uint_size_validation():
    with pytest.raises(ValueError):
        ByteReader(b"\x00" * 8).uint(0, 3)


def test_cstring():
    reader = ByteReader(b"abc\x00def\x00ghij")
    assert reader.cstring(0, 16) == b"abc" and reader.cstring(4, 3) == b"def" and reader.cstring(3, 0) == b""
    with pytest.raises(ParseError, match="unterminated"):
        reader.cstring(8, 16)
    with pytest.raises(ParseError, match="longer than"):
        reader.cstring(4, 2)
    for offset in (-1, 13, 99):
        with pytest.raises(ParseError, match="outside"):
            reader.cstring(offset, 4)


def test_as_bytes():
    assert as_bytes(bytearray(b"ab"), limit=2) == b"ab" and as_bytes(memoryview(b"ab"), limit=2) == b"ab"
    data = b"xyz"
    assert as_bytes(data, limit=3) is data
    with pytest.raises(ParseError, match="hard cap"):
        as_bytes(b"abc", limit=2, what="blob")
    with pytest.raises(TypeError, match="bytes-like"):
        as_bytes("abc", limit=10)
