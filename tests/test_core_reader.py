import threading

import pytest

from nt_types.core.errors import ParseError
from nt_types.core.reader import ByteReader, SourceReader, as_bytes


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


def test_as_bytes_checks_the_size_before_copying():
    with pytest.raises(ParseError, match="hard cap"):
        as_bytes(memoryview(bytearray(10)), limit=5)
    with pytest.raises(ParseError, match="hard cap"):
        as_bytes(bytearray(10), limit=5)
    with pytest.raises(ParseError, match="0x8 bytes"):  # the size in bytes, not in elements
        as_bytes(memoryview(bytes(8)).cast("I"), limit=4)
    assert as_bytes(memoryview(bytes(8)).cast("I"), limit=8) == bytes(8)


def test_a_page_that_comes_back_shorter_does_not_hang_the_reader(monkeypatch):
    """A live source may return less on a second read of an evicted page; the read must fail, not loop."""
    monkeypatch.setattr(SourceReader, "MAX_CACHED_PAGES", 1)
    page = SourceReader.PAGE
    calls = {}

    def read(offset, length):
        calls[offset] = calls.get(offset, 0) + 1
        return bytes(length) if calls[offset] == 1 else b""

    reader = SourceReader(read, 2 * page)
    outcome = []

    def straddle():
        try:
            outcome.append(reader.u32(page - 2))  # loading page 1 evicts page 0, which then reads back empty
        except Exception as exc:  # noqa: BLE001 - the test inspects what was raised
            outcome.append(exc)

    worker = threading.Thread(target=straddle, daemon=True)
    worker.start()
    worker.join(30)
    assert not worker.is_alive(), "the read loops forever"
    assert len(outcome) == 1 and isinstance(outcome[0], ParseError), outcome
    assert "became unreadable while they were read" in str(outcome[0])
