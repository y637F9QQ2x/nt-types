"""Bounds-checked little-endian reads over an immutable byte buffer."""

from __future__ import annotations

from typing import Callable, Dict, Optional, Union

from .errors import ParseError

__all__ = ["BytesLike", "ByteReader", "SourceReader", "as_bytes"]

BytesLike = Union[bytes, bytearray, memoryview]


def as_bytes(data: BytesLike, *, limit: int, what: str = "input") -> bytes:
    """Return ``data`` as ``bytes``; raise :class:`ParseError` above ``limit`` bytes.

    ``TypeError`` is raised for objects that are not bytes-like: that is a
    programming error, not malformed input.
    """
    if isinstance(data, memoryview):
        size = data.nbytes
    elif isinstance(data, (bytes, bytearray)):
        size = len(data)
    else:
        raise TypeError(f"{what} must be bytes-like, not {type(data).__name__}")
    if size > limit:  # checked before any copy: an oversized input is never duplicated
        raise ParseError(f"{what} is {size:#x} bytes; the hard cap is {limit:#x}")
    return data if isinstance(data, bytes) else bytes(data)


class ByteReader:
    """Random-access reader whose every access is checked against the buffer end."""

    __slots__ = ("data", "size")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.size = len(data)

    def has(self, offset: int, length: int) -> bool:
        """True when ``length`` bytes starting at ``offset`` are inside the buffer."""
        return 0 <= offset and 0 <= length and offset <= self.size - length

    def readable(self, offset: int, length: int) -> int:
        """How many of the ``length`` bytes at ``offset`` are readable without a gap (the readable prefix)."""
        if offset < 0 or length <= 0 or offset >= self.size:
            return 0
        return min(length, self.size - offset)

    def require(self, offset: int, length: int, what: str = "field") -> None:
        if not self.has(offset, length):
            raise ParseError(f"{what} at {offset:#x} (+{length:#x}) is outside the {self.size:#x}-byte input")

    def u8(self, offset: int, what: str = "u8") -> int:
        self.require(offset, 1, what)
        return self.data[offset]

    def u16(self, offset: int, what: str = "u16") -> int:
        self.require(offset, 2, what)
        return int.from_bytes(self.data[offset:offset + 2], "little")

    def u32(self, offset: int, what: str = "u32") -> int:
        self.require(offset, 4, what)
        return int.from_bytes(self.data[offset:offset + 4], "little")

    def i32(self, offset: int, what: str = "i32") -> int:
        self.require(offset, 4, what)
        return int.from_bytes(self.data[offset:offset + 4], "little", signed=True)

    def u64(self, offset: int, what: str = "u64") -> int:
        self.require(offset, 8, what)
        return int.from_bytes(self.data[offset:offset + 8], "little")

    def uint(self, offset: int, size: int, what: str = "integer") -> int:
        """Unsigned little-endian integer of 1, 2, 4 or 8 bytes."""
        if size not in (1, 2, 4, 8):
            raise ValueError(f"unsupported integer size {size}")
        self.require(offset, size, what)
        return int.from_bytes(self.data[offset:offset + size], "little")

    def bytes_at(self, offset: int, length: int, what: str = "bytes") -> bytes:
        self.require(offset, length, what)
        return self.data[offset:offset + length]

    def cstring(self, offset: int, max_len: int, what: str = "string") -> bytes:
        """Read a NUL-terminated string of at most ``max_len`` bytes (terminator excluded)."""
        if offset < 0 or offset >= self.size:
            raise ParseError(f"{what} at {offset:#x} is outside the {self.size:#x}-byte input")
        stop = min(self.size, offset + max_len + 1)
        nul = self.data.find(b"\x00", offset, stop)
        if nul < 0:
            raise ParseError(f"{what} at {offset:#x} is unterminated or longer than {max_len} bytes")
        return self.data[offset:nul]


class SourceReader(ByteReader):
    """A :class:`ByteReader` over a callback ``read(offset, length) -> bytes`` instead of a buffer.

    The callback may return fewer bytes than asked for (unmapped memory, the
    end of the data); only reads that touch the missing bytes fail, with
    :class:`ParseError`.  Pages of ``PAGE`` bytes are read once and cached, so
    a memory image with gaps between its sections can be parsed without
    reading it as one block.  ``size`` bounds every offset.
    """

    __slots__ = ("_read", "_pages")
    PAGE = 0x1000
    MAX_CACHED_PAGES = 4096

    def __init__(self, read: Callable[[int, int], Optional[bytes]], size: int) -> None:
        if not callable(read):
            raise TypeError("read must be callable")
        if not isinstance(size, int) or size < 0:
            raise ValueError(f"size must be a non-negative integer, not {size!r}")
        super().__init__(b"")
        self.size = size
        self._read = read
        self._pages: Dict[int, bytes] = {}

    def _page(self, index: int) -> bytes:
        page = self._pages.get(index)
        if page is None:
            start = index * self.PAGE
            want = min(self.PAGE, self.size - start)
            try:
                raw = self._read(start, want)
            except Exception as exc:  # the source is an API of the host: report it as unreadable input
                raise ParseError(f"cannot read {want:#x} bytes at {start:#x}: {exc}") from None
            page = bytes(raw or b"")[:want]
            if len(self._pages) >= self.MAX_CACHED_PAGES:
                self._pages.clear()
            self._pages[index] = page
        return page

    def has(self, offset: int, length: int) -> bool:
        if not (0 <= offset and 0 <= length and offset <= self.size - length):
            return False
        end = offset + length
        position = offset
        while position < end:
            index, within = divmod(position, self.PAGE)
            page = self._page(index)
            if len(page) < min(self.PAGE, end - index * self.PAGE):
                return False
            position = (index + 1) * self.PAGE
        return True

    def readable(self, offset: int, length: int) -> int:
        # one linear page walk (each page read once), stopping at the first short page
        if offset < 0 or length <= 0 or offset >= self.size:
            return 0
        end = offset + min(length, self.size - offset)
        position = offset
        while position < end:
            index = position // self.PAGE
            page = self._page(index)
            page_end = index * self.PAGE + len(page)
            if page_end < min((index + 1) * self.PAGE, end):
                return max(page_end, position) - offset
            position = (index + 1) * self.PAGE
        return end - offset

    def require(self, offset: int, length: int, what: str = "field") -> None:
        if not (0 <= offset and 0 <= length and offset <= self.size - length):
            raise ParseError(f"{what} at {offset:#x} (+{length:#x}) is outside the {self.size:#x}-byte input")
        if not self.has(offset, length):
            raise ParseError(f"{what} at {offset:#x} (+{length:#x}) is not readable (unmapped or missing data)")

    def _slice(self, offset: int, length: int) -> bytes:
        out = bytearray()
        position = offset
        end = offset + length
        while position < end:
            index, within = divmod(position, self.PAGE)
            chunk = self._page(index)[within:within + (end - position)]
            if not chunk:  # an evicted page came back shorter (live memory): never loop on it
                raise ParseError(f"bytes at {position:#x} became unreadable while they were read")
            out += chunk
            position += len(chunk)
        return bytes(out)

    def u8(self, offset: int, what: str = "u8") -> int:
        self.require(offset, 1, what)
        return self._slice(offset, 1)[0]

    def u16(self, offset: int, what: str = "u16") -> int:
        self.require(offset, 2, what)
        return int.from_bytes(self._slice(offset, 2), "little")

    def u32(self, offset: int, what: str = "u32") -> int:
        self.require(offset, 4, what)
        return int.from_bytes(self._slice(offset, 4), "little")

    def i32(self, offset: int, what: str = "i32") -> int:
        self.require(offset, 4, what)
        return int.from_bytes(self._slice(offset, 4), "little", signed=True)

    def u64(self, offset: int, what: str = "u64") -> int:
        self.require(offset, 8, what)
        return int.from_bytes(self._slice(offset, 8), "little")

    def uint(self, offset: int, size: int, what: str = "integer") -> int:
        if size not in (1, 2, 4, 8):
            raise ValueError(f"unsupported integer size {size}")
        self.require(offset, size, what)
        return int.from_bytes(self._slice(offset, size), "little")

    def bytes_at(self, offset: int, length: int, what: str = "bytes") -> bytes:
        self.require(offset, length, what)
        return self._slice(offset, length)

    def cstring(self, offset: int, max_len: int, what: str = "string") -> bytes:
        if offset < 0 or offset >= self.size:
            raise ParseError(f"{what} at {offset:#x} is outside the {self.size:#x}-byte input")
        out = bytearray()
        position = offset
        limit = min(self.size, offset + max_len + 1)
        while position < limit:
            index, within = divmod(position, self.PAGE)
            page = self._page(index)
            if within >= len(page):
                break
            chunk = page[within:within + (limit - position)]
            nul = chunk.find(b"\x00")
            if nul >= 0:
                return bytes(out + chunk[:nul])
            out += chunk
            position += len(chunk)
        raise ParseError(f"{what} at {offset:#x} is unterminated, unreadable or longer than {max_len} bytes")
