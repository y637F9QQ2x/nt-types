"""Exception types shared by the core modules."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """Input text or bytes are malformed, truncated or exceed a hard cap.

    Every parser in :mod:`core` reports bad input only with this exception; it
    never lets ``IndexError``, ``struct.error``, ``RecursionError``,
    ``UnicodeDecodeError`` or similar low-level errors escape.
    """
