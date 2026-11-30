"""Tokenizer for the small C dialect used by the bundled headers and prototypes.

The dialect is plain C declarations (including enumerations with explicit
values, hence ``=`` and ``-``) plus the Binary Ninja type annotations the
headers use (``__ptr32``, ``__ptr64``, ``__offset(T, n)``, ``__padding``).
Comments are skipped; preprocessor directives, string and character literals
are rejected, as is any character outside the ASCII token set.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import ParseError

__all__ = [
    "EOF",
    "IDENT",
    "MAX_IDENTIFIER",
    "MAX_TEXT_CHARS",
    "MAX_TOKENS",
    "NUMBER",
    "PUNCT",
    "PUNCTUATORS",
    "Token",
    "tokenize",
]

IDENT = "ident"
NUMBER = "number"
PUNCT = "punct"
EOF = "eof"

#: Hard caps: inputs above them are rejected with ParseError instead of being processed.
MAX_TEXT_CHARS = 4 * 1024 * 1024
MAX_TOKENS = 1_000_000
MAX_IDENTIFIER = 255
MAX_NUMBER_CHARS = 64
MAX_NUMBER_VALUE = (1 << 64) - 1

#: Longest first, so that "..." wins over a stray ".".
PUNCTUATORS: Tuple[str, ...] = ("...", "{", "}", "(", ")", "[", "]", ";", ",", "*", ":", "=", "-")

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER_WORD_RE = re.compile(r"[0-9][A-Za-z0-9_]*")
_NUMBER_RE = re.compile(r"(?P<body>0[xX](?P<hex>[0-9A-Fa-f]+)|(?P<dec>[0-9]+))"
                        r"(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?")
_SPACE = frozenset(" \t\r\f\v")


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    value: Optional[int]
    line: int
    column: int

    def where(self) -> str:
        return f"line {self.line}, column {self.column}"


def _number_value(word: str, line: int, column: int) -> int:
    match = _NUMBER_RE.fullmatch(word)
    if match is None:
        raise ParseError(f"invalid number {word!r} at line {line}, column {column}")
    if match.group("hex") is not None:
        value = int(match.group("hex"), 16)
    else:
        digits = match.group("dec")
        if len(digits) > 1 and digits[0] == "0":
            if any(c in "89" for c in digits):
                raise ParseError(f"invalid octal number {word!r} at line {line}, column {column}")
            value = int(digits, 8)
        else:
            value = int(digits, 10)
    if value > MAX_NUMBER_VALUE:
        raise ParseError(f"number {word!r} at line {line}, column {column} does not fit in 64 bits")
    return value


def tokenize(text: str) -> Tuple[Token, ...]:
    """Split ``text`` into tokens; the result always ends with one ``EOF`` token."""
    if not isinstance(text, str):
        raise TypeError(f"C source must be str, not {type(text).__name__}")
    if len(text) > MAX_TEXT_CHARS:
        raise ParseError(f"C source is {len(text)} characters; the hard cap is {MAX_TEXT_CHARS}")
    tokens: List[Token] = []
    pos = 0
    line = 1
    line_start = 0
    size = len(text)
    while pos < size:
        ch = text[pos]
        if ch in _SPACE:
            pos += 1
            continue
        if ch == "\n":
            pos += 1
            line += 1
            line_start = pos
            continue
        column = pos - line_start + 1
        if text.startswith("//", pos):
            end = text.find("\n", pos)
            pos = size if end < 0 else end
            continue
        if text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end < 0:
                raise ParseError(f"unterminated comment starting at line {line}, column {column}")
            newlines = text.count("\n", pos, end)
            if newlines:
                line += newlines
                line_start = text.rfind("\n", pos, end) + 1
            pos = end + 2
            continue
        if len(tokens) >= MAX_TOKENS:
            raise ParseError(f"C source has more than {MAX_TOKENS} tokens")
        match = _IDENT_RE.match(text, pos)
        if match is not None:
            word = match.group()
            if len(word) > MAX_IDENTIFIER:
                raise ParseError(f"identifier at line {line}, column {column} is longer than {MAX_IDENTIFIER} characters")
            tokens.append(Token(IDENT, word, None, line, column))
            pos = match.end()
            continue
        match = _NUMBER_WORD_RE.match(text, pos)
        if match is not None:
            word = match.group()
            if len(word) > MAX_NUMBER_CHARS:
                raise ParseError(f"number at line {line}, column {column} is longer than {MAX_NUMBER_CHARS} characters")
            tokens.append(Token(NUMBER, word, _number_value(word, line, column), line, column))
            pos = match.end()
            continue
        for punct in PUNCTUATORS:
            if text.startswith(punct, pos):
                tokens.append(Token(PUNCT, punct, None, line, column))
                pos += len(punct)
                break
        else:
            if ch == "#":
                raise ParseError(f"preprocessor directives are not supported (line {line}, column {column})")
            if ch in "\"'":
                raise ParseError(f"string and character literals are not supported (line {line}, column {column})")
            raise ParseError(f"unexpected character {ch!r} at line {line}, column {column}")
    tokens.append(Token(EOF, "", None, line, pos - line_start + 1))
    return tuple(tokens)
