import pytest

from nt_types.core import ctokenizer as T
from nt_types.core.errors import ParseError


def kinds(text):
    return [(t.kind, t.text) for t in T.tokenize(text)]


def test_identifiers_numbers_punctuators_and_eof():
    tokens = T.tokenize("struct A { uint32_t x[0x10]; void* __ptr64 __offset(A, 8) p; };")
    assert tokens[-1].kind == T.EOF
    assert [t.text for t in tokens[:-1]] == [
        "struct", "A", "{", "uint32_t", "x", "[", "0x10", "]", ";", "void", "*", "__ptr64", "__offset", "(", "A",
        ",", "8", ")", "p", ";", "}", ";"]
    numbers = [t.value for t in tokens if t.kind == T.NUMBER]
    assert numbers == [16, 8]


@pytest.mark.parametrize("text, value", [
    ("0", 0), ("7", 7), ("010", 8), ("0x7FFE0000", 0x7FFE0000), ("0XfF", 255), ("42u", 42), ("42UL", 42),
    ("1ull", 1), ("0x10LL", 16), ("18446744073709551615", (1 << 64) - 1), ("0xFFFFFFFFFFFFFFFF", (1 << 64) - 1),
])
def test_number_literals(text, value):
    [token, eof] = T.tokenize(text)
    assert token.kind == T.NUMBER and token.value == value and eof.kind == T.EOF


@pytest.mark.parametrize("text", ["0x", "08", "1abc", "0x1G", "18446744073709551616", "1" * 65, "12uu", "0b101"])
def test_invalid_numbers(text):
    with pytest.raises(ParseError):
        T.tokenize(text)


def test_comments_are_skipped_and_lines_counted():
    tokens = T.tokenize("a // line comment\n/* multi\nline */ b\n  c")
    assert [(t.text, t.line, t.column) for t in tokens[:-1]] == [("a", 1, 1), ("b", 3, 9), ("c", 4, 3)]


def test_enum_punctuators():
    """``=`` and ``-`` exist for enumerations: ``A = -1``."""
    assert kinds("A = -1,") == [(T.IDENT, "A"), (T.PUNCT, "="), (T.PUNCT, "-"), (T.NUMBER, "1"), (T.PUNCT, ","),
                                (T.EOF, "")]


def test_ellipsis_and_lone_dot():
    assert kinds("f(a, ...)")[4] == (T.PUNCT, "...")
    with pytest.raises(ParseError, match="unexpected character '.'"):
        T.tokenize("a.b")


@pytest.mark.parametrize("text, message", [
    ("/* never closed", "unterminated comment"),
    ("#define X 1", "preprocessor"),
    ('name "text"', "string"),
    ("name 'c'", "string"),
    ("int a ? 1;", "unexpected character '?'"),
    ("a % b", "unexpected character '%'"),
    ("café", "unexpected character"),
    ("a\x00b", "unexpected character"),
    ("x" * 256, "longer than"),
])
def test_rejected_input(text, message):
    with pytest.raises(ParseError, match=message):
        T.tokenize(text)


def test_identifier_cap_is_exact():
    assert T.tokenize("x" * T.MAX_IDENTIFIER)[0].text == "x" * T.MAX_IDENTIFIER


def test_hard_caps(monkeypatch):
    with pytest.raises(ParseError, match="hard cap"):
        T.tokenize(" " * (T.MAX_TEXT_CHARS + 1))
    monkeypatch.setattr(T, "MAX_TOKENS", 5)
    assert len(T.tokenize("a b c d e")) == 6
    with pytest.raises(ParseError, match="more than 5 tokens"):
        T.tokenize("a b c d e f")


def test_type_errors_are_not_parse_errors():
    with pytest.raises(TypeError):
        T.tokenize(b"struct A;")


def test_empty_and_whitespace_only_input():
    assert kinds("") == [(T.EOF, "")]
    assert kinds(" \t\r\n\f\v") == [(T.EOF, "")]


def test_token_where():
    token = T.tokenize("\n  abc")[0]
    assert token.where() == "line 2, column 3"
