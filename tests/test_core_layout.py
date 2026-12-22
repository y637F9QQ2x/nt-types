import pytest

from nt_types.core.cparser import TypeRef
from nt_types.core.errors import ParseError
from nt_types.core.layout import Layout, TypeTable, parse_path


def layout(text, name, bits=64, **kwargs):
    return TypeTable.from_text(text).layout(name, bits, **kwargs)


def offsets(lay):
    return {m.name: m.offset for m in lay.members}


def test_natural_alignment_and_tail_padding():
    lay = layout("struct S { uint8_t a; uint32_t b; uint16_t c; uint64_t d; uint8_t e; };", "S")
    assert offsets(lay) == {"a": 0, "b": 4, "c": 8, "d": 16, "e": 24}
    assert (lay.size, lay.align) == (32, 8)
    assert lay.holes == ((1, 4), (10, 16), (25, 32))


def test_max_align_four_models_the_i386_system_v_rule():
    lay = layout("struct S { uint32_t a; uint64_t b; };", "S", 32, max_align=4)
    assert offsets(lay) == {"a": 0, "b": 4} and lay.size == 12 and lay.align == 4
    msvc = layout("struct S { uint32_t a; uint64_t b; };", "S", 32)
    assert offsets(msvc) == {"a": 0, "b": 8} and msvc.size == 16


@pytest.mark.parametrize("bits, size", [(32, 4), (64, 8)])
def test_pointer_sizes_follow_bitness_unless_annotated(bits, size):
    text = "struct S { void* p; void* __ptr32 p32; void* __ptr64 p64; size_t n; };"
    lay = layout(text, "S", bits)
    sizes = {m.name: m.size for m in lay.members}
    assert sizes == {"p": size, "p32": 4, "p64": 8, "n": size}


def test_msvc_bitfield_packing():
    lay = layout("""struct S {
        uint32_t a : 1; uint32_t b : 30; uint32_t c : 2;
        uint8_t d : 3; uint16_t e : 4; uint16_t f : 12; uint16_t g : 1;
    };""", "S")
    got = {m.name: (m.offset, m.bit_offset, m.bit_width) for m in lay.members}
    assert got == {"a": (0, 0, 1), "b": (0, 1, 30), "c": (4, 0, 2), "d": (8, 0, 3), "e": (10, 0, 4),
                   "f": (10, 4, 12), "g": (12, 0, 1)}
    assert lay.size == 16 and lay.members[0].is_bitfield and lay.members[0].type_text == "uint32_t"


def test_unions_and_anonymous_members_are_flattened():
    lay = layout("""struct S {
        uint8_t tag;
        union { uint32_t value; struct { uint16_t low; uint16_t high; }; } ;
        union { uint64_t q; uint8_t raw[8]; } named;
        uint16_t bits : 16;
    };""", "S")
    assert offsets(lay) == {"tag": 0, "value": 4, "low": 4, "high": 6, "named": 8, "bits": 16}
    named = lay.member("named")
    assert named.inline is not None and named.inline.kind == "union" and named.inline.size == 8
    assert {m.name: m.offset for m in named.inline.members} == {"q": 0, "raw": 0}
    assert lay.size == 24
    union = layout("union U { uint8_t a; uint32_t b : 3; uint16_t c[3]; };", "U")
    assert offsets(union) == {"a": 0, "b": 0, "c": 0} and union.size == 8 and union.align == 4


def test_typedefs_arrays_and_nested_structs():
    tab = TypeTable.from_text("""
        struct INNER { uint16_t x; uint8_t y; };
        typedef struct INNER INNER_T;
        typedef uint32_t BUF[60];
        typedef INNER_T* PINNER;
        struct OUTER { uint8_t a; INNER_T in[3]; BUF buf; PINNER p; uint32_t grid[2][3]; };
    """)
    lay = tab.layout("OUTER", 64)
    assert offsets(lay) == {"a": 0, "in": 2, "buf": 16, "p": 256, "grid": 264}
    assert lay.member("in").dims == (3,) and lay.member("in").element_size == 4
    assert lay.member("in").aggregate == "INNER"
    assert lay.member("buf").dims == (60,) and lay.member("buf").size == 240
    assert lay.member("grid").dims == (2, 3)
    assert tab.layout("INNER_T", 64) is tab.layout("INNER", 64)
    assert tab.sizeof(TypeRef("BUF"), 32) == 240
    assert tab.names == ("INNER", "INNER_T", "BUF", "PINNER", "OUTER")
    assert tab.aggregate_names == ("INNER", "OUTER")
    assert tab.typedef("PINNER").pointers and tab.aggregate("INNER").kind == "struct"
    assert tab.knows("void") and tab.knows("INNER") and not tab.knows("NOPE")


def test_resolve_paths():
    tab = TypeTable.from_text("""
        struct INNER { uint16_t x; uint8_t y; };
        struct OUTER { uint8_t a; struct INNER in[3]; uint32_t grid[2][3]; union { uint8_t b; } u;
                       struct INNER one; };
    """)
    assert tab.resolve("OUTER", "in[2].y", 64).offset == 2 + 8 + 2
    assert tab.resolve("OUTER", "in[1]", 64).size == 4
    assert tab.resolve("OUTER", "grid[1][2]", 64).offset == 16 + 4 * 5
    assert tab.resolve("OUTER", "grid[1]", 64).size == 12
    assert tab.resolve("OUTER", "u.b", 64).offset == 40
    assert tab.resolve("OUTER", "one.x", 64).offset == 42
    assert tab.resolve("OUTER", "in[0x1].x", 64).offset == 6
    for missing in ("nope", "in[3]", "a.b", "in.x", "grid[0][0][0]", "a[0]", "one.nope", "u.nope"):
        assert tab.resolve("OUTER", missing, 64) is None, missing
    with pytest.raises(ParseError):
        tab.resolve("OUTER", "in[", 64)


@pytest.mark.parametrize("path", ["", ".a", "a.", "a..b", "a[-1]", "a[x]", "1a", "a b"])
def test_invalid_paths(path):
    with pytest.raises(ParseError):
        parse_path(path)


def test_path_length_cap():
    with pytest.raises(ParseError, match="parts"):
        parse_path(".".join(["a"] * 33))
    assert parse_path("a.b[1][0x2]") == [("a", ()), ("b", (1, 2))]
    with pytest.raises(ParseError):
        parse_path(None)


@pytest.mark.parametrize("path, expected", [("TlsSlots[01]", [("TlsSlots", (1,))]),
                                            ("CurrentDirectores[08]", [("CurrentDirectores", (8,))]),
                                            ("a[00][0X1f][010]", [("a", (0, 31, 10))])])
def test_leading_zero_indexes_are_decimal(path, expected):
    """``int(i, 0)`` rejects "01" with a bare ValueError; a decimal index with leading zeros is just decimal."""
    assert parse_path(path) == expected


def test_field_at():
    tab = TypeTable.from_text("""
        struct INNER { uint16_t x; uint8_t y; };
        struct OUTER { uint8_t a; struct INNER in[3]; union { uint32_t whole; uint8_t part; }; void* p;
                       uint32_t grid[2][3]; };
    """)
    assert tab.field_at("OUTER", 0, 64) == ("a", 0)
    assert tab.field_at("OUTER", 1, 64) is None  # padding hole at the top level
    assert tab.field_at("OUTER", 7, 64) == ("in[1].x", 1)
    assert tab.field_at("OUTER", 13, 64) == ("in[2]", 3)  # INNER's tail padding
    assert tab.field_at("OUTER", 15, 64) is None  # alignment hole before the union
    assert tab.field_at("OUTER", 17, 64) == ("whole", 1)  # the first union member wins
    assert tab.field_at("OUTER", 24, 64) == ("p", 0)
    assert tab.field_at("OUTER", 32 + 4 * 4 + 2, 64) == ("grid[1][1]", 2)
    assert tab.field_at("OUTER", 999, 64) is None and tab.field_at("OUTER", -1, 64) is None


def test_walk_enters_structs_but_not_arrays():
    tab = TypeTable.from_text("""
        struct INNER { uint16_t x; uint8_t y; };
        struct OUTER { struct INNER one; struct INNER many[2]; union { uint8_t b; } u; };
    """)
    paths = [(p, o) for p, o, _m in tab.walk("OUTER", 64)]
    assert paths == [("one", 0), ("one.x", 0), ("one.y", 2), ("many", 4), ("u", 12), ("u.b", 12)]


@pytest.mark.parametrize("text, message", [
    ("struct S { struct S inner; };", "contains itself"),
    ("struct A { struct B b; }; struct B { struct A a; };", "contains itself"),
    ("typedef T2 T1; typedef T1 T2; struct S { T1 x; };", "typedef cycle"),
    ("struct S { void v; };", "'void' cannot be used by value"),
    ("struct F; struct S { struct F f; };", "incomplete type"),
    ("struct S { float f : 3; };", "needs an integer type"),
    ("struct S { uint8_t f : 9; };", "do not fit"),
    ("struct S { struct T* p; };", "unknown type name"),
    ("struct S { NOPE x; };", "unknown type name"),
    ("typedef uint8_t T; struct S { struct T x; };", "is a typedef"),
    ("union U { uint8_t x; }; struct S { struct U u; };", "is a union, not a struct"),
    ("struct S { void* __offset(Q, 1) p; };", "__offset names unknown"),
    ("typedef NOPE* P;", "unknown type name"),
    ("NOPE f(void);", "unknown type name"),
    ("void f(NOPE x);", "unknown type name"),
    ("struct S { uint8_t a[16777216][256]; };", "larger than"),
])
def test_layout_errors(text, message):
    with pytest.raises(ParseError, match=message):
        tab = TypeTable.from_text(text)
        for name in tab.aggregate_names:
            tab.layout(name, 64)


def test_struct_size_cap():
    tab = TypeTable.from_text("struct S { uint8_t a[16777216][64]; uint8_t b[16777216][64]; uint8_t c[16777216][64]; };")
    with pytest.raises(ParseError, match="larger than"):
        tab.layout("S", 64)


def test_deep_type_nesting_is_reported_not_recursion_error():
    chain = "".join(f"struct S{i} {{ struct S{i + 1} next; }};" for i in range(80)) + "struct S80 { uint8_t x; };"
    tab = TypeTable.from_text(chain)
    with pytest.raises(ParseError, match="deeper than"):
        tab.layout("S0", 64)
    assert tab.layout("S40", 64).size == 1


def test_lookup_errors():
    tab = TypeTable.from_text("struct S { uint8_t x; }; typedef uint8_t BYTE; typedef BYTE ARR[2];")
    with pytest.raises(KeyError):
        tab.layout("NOPE", 64)
    with pytest.raises(KeyError):
        tab.layout("BYTE", 64)
    with pytest.raises(KeyError):
        tab.layout("ARR", 64)
    with pytest.raises(ValueError, match="bitness"):
        tab.layout("S", 16)
    with pytest.raises(ValueError, match="max_align"):
        tab.layout("S", 64, max_align=3)
    with pytest.raises(ParseError, match="defined more than once"):
        TypeTable([tab.aggregate("S"), tab.aggregate("S")])


def test_functions_are_indexed():
    tab = TypeTable.from_text("typedef uint32_t ULONG; ULONG f(ULONG a, void* b);")
    assert tab.function("f").params[0].type.name == "ULONG" and tab.function("g") is None


def test_layout_helpers():
    lay = Layout("X", "struct", 4, 4, (), ((0, 4),))
    assert lay.member("a") is None and lay.visible_members == ()
