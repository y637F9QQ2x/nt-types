import pytest

from nt_types.core import cparser as C
from nt_types.core.errors import ParseError

SAMPLE = """
struct LINK;
struct NODE
{
    struct LINK* __ptr64 Flink;
    void* __ptr32 __offset(NODE, 0x10) Blink;
    const char* volatile Name;
    uint32_t Flags : 3, More : 5;
    union
    {
        uint64_t Quad;
        struct
        {
            uint32_t Low;
            int32_t High;
        };
    };
    union
    {
        uint16_t A;
        uint16_t B;
    } Named;
    __padding uint8_t _pad[4][2];
    wchar16 Text[260];
};
typedef struct NODE* PNODE;
typedef uint32_t TABLE[16];
uint32_t __stdcall Function(PNODE Node, const void* Data, size_t, ...);
"""


def test_sample_parses_to_the_expected_ast():
    decls = C.parse_declarations(SAMPLE)
    assert [type(d).__name__ for d in decls] == ["ForwardDecl", "Aggregate", "Typedef", "Typedef", "FunctionDecl"]
    node = decls[1]
    assert node.kind == "struct" and node.name == "NODE"
    flink, blink, name, flags, more, quad_union, named, pad, text = node.fields
    assert flink.type == C.TypeRef("LINK", "struct", (), (C.Pointer(8),))
    assert blink.type.pointers == (C.Pointer(4, "NODE", 0x10),)
    assert name.type.qualifiers == ("const",) and name.type.pointers[0].qualifiers == ("volatile",)
    assert (flags.bits, more.bits) == (3, 5) and flags.type.name == more.type.name == "uint32_t"
    assert quad_union.name is None and quad_union.inline.kind == "union"
    assert quad_union.inline.fields[1].inline.fields[0].name == "Low"
    assert named.name == "Named" and named.inline.kind == "union"
    assert pad.padding and pad.type.dims == (4, 2)
    assert text.type == C.TypeRef("wchar16", None, (), (), (260,))
    func = decls[4]
    assert func.name == "Function" and func.convention == "__stdcall" and func.variadic
    assert [p.name for p in func.params] == ["Node", "Data", None]
    assert func.params[1].type == C.TypeRef("void", None, ("const",), (C.Pointer(),))


@pytest.mark.parametrize("style", C.STYLES)
def test_render_then_parse_round_trips(style):
    decls = C.parse_declarations(SAMPLE)
    text = C.render_declarations(decls, style=style, bitness=64)
    again = C.parse_declarations(text)
    if style == "bn":
        assert again == decls
    else:
        assert [type(d) for d in again] == [type(d) for d in decls]
        assert C.render_declarations(again, style=style, bitness=64) == text


def test_compat_and_portable_styles():
    decls = C.parse_declarations(SAMPLE)
    compat = C.render_declarations(decls, style="compat")
    assert "__offset" not in compat and "__padding" not in compat
    assert "struct NODE* __ptr32 Blink;" in compat  # the offset pointer points at the declaring struct
    assert "uint8_t _pad[4][2];" in compat
    portable = C.render_declarations(decls, style="portable", bitness=64)
    assert "__ptr" not in portable
    assert "struct LINK* Flink;" in portable  # 64-bit pointer in a 64-bit render: a plain pointer
    assert "uint32_t Blink;" in portable  # 32-bit pointer in a 64-bit render: an integer
    portable32 = C.render_declarations(decls, style="portable", bitness=32)
    assert "uint64_t Flink;" in portable32


def test_render_errors():
    decls = C.parse_declarations(SAMPLE)
    with pytest.raises(ValueError, match="unknown style"):
        C.render_declarations(decls, style="fancy")
    with pytest.raises(ValueError, match="bitness"):
        C.render_declarations(decls, style="portable")
    with pytest.raises(ValueError, match="calling convention"):
        C.render_function(decls[4], convention="__pascal")


def test_render_function_variants():
    func = C.parse_prototype("NTSTATUS NtTestAlert(VOID)")
    assert func.params == () and C.render_function(func) == "NTSTATUS NtTestAlert(void)"
    assert C.render_function(func, convention="__stdcall") == "NTSTATUS __stdcall NtTestAlert(void)"
    func = C.parse_prototype("PVOID* __cdecl f(void);")
    assert C.render_function(func) == "PVOID* __cdecl f(void)"
    assert C.parse_prototype("void g()").params == ()


def test_dependencies():
    decls = C.parse_declarations(SAMPLE)
    deps = C.dependencies(decls[1])
    assert deps.by_value == frozenset()  # only builtins by value
    assert deps.by_pointer == frozenset({"LINK"})  # NODE itself is excluded
    assert C.dependencies(decls[2]) == C.Dependencies(frozenset(), frozenset({"NODE"}))
    assert C.dependencies(decls[4]).by_value == frozenset({"PNODE"})
    assert C.dependencies(decls[0]) == C.Dependencies(frozenset(), frozenset())
    assert C.declared_names(decls) == ("NODE", "PNODE", "TABLE", "Function")


@pytest.mark.parametrize("text, message", [
    ("struct { int8_t a; };", "needs a name"),
    ("struct A { };", "empty struct"),
    ("struct A { uint8_t a; uint8_t a; };", "duplicate member"),
    ("struct A { uint8_t a; union { uint8_t a; }; };", "duplicate member"),
    ("struct A { int x; };", "unsupported keyword 'int'"),
    ("struct A { uint8_t* p : 1; };", "only integer members"),
    ("struct A { uint8_t a[2] : 1; };", "only integer members"),
    ("struct A { uint8_t a : 0; };", "between 1 and 64"),
    ("struct A { uint8_t a : 65; };", "between 1 and 64"),
    ("struct A { uint8_t a[0]; };", "between 1 and"),
    ("struct A { uint8_t a[1][1][1][1][1]; };", "array dimensions"),
    ("struct A { void* __ptr32 __ptr64 p; };", "one width"),
    ("struct A { void* __offset(A, 1) __offset(A, 2) p; };", "one __offset"),
    ("struct A { void** __offset(A, 1) p; };", "first pointer level"),
    ("struct A { void* __offset(A, 0x80000001) p; };", "between 0 and"),
    ("struct A { struct B { uint8_t x; } b; };", "tagged definitions"),
    ("struct A { __padding struct { uint8_t x; }; };", "__padding cannot"),
    ("struct A { const const uint8_t x; };", "duplicate type qualifier"),
    ("struct A { uint8_t struct; };", "not the keyword"),
    ("struct A { uint8_t x; }", "expected ';'"),
    ("struct A { uint8_t x;", "expected '}'"),
    ("struct A; union A;", "both struct and union"),
    ("union A; struct A { uint8_t x; };", "both union and struct"),
    ("struct A { uint8_t x; }; struct A { uint8_t y; };", "more than once"),
    ("typedef uint8_t A; struct A { uint8_t y; };", "more than once"),
    ("struct A; typedef uint8_t A;", "both struct and typedef"),
    ("typedef struct { uint8_t a; } X;", "expected a struct name"),
    ("uint32_t x;", r"expected '\('"),
    ("void f(...);", "named parameter"),
    ("void f(int a);", "unsupported keyword"),
    ("void f(uint8_t a, uint8_t a);", "duplicate parameter"),
    ("void f(uint8_t a", r"expected '\)'"),
    ("void __stdcall __cdecl f(void);", "function name"),
    ("struct;", "struct name"),
])
def test_rejected_declarations(text, message):
    with pytest.raises(ParseError, match=message):
        C.parse_declarations(text)


def test_parse_prototype_requires_exactly_one_function():
    with pytest.raises(ParseError, match="exactly one"):
        C.parse_prototype("struct A { uint8_t x; }")
    with pytest.raises(ParseError, match="exactly one"):
        C.parse_prototype("void f(void); void g(void)")
    assert C.parse_prototype("void f(void);").name == "f"


def test_nesting_cap():
    deep = "struct A { " + "union { " * C.MAX_NESTING + "uint8_t x; " + "}; " * C.MAX_NESTING + "};"
    with pytest.raises(ParseError, match="nested deeper"):
        C.parse_declarations(deep)
    ok = "struct A { " + "union { " * (C.MAX_NESTING - 1) + "uint8_t x; " + "}; " * (C.MAX_NESTING - 1) + "};"
    assert C.parse_declarations(ok)


def test_pointer_depth_cap():
    assert C.parse_declarations("typedef void" + "*" * C.MAX_POINTER_DEPTH + " P;")
    with pytest.raises(ParseError, match="pointer levels"):
        C.parse_declarations("typedef void" + "*" * (C.MAX_POINTER_DEPTH + 1) + " P;")


def test_member_and_declaration_caps(monkeypatch):
    monkeypatch.setattr(C, "MAX_FIELDS", 3)
    assert C.parse_declarations("struct A { uint8_t a, b, c; };")
    with pytest.raises(ParseError, match="more than 3 members"):
        C.parse_declarations("struct A { uint8_t a, b, c, d; };")
    with pytest.raises(ParseError, match="more than 3 members"):
        C.parse_declarations("struct A { uint8_t a; uint8_t b; uint8_t c; uint8_t d; };")
    monkeypatch.setattr(C, "MAX_DECLS", 2)
    with pytest.raises(ParseError, match="more than 2 declarations"):
        C.parse_declarations("struct A; struct B; struct C;")
    monkeypatch.setattr(C, "MAX_PARAMS", 2)
    with pytest.raises(ParseError, match="more than 2 parameters"):
        C.parse_prototype("void f(uint8_t a, uint8_t b, uint8_t c)")


def test_typedef_and_forward_declarations_are_repeatable():
    decls = C.parse_declarations("struct A; struct A; struct A { uint8_t x; }; struct A;")
    assert len(decls) == 4


def test_type_errors_are_not_parse_errors():
    with pytest.raises(TypeError):
        C.parse_declarations(None)
