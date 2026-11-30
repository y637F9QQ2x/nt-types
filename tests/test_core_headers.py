"""The bundled C definitions: well-formed, self-contained, padding-explicit and consistently wired."""

import re

import pytest

from nt_types.core import headers as H
from nt_types.core.cparser import (Aggregate, ForwardDecl, dependencies, parse_declarations, render_declarations)
from nt_types.core.ctokenizer import IDENT, tokenize
from nt_types.core.layout import TypeTable

#: Every struct and union with a body (enumerations and opaque types have their own tests below).
ALL = list(H.layout_names())
TABLE = TypeTable.from_text(H.bundle(H.DEFINITIONS))
C_KEYWORDS = {"int", "long", "short", "unsigned", "signed", "enum", "class", "struct", "union", "typedef"}


def own_bitness(name):
    return 32 if name.endswith("32") else 64


def test_header_index_covers_every_structure_for_both_bitnesses():
    assert H.HEADER_NAMES == ("PEB", "TEB", "PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY", "RTL_USER_PROCESS_PARAMETERS",
                              "KUSER_SHARED_DATA", "IMAGE_DOS_HEADER", "IMAGE_NT_HEADERS", "IMAGE_SECTION_HEADER",
                              "IMAGE_IMPORT_DESCRIPTOR", "IMAGE_EXPORT_DIRECTORY")
    assert set(H.HEADERS) == {(n, b) for n in H.HEADER_NAMES for b in (32, 64)} == set(H.header_keys())
    assert H.type_name("PEB", 32) == "PEB32" and H.type_name("PEB", 64) == "PEB64"
    assert H.type_name("TEB", 32) == "TEB32" and H.type_name("IMAGE_NT_HEADERS", 64) == "IMAGE_NT_HEADERS64"
    assert H.type_name("KUSER_SHARED_DATA", 32) == H.type_name("KUSER_SHARED_DATA", 64) == "KUSER_SHARED_DATA"
    assert H.HEADERS[("IMAGE_DOS_HEADER", 32)] == H.HEADERS[("IMAGE_DOS_HEADER", 64)]
    with pytest.raises(KeyError):
        H.type_name("PEB", 16)
    with pytest.raises(KeyError):
        H.type_name("NOPE", 64)


@pytest.mark.parametrize("key", sorted(H.HEADERS), ids=lambda k: f"{k[0]}_{k[1]}")
def test_every_header_is_self_contained_and_parses(key):
    text = H.HEADERS[key]
    tokens = tokenize(text)  # the "simple C tokenizer": valid tokens only
    assert sum(t.text == "{" for t in tokens) == sum(t.text == "}" for t in tokens) > 0
    depth = 0
    for token in tokens:
        depth += {"{": 1, "}": -1}.get(token.text, 0)
        assert depth >= 0
    decls = parse_declarations(text)  # every type used is declared: TypeTable checks references
    table = TypeTable(decls)
    name = H.type_name(*key)
    assert name in table.aggregate_names
    lay = table.layout(name, key[1])
    assert lay.size > 0
    forward = [d.name for d in decls if isinstance(d, ForwardDecl)]
    defined = [d.name for d in decls if isinstance(d, Aggregate)]
    opaque = [n for n in forward if H.DEFINITIONS[n].opaque]
    # one forward declaration per definition, in the same order; opaque types are only declared
    assert [n for n in forward if n not in opaque] == defined
    assert not {t.text for t in tokens if t.kind == IDENT} & {"int", "long", "short", "unsigned", "signed"}


@pytest.mark.parametrize("name", ALL)
def test_definitions_are_single_aggregates_with_declared_dependencies(name):
    definition = H.DEFINITIONS[name]
    decls = parse_declarations(H.forward_declarations(H.closure([name])) + "\n" + definition.text)
    own = decls[-1]
    assert isinstance(own, Aggregate) and own.name == name and own.kind == definition.kind
    deps = dependencies(own)
    assert deps.by_value == set(definition.needs)
    assert deps.by_pointer == set(definition.refs)
    assert re.fullmatch(r"[A-Z][A-Z0-9_]*", name) and name.lower() not in C_KEYWORDS


def test_definition_order_is_topological_for_by_value_members():
    order = {name: index for index, name in enumerate(H.DEFINITIONS)}
    for name, definition in H.DEFINITIONS.items():
        for need in definition.needs:
            assert order[need] < order[name], (need, name)


def test_closure_and_bundle():
    assert H.closure(["GUID"]) == ("GUID",)
    peb = H.closure(["PEB64"])
    assert peb[-1] == "PEB64" and "LDR_DATA_TABLE_ENTRY64" in peb and "RTL_USER_PROCESS_PARAMETERS64" in peb
    assert not any(n.endswith("32") for n in peb)
    teb = H.closure(["TEB32"])
    assert {"PEB32", "NT_TIB32", "GDI_TEB_BATCH32", "GUID", "PEB_LDR_DATA32"} <= set(teb)
    assert H.closure(["PEB64", "GUID", "PEB64"]) == H.closure(["GUID", "PEB64"])
    with pytest.raises(KeyError):
        H.closure(["NOPE"])
    text = H.bundle(["KUSER_SHARED_DATA"])
    assert text.startswith("union LARGE_INTEGER;\nstruct KSYSTEM_TIME;\n") and text.endswith("};\n")
    assert H.definition("GUID").kind == "struct" and H.definition("NOPE") is None


@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize("bits", [32, 64])
def test_layouts_have_no_implicit_padding_and_ignore_the_alignment_rule(name, bits):
    msvc = TABLE.layout(name, bits)
    sysv = TABLE.layout(name, bits, max_align=4)
    assert msvc.holes == ()
    assert [(m.name, m.offset, m.size) for m in msvc.members] == [(m.name, m.offset, m.size) for m in sysv.members]
    assert msvc.size == sysv.size

    def inline_holes(layout):
        for member in layout.members:
            if member.inline is not None:
                assert member.inline.holes == (), (name, member.name)
                inline_holes(member.inline)
    inline_holes(msvc)


@pytest.mark.parametrize("name", ALL)
def test_layouts_do_not_depend_on_the_view_bitness(name):
    # every pointer has an explicit width, so a PEB32 is also right in a 64-bit view and vice versa
    assert [(m.name, m.offset, m.size) for m in TABLE.layout(name, 32).members] == \
           [(m.name, m.offset, m.size) for m in TABLE.layout(name, 64).members]


@pytest.mark.parametrize("name", ALL)
def test_pointer_widths_match_the_structure_bitness(name):
    widths = set(re.findall(r"__ptr(32|64)", H.DEFINITIONS[name].text))
    bare = re.findall(r"\*(?!\s*__ptr)", H.DEFINITIONS[name].text)
    assert not bare, f"{name} has a pointer without an explicit width"
    if name.endswith("32"):
        assert widths <= {"32"}
    elif name.endswith("64"):
        assert widths <= {"64"}
    else:
        assert not widths, f"{name} is bitness-independent and must not contain pointers"


@pytest.mark.parametrize("name", ALL)
def test_offset_comments_match_the_layout(name):
    lay = TABLE.layout(name, own_bitness(name))
    checked = 0
    for line in H.DEFINITIONS[name].text.splitlines():
        match = re.search(r"^(?P<decl>[^/]*?);\s*//\s*(?P<offset>0x[0-9a-fA-F]+)\s*$", line)
        if not match:
            continue
        declaration = re.sub(r"\[[^\]]*\]|__offset\([^)]*\)", "", match.group("decl"))
        member = re.findall(r"[A-Za-z_]\w*", declaration)[-1]
        found = lay.member(member)
        assert found is not None and found.offset == int(match.group("offset"), 16), (name, member)
        checked += 1
    assert checked >= 1


def test_offset_pointers_point_at_their_own_links_in_the_target():
    """``void* __offset(T, n)`` in struct E is right only if T has a member of type E at offset n."""
    pattern = re.compile(r"__offset\((\w+), (0x[0-9a-f]+)\)")
    seen = 0
    for name, definition in H.DEFINITIONS.items():
        for target, offset in pattern.findall(definition.text):
            member = next(m for m in TABLE.layout(target, own_bitness(target)).members if m.offset == int(offset, 16))
            assert member.aggregate == name, (name, target, offset)
            seen += 1
    assert seen == 8  # memory- and init-order Flink/Blink, 32- and 64-bit


@pytest.mark.parametrize("bits, offsets", [(32, (0x0, 0x8, 0x10)), (64, (0x0, 0x10, 0x20))])
def test_all_three_loader_link_orders(bits, offsets):
    entry = TABLE.layout(f"LDR_DATA_TABLE_ENTRY{bits}", bits)
    ldr = TABLE.layout(f"PEB_LDR_DATA{bits}", bits)
    names = (f"LDR_LOAD_ORDER_LINKS{bits}", f"LDR_MEMORY_ORDER_LINKS{bits}", f"LDR_INIT_ORDER_LINKS{bits}")
    links = ("InLoadOrderLinks", "InMemoryOrderLinks", "InInitializationOrderLinks")
    heads = ("InLoadOrderModuleList", "InMemoryOrderModuleList", "InInitializationOrderModuleList")
    for link, head, type_name, offset in zip(links, heads, names, offsets):
        assert entry.member(link).offset == offset and entry.member(link).aggregate == type_name
        assert ldr.member(head).aggregate == type_name
    load, memory, init = (H.DEFINITIONS[n].text for n in names)
    assert f"struct LDR_DATA_TABLE_ENTRY{bits}* __ptr{bits} Flink;" in load
    assert f"__offset(LDR_DATA_TABLE_ENTRY{bits}, {offsets[1]:#x}) Flink;" in memory
    assert f"__offset(LDR_DATA_TABLE_ENTRY{bits}, {offsets[2]:#x}) Flink;" in init


@pytest.mark.parametrize("key", sorted(H.HEADERS), ids=lambda k: f"{k[0]}_{k[1]}")
@pytest.mark.parametrize("style", ["compat", "portable"])
def test_fallback_renderings_keep_the_layout(key, style):
    name, bits = H.type_name(*key), key[1]
    original = TypeTable.from_text(H.HEADERS[key])
    rendered = render_declarations(parse_declarations(H.HEADERS[key]), style=style, bitness=bits)
    if style == "compat":
        assert "__offset" not in rendered and "__padding" not in rendered
    else:
        assert "__ptr" not in rendered and "__offset" not in rendered
    fallback = TypeTable.from_text(rendered)
    for type_name in original.aggregate_names:
        a = original.layout(type_name, bits)
        b = fallback.layout(type_name, bits)
        assert b.size == a.size, type_name
        visible = {(m.name, m.offset, m.size) for m in a.members if not m.padding}
        # padding members become ordinary members in the fallbacks; everything else is unchanged
        assert {(m.name, m.offset, m.size) for m in b.members} >= visible


def test_shared_data_addresses():
    assert H.SHARED_DATA_USER_ADDRESS == 0x7FFE0000
    assert dict(H.SHARED_DATA_KERNEL_ADDRESS) == {32: 0xFFDF0000, 64: 0xFFFFF78000000000}
    assert TABLE.layout("KUSER_SHARED_DATA", 64).size <= 0x1000  # fits the one page Windows maps


def test_definitions_are_read_only():
    with pytest.raises(TypeError):
        H.DEFINITIONS["X"] = None
    with pytest.raises(TypeError):
        H.HEADERS[("X", 64)] = ""
    assert not hasattr(H, "_PENDING")
