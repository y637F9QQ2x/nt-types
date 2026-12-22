"""Seeded robustness tests: random and mutated inputs may only produce results or ParseError.

Every parser gets at least 2000 iterations from ``random.Random(42)``-style
seeded generators, so failures are reproducible.
"""

import random

import pytest

import synth
from nt_types.core import cparser as C
from nt_types.core import detector as D
from nt_types.core import headers as H
from nt_types.core import pe
from nt_types.core import prototypes as P
from nt_types.core import verifier as V
from nt_types.core.ctokenizer import tokenize
from nt_types.core.errors import ParseError
from nt_types.core.layout import TypeTable, parse_path

ITERATIONS = 2500
CORPUS = [H.HEADERS[key] for key in sorted(H.HEADERS)] + [P.support_header(P.support_closure(["POBJECT_ATTRIBUTES"]), 64)]
INTEGERS = ["char", "bool", "int8_t", "uint8_t", "int16_t", "uint16_t", "wchar16", "int32_t", "uint32_t", "int64_t",
            "uint64_t", "size_t"]
SCALARS = INTEGERS + ["float", "double"]


def test_fuzz_tokenizer():
    rng = random.Random(42)
    for _ in range(ITERATIONS):
        text = synth.mutate_text(rng, rng.choice(CORPUS)[:rng.randint(0, 600)])
        try:
            tokens = tokenize(text)
        except ParseError:
            continue
        assert tokens[-1].kind == "eof" and all(t.line >= 1 and t.column >= 1 for t in tokens)


def test_fuzz_parser_and_layout_on_mutated_headers():
    rng = random.Random(42)
    parsed = 0
    for _ in range(ITERATIONS):
        source = rng.choice(CORPUS)
        start = rng.randrange(len(source))
        text = synth.mutate_text(rng, source[start:start + rng.randint(50, 3000)] if rng.random() < 0.5 else source)
        try:
            decls = C.parse_declarations(text)
            table = TypeTable(decls)
            for name in table.aggregate_names:
                for bits in (32, 64):
                    lay = table.layout(name, bits)
                    assert lay.size >= 0 and all(m.offset + m.size <= lay.size for m in lay.members)
        except ParseError:
            continue
        parsed += 1
        again = C.parse_declarations(C.render_declarations(decls))
        assert again == decls
    assert parsed > 50  # the mutations are mild enough that many inputs stay valid


def _pointer(rng, names, first):
    width = rng.choice([None, 4, 8])
    offset_type, offset_value = None, 0
    if first and names and rng.random() < 0.2:
        offset_type, offset_value = rng.choice(names), rng.randrange(0, 0x100)
    qualifiers = tuple(sorted(rng.sample(["const", "volatile"], rng.randint(0, 1))))
    return C.Pointer(width, offset_type, offset_value, qualifiers)


def _fields(rng, counter, defined, depth):
    fields = []
    for _ in range(rng.randint(1, 5)):
        roll = rng.random()
        if roll < 0.12 and depth < 3:
            inline = C.Aggregate(rng.choice(["struct", "union"]), None, tuple(_fields(rng, counter, defined, depth + 1)))
            name = None if rng.random() < 0.6 else f"n{next(counter)}"
            fields.append(C.Field(name, inline=inline))
            continue
        name = f"f{next(counter)}"
        if roll < 0.35:
            base = rng.choice(INTEGERS[:-1])
            width = {"char": 8, "bool": 8, "int8_t": 8, "uint8_t": 8, "int16_t": 16, "uint16_t": 16, "wchar16": 16,
                     "int32_t": 32, "uint32_t": 32, "int64_t": 64, "uint64_t": 64}[base]
            fields.append(C.Field(name, C.TypeRef(base), bits=rng.randint(1, width)))
            continue
        pointers = ()
        if rng.random() < 0.4:
            pointers = tuple(_pointer(rng, defined, i == 0) for i in range(rng.randint(1, 3)))
        choices = SCALARS + ([n for n in defined] if not pointers else defined + ["void"])
        base = rng.choice(choices) if choices else "uint8_t"
        if base == "void" and not pointers:
            base = "uint8_t"
        tag = "struct" if base in defined and rng.random() < 0.5 else None
        dims = tuple(rng.randint(1, 4) for _ in range(rng.choice([0, 0, 0, 1, 2])))
        fields.append(C.Field(name, C.TypeRef(base, tag, tuple(sorted(rng.sample(["const", "volatile"],
                                                                                  rng.randint(0, 1)))),
                                              pointers, dims), padding=rng.random() < 0.1))
    return fields


def random_declarations(rng):
    defined = []
    decls = []
    for index in range(rng.randint(1, 5)):
        counter = iter(range(10 ** 6))
        name = f"T{index}"
        decls.append(C.Aggregate("struct", name, tuple(_fields(rng, counter, list(defined), 0))))
        defined.append(name)
    for index in range(rng.randint(0, 2)):
        target = rng.choice(defined)
        decls.append(C.Typedef(f"D{index}", C.TypeRef(target, "struct", (), (C.Pointer(rng.choice([None, 4, 8])),))))
    return decls


def test_fuzz_round_trip_of_generated_declarations():
    rng = random.Random(42)
    for _ in range(ITERATIONS):
        decls = random_declarations(rng)
        text = C.render_declarations(decls)
        again = C.parse_declarations(text)
        assert list(again) == decls, text
        table = TypeTable(again)
        for decl in again:
            if isinstance(decl, C.Aggregate):
                for bits in (32, 64):
                    lay = table.layout(decl.name, bits)
                    assert lay.size % lay.align == 0
                    for member in lay.members:
                        assert 0 <= member.offset and member.offset + member.size <= lay.size
                        if member.bit_width is None:
                            assert member.offset % member.align == 0
                        else:
                            assert member.bit_offset + member.bit_width <= member.size * 8
        for style in ("compat", "portable"):
            rendered = C.render_declarations(decls, style=style, bitness=rng.choice([32, 64]))
            assert C.parse_declarations(rendered)


def test_fuzz_detector_random_bytes():
    rng = random.Random(42)
    prefixes = [b"\x64", b"\x65", b"\x66\x64", b"\x67\x65", b"\x65\x48", b"\x64\x4c", b"\xf0\x64", b"\x48\x65", b""]
    for _ in range(ITERATIONS * 4):
        code = rng.choice(prefixes) + rng.randbytes(rng.randint(0, 16))
        arch = rng.choice(["x86", "x64"])
        access = D.decode_segment_access(code, arch)
        if access is None:
            assert D.detect_peb_access(code, arch) is None
            continue
        assert 1 <= access.length <= min(len(code), D.MAX_INSTRUCTION_LENGTH)
        assert access.segment in ("fs", "gs") and access.width in (1, 2, 4, 8, 16, 32)  # 16/32: SSE/AVX
        assert 0 <= access.displacement < (1 << access.address_size)
        bits = D.arch_bitness(arch)
        reference = D.classify(access, bits, base_value=rng.choice([None, 0, rng.randrange(1 << 32)]))
        if reference is not None:
            assert reference.kind in ("peb_pointer", "teb_pointer", "teb_field")
        assert D.detect_peb_access(code, arch) in (None, "PEB32*", "PEB64*", "TEB32*", "TEB64*")


def test_fuzz_detector_mutated_instructions_and_field_lookup():
    rng = random.Random(42)
    fields = D.TebFields()
    for _ in range(ITERATIONS):
        bits = rng.choice([32, 64])
        code = synth.mutate(rng, synth.random_instruction(rng, bits).code, max_edits=3)
        access = D.decode_segment_access(code, "x86" if bits == 32 else "x64")
        if access is not None:
            D.classify(access, bits, fields=fields)
        offset = rng.choice([rng.randrange(-16, 0x2000), rng.randrange(1 << 64)])
        found = fields.describe(offset, bits)
        if found is not None:
            path, delta = found
            assert path and delta >= 0
            assert 0 <= offset < fields.size(bits)


def test_fuzz_pe_parsers():
    rng = random.Random(42)
    seeds = [synth.build_pe(bits, sections=[synth.SectionSpec(".text", b"\x90" * rng.randint(1, 64))],
                            exports={"dll": "f.dll", "functions": [("A", 1), ("B", "x.y"), (None, 2)]},
                            imports=[("ntdll.dll", ["NtClose"])], subsystem=rng.choice([1, 3]))
             for bits in (32, 64)]
    for _ in range(ITERATIONS):
        built = rng.choice(seeds)
        mapped = rng.random() < 0.5
        data = synth.mutate(rng, built.image if mapped else built.file, max_edits=rng.randint(1, 12))
        try:
            headers = pe.parse_headers(data)
        except ParseError:
            continue
        assert headers.bitness in (32, 64) and len(headers.sections) <= pe.MAX_SECTIONS
        assert len(headers.data_directories) <= 16
        for parse in (pe.parse_exports, pe.parse_imports):
            try:
                result = parse(data, headers, mapped=mapped)
            except ParseError:
                continue
            if parse is pe.parse_imports:
                assert len(result) <= pe.MAX_IMPORT_DESCRIPTORS
                pe.is_kernel_image(headers, result)
            elif result is not None:
                assert len(result.exports) <= pe.MAX_EXPORTS


def test_fuzz_paths_and_verifier():
    rng = random.Random(42)
    table = V.build_table()
    alphabet = "abcXYZ_[]0x19.Ldr"
    names = sorted(V.KNOWN_OFFSETS)
    for _ in range(ITERATIONS):
        path = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        try:
            parse_path(path)
        except ParseError:
            pass
        name = rng.choice(names)
        expected = {path: rng.choice([0, 1, rng.randrange(1 << 16), "x", None])}
        problems = V.verify_offsets(name, expected, table=table)
        assert isinstance(problems, list) and all(isinstance(p, str) for p in problems)


def test_fuzz_symbol_resolution():
    rng = random.Random(42)
    known = P.canonical_names()
    decorations = ["", "_", "__imp_", "__imp__", "j_", "ntdll!", "x!", "@", "@4", "@12", "@1234", "!"]
    for _ in range(ITERATIONS):
        name = rng.choice(known) if rng.random() < 0.7 else "".join(
            rng.choice("NtZwRtlLdr_@!jx0123456789abcXYZ") for _ in range(rng.randint(0, 40)))
        decorated = rng.choice(decorations[:7]) + name + rng.choice(["", "", "@4", "@12", "@1234"])
        result = P.resolve(decorated)
        assert result is None or result in P.PROTOTYPES
        normalized = P.normalize_symbol(decorated)
        assert normalized is None or isinstance(normalized, str)


@pytest.mark.parametrize("seed", range(3))
def test_fuzz_type_table_rejects_cycles_and_unknowns(seed):
    rng = random.Random(42 + seed)
    for _ in range(ITERATIONS // 3):
        count = rng.randint(1, 6)
        text = ""
        for index in range(count):
            target = f"S{rng.randrange(count + 1)}"
            member = f"struct {target} m;" if rng.random() < 0.5 else f"struct {target}* p;"
            text += f"struct S{index} {{ uint8_t a; {member} }};"
        try:
            table = TypeTable.from_text(text)
            for name in table.aggregate_names:
                table.layout(name, 64)
        except ParseError:
            continue


def test_fuzz_pe_directory_parsers():
    import test_core_pe_directories as dirs
    rng = random.Random(42)
    images = []
    for bits in (32, 64):
        probe = synth.build_pe(bits, sections=[dirs.CODE])
        built = synth.build_pe(bits, sections=[dirs.CODE], directories=dirs._directories(bits, probe.rvas[".text"]),
                               imports=[("ntdll.dll", ["NtClose"])], certificate=dirs.CERTIFICATE)
        images += [(built.file, False), (built.image, True)]
    parsers = (pe.parse_exports, pe.parse_imports, pe.parse_delay_imports, pe.parse_tls, pe.parse_load_config,
               pe.parse_debug, pe.parse_exceptions, pe.parse_relocations, pe.parse_resources,
               pe.parse_bound_imports, pe.parse_clr, pe.parse_certificates)
    survived = 0
    for _ in range(ITERATIONS):
        data, mapped = rng.choice(images)
        mutated = synth.mutate(rng, data, max_edits=6)
        try:
            headers = pe.parse_headers(mutated)
        except ParseError:
            continue
        survived += 1
        for parse in parsers:
            try:
                parse(mutated, headers, mapped=mapped)
            except ParseError:
                pass
        pe.image_kind(headers, ())
    assert survived > 100



def test_fuzz_arm64_exception_directory():
    """ARM64 and ARM64EC images: the 8-byte .pdata entries next to the other directories."""
    rng = random.Random(64)
    images = []
    for machine in (0xAA64, 0xA641):
        blob = b"".join(rng.randbytes(8) for _ in range(6))
        built = synth.build_pe(64, machine=machine, imports=[("ntdll.dll", ["NtClose"])],
                               directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(blob), len(blob))})
        images += [(built.file, False), (built.image, True)]
    survived = typed = 0
    for _ in range(ITERATIONS):
        data, mapped = rng.choice(images)
        mutated = synth.mutate(rng, data, max_edits=6)
        try:
            headers = pe.parse_headers(mutated)
            table = pe.parse_exceptions(mutated, headers, mapped=mapped)
        except ParseError:
            continue
        survived += 1
        if table is not None:
            typed += 1
            assert table.entry_size == pe.EXCEPTION_ENTRY_SIZES[headers.machine]
            assert 0 <= table.count <= pe.MAX_EXCEPTION_ENTRIES and table.count <= max(table.declared, 0)
    assert survived > 100 and typed > 50

def test_fuzz_detector_simd_vex_and_lock_prefixes():
    rng = random.Random(7)
    heads = [b"\x64", b"\x65", b"\xf0\x64", b"\x64\xf3", b"\x65\x66", b"\x65\xc5", b"\x65\xc4", b"\x64\xf2\xf0",
             b"\x65\x48\x0f", b"\x64\x0f\x38"]
    for _ in range(ITERATIONS * 4):
        code = rng.choice(heads) + rng.randbytes(rng.randint(0, 14))
        arch = rng.choice(["x86", "x64"])
        access = D.decode_segment_access(code, arch)
        if access is None:
            continue
        assert 1 <= access.length <= min(len(code), D.MAX_INSTRUCTION_LENGTH)
        assert access.width in (1, 2, 4, 8, 16, 32) and access.segment in ("fs", "gs")
        fields = FIELDS_ALL
        for mode in D.MODES:
            D.classify(access, D.arch_bitness(arch), fields=fields, mode=mode,
                       base_value=rng.choice([None, 0, 0x30]), index_value=rng.choice([None, 1]))


FIELDS_ALL = D.SegmentFields()
