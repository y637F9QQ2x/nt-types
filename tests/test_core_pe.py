import dataclasses
import os
import struct
import time

import pytest

import synth
from nt_types.core import pe
from nt_types.core.errors import ParseError
from nt_types.core.verifier import KNOWN_OFFSETS

EXPORTS = {"dll": "demo.dll", "base": 5,
           "functions": [("Alpha", 0x10), (None, 0x20), ("Gamma", 0x21), ("Fwd", "ntdll.NtClose")]}
IMPORTS = [("ntdll.dll", ["NtClose", "RtlInitUnicodeString"]), ("KERNEL32.dll", ["Sleep"])]
SECTIONS = [synth.SectionSpec(".text", b"\x90" * 0x30 + b"\xc3"), synth.SectionSpec(".data", b"D" * 0x2345, 0xC0000040)]


@pytest.fixture(params=[32, 64])
def built(request):
    return synth.build_pe(request.param, sections=SECTIONS, exports=EXPORTS, imports=IMPORTS)


@pytest.mark.parametrize("mapped", [False, True])
def test_round_trip_through_the_builder(built, mapped):
    data = built.image if mapped else built.file
    headers = pe.parse_headers(data)
    assert headers.bitness == built.bitness and headers.nt_offset == built.nt_offset
    assert headers.machine == (0x8664 if built.bitness == 64 else 0x14C)
    assert [s.name for s in headers.sections] == [".text", ".data", ".rdata"]
    assert headers.image_base == (0x180000000 if built.bitness == 64 else 0x10000000)
    assert headers.entry_point == built.rvas[".text"] and headers.size_of_image == len(built.image)
    assert headers.subsystem == 3 and len(headers.data_directories) == 16
    assert headers.section_table_offset == built.nt_offset + 24 + headers.optional_size
    exports = pe.parse_exports(data, headers, mapped=mapped)
    assert exports.dll_name == "demo.dll" and exports.ordinal_base == 5 and exports.number_of_functions == 4
    assert [(e.ordinal, e.name, e.forwarder) for e in exports.exports] == [
        (5, "Alpha", None), (6, None, None), (7, "Gamma", None), (8, "Fwd", "ntdll.NtClose")]
    assert exports.by_name("Alpha").rva == built.export_rvas["Alpha"] and exports.by_name("Nope") is None
    imports = pe.parse_imports(data, headers, mapped=mapped)
    assert [d.dll_name for d in imports] == ["ntdll.dll", "KERNEL32.dll"]
    assert all(d.first_thunk and d.original_first_thunk for d in imports)
    assert not pe.is_kernel_image(headers, imports)


def test_offsets_agree_with_the_bundled_structures():
    for bits in (32, 64):
        built = synth.build_pe(bits)
        headers = pe.parse_headers(built.file)
        nt = KNOWN_OFFSETS[f"IMAGE_NT_HEADERS{bits}"]
        assert headers.optional_offset - headers.nt_offset == nt["OptionalHeader"]
        assert struct.unpack_from("<I", built.file, headers.nt_offset + nt["OptionalHeader.SizeOfImage"])[0] == \
            headers.size_of_image
        directories = headers.nt_offset + nt["OptionalHeader.DataDirectory"]
        assert struct.unpack_from("<I", built.file, directories - 4)[0] == 16


def test_rva_to_offset():
    built = synth.build_pe(64, sections=SECTIONS, exports=EXPORTS)
    headers = pe.parse_headers(built.file)
    text, data = headers.sections[0], headers.sections[1]
    assert headers.rva_to_offset(0x10, mapped=False) == 0x10  # inside the headers
    assert headers.rva_to_offset(text.virtual_address + 5, mapped=False) == text.raw_offset + 5
    assert headers.rva_to_offset(data.virtual_address + data.raw_size, mapped=False) is None  # past the raw data
    assert headers.rva_to_offset(0x7FFFFFFF, mapped=False) is None
    assert headers.rva_to_offset(-1, mapped=False) is None and headers.rva_to_offset(-1, mapped=True) is None
    assert headers.rva_to_offset(0x5000, mapped=True) == 0x5000
    assert headers.directory(0) != (0, 0) and headers.directory(99) == (0, 0) and headers.directory(-1) == (0, 0)


def test_unaligned_raw_offsets_are_rounded_down_like_the_loader():
    built = synth.build_pe(32)
    file = bytearray(built.file)
    headers = pe.parse_headers(file)
    section = headers.sections[0]
    struct.pack_into("<I", file, section.header_offset + 20, section.raw_offset + 0x10)
    moved = pe.parse_headers(bytes(file))
    assert moved.rva_to_offset(section.virtual_address, mapped=False) == section.raw_offset
    struct.pack_into("<I", file, headers.optional_offset + 0x24, 0x10)  # FileAlignment below 0x200
    small = pe.parse_headers(bytes(file))
    assert small.rva_to_offset(section.virtual_address, mapped=False) == section.raw_offset + 0x10


def test_images_without_exports_or_imports():
    built = synth.build_pe(64)
    headers = pe.parse_headers(built.file)
    assert pe.parse_exports(built.file, headers, mapped=False) is None
    assert pe.parse_imports(built.file, headers, mapped=False) == ()


def test_kernel_image_heuristic():
    driver = synth.build_pe(64, subsystem=1, imports=[("ntoskrnl.exe", ["IoCreateDevice"]), ("HAL.dll", ["x"])])
    headers = pe.parse_headers(driver.file)
    assert pe.is_kernel_image(headers, pe.parse_imports(driver.file, headers, mapped=False))
    native_user = synth.build_pe(64, subsystem=1, imports=[("ntdll.dll", ["NtClose"])])
    headers = pe.parse_headers(native_user.file)
    assert not pe.is_kernel_image(headers, pe.parse_imports(native_user.file, headers, mapped=False))
    standalone = synth.build_pe(64, subsystem=1)
    assert pe.is_kernel_image(pe.parse_headers(standalone.file), ())


def patched(data, offset, fmt, value):
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, value)
    return bytes(out)


@pytest.mark.parametrize("change, message", [
    (lambda b, h: b[:0x3F], "shorter than a DOS header"),
    (lambda b, h: b"ZM" + b[2:], "no MZ signature"),
    (lambda b, h: patched(b, 0x3C, "<i", -4), "out of range"),
    (lambda b, h: patched(b, 0x3C, "<i", 0x10000001), "out of range"),
    (lambda b, h: patched(b, 0x3C, "<i", len(b)), "outside"),
    (lambda b, h: patched(b, h.nt_offset, "<I", 0x4551), "no PE signature"),
    (lambda b, h: patched(b, h.nt_offset + 6, "<H", 97), "97 sections"),
    (lambda b, h: patched(b, h.nt_offset + 6, "<H", 90), "section table"),
    (lambda b, h: patched(b, h.optional_offset, "<H", 0x107), "magic 0x107"),
    (lambda b, h: patched(b, h.nt_offset + 20, "<H", 0x10), "smaller than"),
    (lambda b, h: b[:h.optional_offset + 0x20], "outside"),
])
def test_malformed_headers(change, message):
    built = synth.build_pe(64)
    headers = pe.parse_headers(built.file)
    with pytest.raises(ParseError, match=message):
        pe.parse_headers(change(built.file, headers))


def test_data_directory_count_is_bounded_by_the_optional_header():
    built = synth.build_pe(64, exports=EXPORTS)
    headers = pe.parse_headers(built.file)
    few = pe.parse_headers(patched(built.file, headers.optional_offset + 0x6C, "<I", 1))
    assert len(few.data_directories) == 1
    many = pe.parse_headers(patched(built.file, headers.optional_offset + 0x6C, "<I", 0xFFFFFFFF))
    assert len(many.data_directories) == 16


def test_malformed_export_directory():
    built = synth.build_pe(64, exports=EXPORTS)
    headers = pe.parse_headers(built.file)
    rva, _size = headers.directory(pe.DIRECTORY_EXPORT)
    at = headers.rva_to_offset(rva, mapped=False)
    with pytest.raises(ParseError, match="cap"):
        pe.parse_exports(patched(built.file, at + 0x14, "<I", 0x10001), headers, mapped=False)
    with pytest.raises(ParseError, match="export address table"):
        pe.parse_exports(patched(built.file, at + 0x1C, "<I", 0x7FFFFFF0), headers, mapped=False)
    with pytest.raises(ParseError, match="name tables"):
        pe.parse_exports(patched(built.file, at + 0x20, "<I", 0x7FFFFFF0), headers, mapped=False)
    with pytest.raises(ParseError, match="export address table"):
        pe.parse_exports(patched(built.file, at + 0x14, "<I", 0xFFFF), headers, mapped=False)
    moved = dataclasses.replace(headers, data_directories=((0x7FFFFFF0, 40),))
    with pytest.raises(ParseError, match="not backed"):
        pe.parse_exports(built.file, moved, mapped=False)
    # out-of-range ordinals and unreadable names are skipped, not fatal
    ordinals = headers.rva_to_offset(struct.unpack_from("<I", built.file, at + 0x24)[0], mapped=False)
    lenient = pe.parse_exports(patched(built.file, ordinals, "<H", 0x7777), headers, mapped=False)
    assert [e.name for e in lenient.exports].count(None) == 2
    names = headers.rva_to_offset(struct.unpack_from("<I", built.file, at + 0x20)[0], mapped=False)
    lenient = pe.parse_exports(patched(built.file, names, "<I", 0x7FFFFFF0), headers, mapped=False)
    assert len([e for e in lenient.exports if e.name]) == 2


def test_malformed_import_directory():
    built = synth.build_pe(32, imports=IMPORTS)
    headers = pe.parse_headers(built.file)
    rva, _size = headers.directory(pe.DIRECTORY_IMPORT)
    moved = dataclasses.replace(headers, data_directories=((0, 0), (0x7FFFFFF0, 20)))
    with pytest.raises(ParseError, match="not backed"):
        pe.parse_imports(built.file, moved, mapped=False)
    at = headers.rva_to_offset(rva, mapped=False)
    unterminated = bytearray(built.file[:at]) + b"\x01" * 20 * 3
    with pytest.raises(ParseError, match="terminator"):
        pe.parse_imports(bytes(unterminated), headers, mapped=False)
    # a descriptor whose name is unreadable keeps its slot with dll_name None
    lenient = pe.parse_imports(patched(built.file, at + 12, "<I", 0x7FFFFFF0), headers, mapped=False)
    assert lenient[0].dll_name is None and lenient[1].dll_name == "KERNEL32.dll"


def test_import_descriptor_cap(monkeypatch):
    built = synth.build_pe(64, imports=IMPORTS)
    headers = pe.parse_headers(built.file)
    monkeypatch.setattr(pe, "MAX_IMPORT_DESCRIPTORS", 1)
    with pytest.raises(ParseError, match="more than 1 import descriptors"):
        pe.parse_imports(built.file, headers, mapped=False)


@pytest.mark.parametrize("bits", [32, 64])
def test_thunks_shared_by_every_descriptor_are_capped_in_total(bits):
    """4096 descriptors x one 16384-entry lookup table would be 67 million thunks from about 213 KB."""
    built = synth.build_shared_thunk_pe(bits)
    headers = pe.parse_headers(built.file)
    started = time.monotonic()
    with pytest.raises(ParseError, match=f"more than {pe.MAX_TOTAL_THUNKS} imported functions"):
        pe.parse_imports(built.file, headers, mapped=False)
    if os.environ.get("NT_TYPES_PERF"):  # wall-clock bound only on request: shared CI runners are slow
        assert time.monotonic() - started < 30  # an algorithmic bound, not a benchmark
    names = pe.parse_imports(built.file, headers, mapped=False, thunks=False)
    assert len(names) == 4096 and all(d.thunks == () and d.dll_name == "user32.dll" for d in names)
    assert pe.image_kind(headers, names) == "user"


def test_delay_thunks_shared_by_every_descriptor_are_capped_in_total():
    built = synth.build_shared_thunk_pe(64, delay=True)
    headers = pe.parse_headers(built.file)
    started = time.monotonic()
    with pytest.raises(ParseError, match=f"more than {pe.MAX_TOTAL_THUNKS} imported functions"):
        pe.parse_delay_imports(built.file, headers, mapped=False)
    if os.environ.get("NT_TYPES_PERF"):
        assert time.monotonic() - started < 30


def test_ordinary_imports_are_unchanged_by_the_total_cap(built, monkeypatch):
    headers = pe.parse_headers(built.file)
    full = pe.parse_imports(built.file, headers, mapped=False)
    assert [[t.name for t in d.thunks] for d in full] == [["NtClose", "RtlInitUnicodeString"], ["Sleep"]]
    assert pe.parse_imports(built.file, headers, mapped=False, thunks=False) == tuple(
        dataclasses.replace(d, thunks=()) for d in full)
    monkeypatch.setattr(pe, "MAX_TOTAL_THUNKS", 3)  # the cap counts the thunks of every descriptor together
    assert pe.parse_imports(built.file, headers, mapped=False) == full
    monkeypatch.setattr(pe, "MAX_TOTAL_THUNKS", 2)
    with pytest.raises(ParseError, match="more than 2 imported functions"):
        pe.parse_imports(built.file, headers, mapped=False)
    assert len(pe.parse_imports(built.file, headers, mapped=False, thunks=False)) == 2


def test_input_cap_and_types(monkeypatch):
    built = synth.build_pe(32)
    assert pe.parse_headers(bytearray(built.file)).bitness == 32
    assert pe.parse_headers(memoryview(built.file)).bitness == 32
    with pytest.raises(TypeError):
        pe.parse_headers("MZ")
    monkeypatch.setattr(pe, "MAX_INPUT", 0x100)
    with pytest.raises(ParseError, match="hard cap"):
        pe.parse_headers(bytes(0x101))
