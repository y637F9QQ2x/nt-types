"""The PE data-directory parsers, thunk arrays, the on-demand reader and image classification."""

import dataclasses
import struct

import pytest

import synth
from nt_types.core import pe
from nt_types.core.errors import ParseError
from nt_types.core.reader import SourceReader

CODE = synth.SectionSpec(".text", b"\x90" * 0x40 + b"\xc3")
GUID = bytes(range(16))


def _resources():
    """root -> named entry "ICON" -> subdirectory -> id 1033 -> data entry."""
    root = struct.pack("<IIHHHH", 0, 0, 4, 0, 1, 0)
    name_at = 0x40
    sub_at = 0x20
    data_at = 0x60
    root += struct.pack("<II", 0x80000000 | name_at, 0x80000000 | sub_at)
    blob = bytearray(root.ljust(sub_at, b"\x00"))
    blob += struct.pack("<IIHHHH", 0, 0, 4, 0, 0, 1) + struct.pack("<II", 1033, data_at)
    blob = blob.ljust(name_at, b"\x00")
    blob += struct.pack("<H", 4) + "ICON".encode("utf-16-le")
    blob = blob.ljust(data_at, b"\x00")
    blob += struct.pack("<IIII", 0x1234, 0x20, 1252, 0)
    return bytes(blob)


def _directories(bits, code_rva):
    word = 8 if bits == 64 else 4
    pack = (lambda v: struct.pack("<Q", v)) if bits == 64 else (lambda v: struct.pack("<I", v))

    def build(put, image_base):
        dirs = {}
        callbacks = put(pack(image_base + code_rva) + pack(image_base + code_rva + 4) + pack(0), word)
        index_rva = put(bytes(4))
        tls = pack(image_base + code_rva) + pack(image_base + code_rva + 8) + pack(image_base + index_rva) \
            + pack(image_base + callbacks) + struct.pack("<II", 0, 0x00300000)
        dirs[pe.DIRECTORY_TLS] = (put(tls, word), len(tls))
        config_size = 0x94 if bits == 64 else 0x5C
        config = bytearray(config_size)
        struct.pack_into("<I", config, 0, config_size)
        cookie_at = 0x58 if bits == 64 else 0x3C
        config[cookie_at:cookie_at + word] = pack(image_base + index_rva)
        struct.pack_into("<I", config, 0x90 if bits == 64 else 0x58, 0x10500)
        dirs[pe.DIRECTORY_LOAD_CONFIG] = (put(bytes(config), 8), 0x40)  # the directory size is not the Size field
        rsds = struct.pack("<I", 0x53445352) + GUID + struct.pack("<I", 7) + b"C:\\pdb\\demo.pdb\x00"
        rsds_rva = put(rsds)
        debug = struct.pack("<IIHHIIII", 0, 0x5EED, 0, 0, 2, len(rsds), rsds_rva, 0)
        debug += struct.pack("<IIHHIIII", 0, 0x5EED, 0, 0, 13, 0x10, 0, 0)  # POGO without data
        dirs[pe.DIRECTORY_DEBUG] = (put(debug), len(debug))
        if bits == 64:
            pdata = struct.pack("<III", code_rva, code_rva + 0x10, code_rva) * 2
            dirs[pe.DIRECTORY_EXCEPTION] = (put(pdata), len(pdata))
        relocs = struct.pack("<IIHH", code_rva, 12, 0xA000, 0x3008) + struct.pack("<II", code_rva, 3)
        dirs[pe.DIRECTORY_BASERELOC] = (put(relocs), len(relocs))
        resources = _resources()
        dirs[pe.DIRECTORY_RESOURCE] = (put(resources), len(resources))
        dll = put(b"late.dll\x00", 1)
        hint = put(struct.pack("<H", 3) + b"LateFn\x00", 2)
        lookup = put(pack(hint) + pack((1 << (bits - 1)) | 9) + pack(0), word)
        iat = put(pack(0) * 3, word)
        handle = put(pack(0), word)
        delay = struct.pack("<IIIIIIII", 1, dll, handle, iat, lookup, 0, 0, 0) + bytes(32)
        dirs[pe.DIRECTORY_DELAY_IMPORT] = (put(delay), len(delay))
        bound = struct.pack("<IHH", 0x1111, 24, 1) + struct.pack("<IHH", 0x2222, 34, 0) + bytes(8)
        bound += b"bound.dll\x00" + b"forward.dll\x00"
        dirs[pe.DIRECTORY_BOUND_IMPORT] = (put(bound), len(bound))
        clr = bytearray(0x48)
        struct.pack_into("<IHHIIII", clr, 0, 0x48, 2, 5, 0x3000, 0x100, 1, 0x06000001)
        dirs[pe.DIRECTORY_CLR] = (put(bytes(clr)), 0x48)
        return dirs
    return build


CERTIFICATE = struct.pack("<IHH", 12, 0x200, 2) + b"\xaa" * 4 + bytes(4) + struct.pack("<IHH", 10, 0x200, 1) + b"bb"


@pytest.fixture(params=[32, 64])
def image(request):
    bits = request.param
    probe = synth.build_pe(bits, sections=[CODE])
    built = synth.build_pe(bits, sections=[CODE], directories=_directories(bits, probe.rvas[".text"]),
                           imports=[("ntdll.dll", ["NtClose", "RtlFreeHeap"])],
                           ordinal_imports=[("ws2_32.dll", 115)], certificate=CERTIFICATE)
    return built


@pytest.mark.parametrize("mapped", [False, True])
def test_every_directory(image, mapped):
    data = image.image if mapped else image.file
    headers = pe.parse_headers(data)
    bits = headers.bitness
    imports = pe.parse_imports(data, headers, mapped=mapped)
    ntdll, ws2 = imports
    assert [(t.name, t.hint, t.ordinal) for t in ntdll.thunks] == [("NtClose", 7, None), ("RtlFreeHeap", 7, None)]
    assert ws2.thunks[0].ordinal == 115 and ws2.thunks[0].name is None
    assert ntdll.name_offset is not None and ntdll.thunks[1].slot_rva == ntdll.first_thunk + bits // 8
    assert all(t.slot_offset == headers.rva_to_offset(t.slot_rva, mapped=mapped) for t in ntdll.thunks)
    assert ntdll.thunks[0].hint_name_offset is not None and ntdll.thunks[0].lookup_offset is not None

    tls = pe.parse_tls(data, headers, mapped=mapped)
    code = headers.image_base + image.rvas[".text"]
    assert tls.callbacks == (code, code + 4) and tls.callbacks_offset is not None
    config = pe.parse_load_config(data, headers, mapped=mapped)
    assert config.size == (0x94 if bits == 64 else 0x5C)
    assert config.get("GuardFlags") == 0x10500 and config.get("SecurityCookie") is not None
    assert config.get("GuardEHContinuationTable") is None  # past the Size field
    debug = pe.parse_debug(data, headers, mapped=mapped)
    assert [e.type for e in debug] == [2, 13]
    cv = debug[0].codeview
    assert cv.pdb_name == "C:\\pdb\\demo.pdb" and cv.age == 7
    assert cv.guid == "03020100-0504-0706-0809-0A0B0C0D0E0F"
    assert debug[1].codeview is None and debug[1].data_offset is None
    table = pe.parse_exceptions(data, headers, mapped=mapped)
    assert (table.count if table else None) == (2 if bits == 64 else None)
    relocs = pe.parse_relocations(data, headers, mapped=mapped)
    assert [(b.page_rva, b.entry_count) for b in relocs] == [(image.rvas[".text"], 2)]  # malformed tail dropped
    tree = pe.parse_resources(data, headers, mapped=mapped)
    assert [d.path for d in tree.data] == [("ICON", 1033)] and tree.data[0].rva == 0x1234
    assert [s[2] for s in tree.strings] == ["ICON"] and len(tree.directories) == 2
    delay = pe.parse_delay_imports(data, headers, mapped=mapped)
    assert len(delay) == 1 and delay[0].dll_name == "late.dll" and delay[0].rva_based
    assert [(t.name, t.ordinal) for t in delay[0].thunks] == [("LateFn", None), (None, 9)]
    bound = pe.parse_bound_imports(data, headers, mapped=mapped)
    assert [(b.module, b.forwarder_refs) for b in bound] == [("bound.dll", 1)]
    clr = pe.parse_clr(data, headers, mapped=mapped)
    assert (clr.size, clr.flags, clr.metadata_rva) == (0x48, 1, 0x3000)
    certificates = pe.parse_certificates(data, headers, mapped=mapped)
    if mapped:
        assert certificates == ()  # a file offset: not part of the memory image
    else:
        assert [(c.length, c.type) for c in certificates] == [(12, 2), (10, 1)]


def test_absent_directories():
    built = synth.build_pe(64)
    headers = pe.parse_headers(built.file)
    for parse in (pe.parse_tls, pe.parse_load_config, pe.parse_exceptions, pe.parse_resources, pe.parse_clr):
        assert parse(built.file, headers, mapped=False) is None
    for parse in (pe.parse_debug, pe.parse_relocations, pe.parse_delay_imports, pe.parse_bound_imports,
                  pe.parse_certificates):
        assert parse(built.file, headers, mapped=False) == ()
    x86 = synth.build_pe(32, directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(bytes(12)), 12)})
    assert pe.parse_exceptions(x86.file, pe.parse_headers(x86.file), mapped=False) is None  # x64 only


@pytest.mark.parametrize("index, parse", [
    (pe.DIRECTORY_TLS, pe.parse_tls), (pe.DIRECTORY_LOAD_CONFIG, pe.parse_load_config),
    (pe.DIRECTORY_DEBUG, pe.parse_debug), (pe.DIRECTORY_RESOURCE, pe.parse_resources),
    (pe.DIRECTORY_BASERELOC, pe.parse_relocations), (pe.DIRECTORY_DELAY_IMPORT, pe.parse_delay_imports),
    (pe.DIRECTORY_BOUND_IMPORT, pe.parse_bound_imports), (pe.DIRECTORY_CLR, pe.parse_clr),
    (pe.DIRECTORY_EXCEPTION, pe.parse_exceptions),
])
def test_directories_not_backed_by_the_input(index, parse):
    built = synth.build_pe(64)
    headers = pe.parse_headers(built.file)
    directories = list(headers.directory(i) for i in range(16))
    directories[index] = (0x7FFFFFF0, 0x40)
    moved = dataclasses.replace(headers, data_directories=tuple(directories))
    with pytest.raises(ParseError, match="not backed"):
        parse(built.file, moved, mapped=False)


def test_malformed_entries_are_skipped():
    built = synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_LOAD_CONFIG: (put(struct.pack("<I", 4)), 4)})
    headers = pe.parse_headers(built.file)
    with pytest.raises(ParseError, match="too small"):
        pe.parse_load_config(built.file, headers, mapped=False)
    certificates = synth.build_pe(64, certificate=struct.pack("<IHH", 4, 0x200, 2))
    assert pe.parse_certificates(certificates.file, pe.parse_headers(certificates.file), mapped=False) == ()
    far = dataclasses.replace(headers, data_directories=tuple(
        (0x7FFFFFF0, 8) if i == pe.DIRECTORY_SECURITY else headers.directory(i) for i in range(16)))
    with pytest.raises(ParseError, match="certificate"):
        pe.parse_certificates(built.file, far, mapped=False)


def test_resource_tree_loops_and_caps(monkeypatch):
    # a directory whose only entry points back at itself
    loop = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 1, 0x80000000)
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_RESOURCE: (put(loop), len(loop))})
    tree = pe.parse_resources(built.file, pe.parse_headers(built.file), mapped=False)
    assert len(tree.directories) == 1 and tree.data == ()
    monkeypatch.setattr(pe, "MAX_RESOURCE_NODES", 1)
    with pytest.raises(ParseError, match="nodes"):
        pe.parse_resources(built.file, pe.parse_headers(built.file), mapped=False)


def test_va_based_delay_descriptor_and_unreadable_tls_callbacks():
    def build(put, image_base):
        dll = put(b"old.dll\x00", 1)
        hint = put(struct.pack("<H", 0) + b"Fn\x00", 2)
        lookup = put(struct.pack("<II", hint, 0))
        iat = put(bytes(8))
        delay = struct.pack("<IIIIIIII", 0, image_base + dll, 0, image_base + iat, image_base + lookup, 0, 0, 0)
        tls = struct.pack("<IIIIII", 0, 0, 0, 0x7FFFFFF0, 0, 0)  # callbacks VA outside the image
        return {pe.DIRECTORY_DELAY_IMPORT: (put(delay + bytes(32)), 64), pe.DIRECTORY_TLS: (put(tls), 24)}
    built = synth.build_pe(32, directories=build)
    headers = pe.parse_headers(built.file)
    delay = pe.parse_delay_imports(built.file, headers, mapped=False)
    assert delay[0].dll_name == "old.dll" and not delay[0].rva_based and delay[0].thunks[0].name == "Fn"
    tls = pe.parse_tls(built.file, headers, mapped=False)
    assert tls.callbacks_offset is None and tls.callbacks == ()


def test_memory_image_lookup_table_is_preferred_to_the_iat():
    built = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose"])])
    image = bytearray(built.image)
    headers = pe.parse_headers(bytes(image))
    descriptor = pe.parse_imports(bytes(image), headers, mapped=True)[0]
    struct.pack_into("<Q", image, descriptor.first_thunk, 0x7FFE12345678)  # the loader resolved the IAT slot
    again = pe.parse_imports(bytes(image), headers, mapped=True)[0]
    assert again.thunks[0].name == "NtClose"
    struct.pack_into("<I", image, descriptor.offset, 0)  # no OriginalFirstThunk: a mapped IAT names nothing
    assert pe.parse_imports(bytes(image), headers, mapped=True)[0].thunks == ()


def test_loader_section_size_rule():
    built = synth.build_pe(64, sections=[synth.SectionSpec(".text", b"\x90" * 0x10)])
    file = bytearray(built.file)
    headers = pe.parse_headers(bytes(file))
    section = headers.sections[0]
    struct.pack_into("<I", file, section.header_offset + 8, 0x2000)  # VirtualSize
    struct.pack_into("<I", file, section.header_offset + 16, 0x10)  # SizeOfRawData, unaligned
    headers = pe.parse_headers(bytes(file))
    va = section.virtual_address
    assert headers.rva_to_offset(va + 0x1FF, mapped=False) == section.raw_offset + 0x1FF  # rounded up to 0x200
    assert headers.rva_to_offset(va + 0x200, mapped=False) is None  # zero-filled by the loader
    assert headers.rva_to_offset(va + 0x1FFF, mapped=False) is None
    struct.pack_into("<I", file, section.header_offset + 8, 0)  # VirtualSize 0: SizeOfRawData decides
    headers = pe.parse_headers(bytes(file))
    assert headers.rva_to_offset(va + 0xF, mapped=False) == section.raw_offset + 0xF
    assert headers.va_to_rva(headers.image_base + 0x10) == 0x10 and headers.va_to_rva(0) is None
    assert headers.headers_end == headers.section_table_offset + 40 and headers.pointer_size == 8


def test_image_kind():
    def kind(**kwargs):
        built = synth.build_pe(64, **kwargs)
        headers = pe.parse_headers(built.file)
        return pe.image_kind(headers, pe.parse_imports(built.file, headers, mapped=False))

    assert kind() == "user"
    assert kind(subsystem=1, imports=[("ntdll.dll", ["NtClose"])]) == "user"
    assert kind(subsystem=1) == "kernel"
    assert kind(subsystem=3, imports=[("HAL.dll", ["x"])]) == "kernel"  # a kernel import decides
    assert kind(subsystem=10) == kind(subsystem=12) == kind(subsystem=16) == "no_teb"


class _Gapped:
    """A memory image with an unreadable page: what Binary Ninja returns for unmapped memory."""

    def __init__(self, data, gap):
        self.data, self.gap, self.calls = data, gap, 0

    def __call__(self, offset, length):
        self.calls += 1
        out = self.data[offset:offset + length]
        if offset <= self.gap < offset + length:
            out = out[:self.gap - offset]
        return out


def test_source_reader_reads_on_demand_and_respects_gaps():
    built = synth.build_pe(64, sections=[CODE, synth.SectionSpec(".data", b"D" * 0x3000)],
                           imports=[("ntdll.dll", ["NtClose"])])
    data_rva = pe.parse_headers(built.image).sections[1].virtual_address
    source = _Gapped(built.image, data_rva + 0x1000)
    reader = SourceReader(source, len(built.image))
    headers = pe.parse_headers(reader)
    assert headers.sections[1].name == ".data"
    imports = pe.parse_imports(reader, headers, mapped=True)
    assert imports[0].thunks[0].name == "NtClose"  # .rdata lies after the gap and is still readable
    assert reader.has(data_rva, 0x1000) and not reader.has(data_rva, 0x1001)
    with pytest.raises(ParseError, match="not readable"):
        reader.u32(data_rva + 0xFFE)
    with pytest.raises(ParseError, match="outside"):
        reader.u8(len(built.image))
    calls = source.calls
    reader.u16(0)
    assert source.calls == calls  # cached


def test_source_reader_edge_cases(monkeypatch):
    page = SourceReader.PAGE
    blob = b"A" * (page - 2) + b"BC\x00" + b"D" * 10
    reader = SourceReader(lambda o, n: blob[o:o + n], len(blob))
    assert reader.cstring(page - 2, 16) == b"BC"  # across a page boundary
    assert reader.bytes_at(page - 1, 3) == b"C\x00D"
    assert (reader.u8(0), reader.u16(0), reader.i32(0), reader.u64(0), reader.uint(0, 2)) == (
        0x41, 0x4141, 0x41414141, 0x4141414141414141, 0x4141)
    with pytest.raises(ValueError):
        reader.uint(0, 3)
    with pytest.raises(ParseError, match="unterminated"):
        reader.cstring(page + 1, 4)
    with pytest.raises(ParseError, match="outside"):
        reader.cstring(len(blob), 4)
    short = SourceReader(lambda o, n: b"\x00" * min(n, 4), 64)
    with pytest.raises(ParseError, match="unterminated"):
        short.cstring(8, 4)

    def broken(offset, length):
        raise RuntimeError("device gone")
    with pytest.raises(ParseError, match="device gone"):
        SourceReader(broken, 16).u8(0)
    with pytest.raises(TypeError):
        SourceReader(None, 1)
    with pytest.raises(ValueError):
        SourceReader(lambda o, n: b"", -1)
    monkeypatch.setattr(SourceReader, "MAX_CACHED_PAGES", 1)
    many = SourceReader(lambda o, n: bytes(n), 4 * page)
    assert many.u8(0) == 0 and many.u8(3 * page) == 0 and many.u8(page) == 0
    assert SourceReader(lambda o, n: None, 8).has(0, 1) is False
    assert not reader.has(-1, 1) and not reader.has(0, -1)
