"""The PE data-directory parsers, thunk arrays, the on-demand reader and image classification."""

import dataclasses
import struct
import tracemalloc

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


def _named_entries(name_offsets, string_blob, string_at):
    """A root directory whose named entries point at ``name_offsets`` and all at one data entry."""
    count = len(name_offsets)
    data_at = 16 + 8 * count
    root = struct.pack("<IIHHHH", 0, 0, 4, 0, count, 0)
    root += b"".join(struct.pack("<II", 0x80000000 | offset, data_at) for offset in name_offsets)
    root += struct.pack("<IIII", 0x1234, 0x10, 0, 0)
    assert len(root) <= string_at
    return root.ljust(string_at, b"\x00") + string_blob


def test_a_resource_name_shared_by_every_entry_is_decoded_once():
    count = pe.MAX_RESOURCE_NODES - 1  # the most entries one directory may have
    string_at = 16 + 8 * count + 16
    blob = _named_entries([string_at] * count, struct.pack("<H", 0xFFFF) + b"\xff" * 0x1FFFE, string_at)
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_RESOURCE: (put(blob), len(blob))})
    headers = pe.parse_headers(built.file)
    tracemalloc.start()
    try:
        tree = pe.parse_resources(built.file, headers, mapped=False)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(tree.strings) == 1 and tree.strings[0][1] == 0xFFFF  # each offset appears once
    assert len(tree.strings[0][2]) == 0xFFFF and len(tree.data) == 1 and tree.data[0].path == (tree.strings[0][2],)
    assert peak < 32 * 1024 * 1024  # one 64 Ki-character string, not 16383 of them (2 GB)


def test_resource_names_at_overlapping_offsets_are_capped():
    count = pe.MAX_RESOURCE_NODES - 1
    string_at = 16 + 8 * count + 16
    region = b"\xff" * (2 * count + 2 + 0x1FFFE)  # every even offset reads another 65535-character name
    blob = _named_entries([string_at + 2 * i for i in range(count)], region, string_at)
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_RESOURCE: (put(blob), len(blob))})
    with pytest.raises(ParseError, match=f"more than {pe.MAX_RESOURCE_STRING_CHARS} characters"):
        pe.parse_resources(built.file, pe.parse_headers(built.file), mapped=False)


def _bound(put, entries, size=None, tail=b""):
    blob = b"".join(entries) + tail
    return {pe.DIRECTORY_BOUND_IMPORT: (put(blob), len(blob) if size is None else size)}


def test_bound_import_forwarder_counts_are_checked():
    # an 8-byte directory claiming 65535 forwarder references
    lone = synth.build_pe(64, directories=lambda put, base: _bound(put, [struct.pack("<IHH", 1, 0, 0xFFFF)]))
    assert [b.forwarder_refs for b in pe.parse_bound_imports(lone.file, pe.parse_headers(lone.file),
                                                             mapped=False)] == [0]
    # a well-formed directory: two references and the terminator
    names = b"bound.dll\x00one.dll\x00two.dll\x00"
    entries = [struct.pack("<IHH", 0x1111, 32, 2), struct.pack("<IHH", 0x2222, 42, 0),
               struct.pack("<IHH", 0x3333, 50, 0), bytes(8)]
    good = synth.build_pe(64, directories=lambda put, base: _bound(put, entries, tail=names))
    parsed = pe.parse_bound_imports(good.file, pe.parse_headers(good.file), mapped=False)
    assert [(b.module, b.forwarder_refs) for b in parsed] == [("bound.dll", 2)]
    # descriptors beyond the directory's Size are not parsed
    two = [struct.pack("<IHH", 0x1111, 24, 0), struct.pack("<IHH", 0x2222, 34, 0), bytes(8)]
    cut = synth.build_pe(64, directories=lambda put, base: _bound(put, two, size=8,
                                                                  tail=b"bound.dll\x00forward.dll\x00"))
    assert [b.module for b in pe.parse_bound_imports(cut.file, pe.parse_headers(cut.file), mapped=False)] == [
        "bound.dll"]
    # references that would run past the directory are cut to what it holds
    over = [struct.pack("<IHH", 0x1111, 24, 5), struct.pack("<IHH", 0x2222, 34, 0)]
    short = synth.build_pe(64, directories=lambda put, base: _bound(put, over, size=16,
                                                                    tail=bytes(8) + b"bound.dll\x00"))
    assert [b.forwarder_refs for b in pe.parse_bound_imports(short.file, pe.parse_headers(short.file),
                                                             mapped=False)] == [1]


def test_exception_table_keeps_exactly_the_readable_prefix():
    entries = 1001
    built = synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_EXCEPTION: (put(struct.pack("<III", 0x1000, 0x1010, 0x1000) * entries), 12 * entries)})
    headers = pe.parse_headers(built.image)
    full = pe.parse_exceptions(built.image, headers, mapped=True)
    assert full.count == entries  # a fully readable table is unchanged
    gap = full.offset + 12 * 1000  # one entry short of the table: the rest of that page is unreadable
    reader = SourceReader(_Gapped(built.image, gap), len(built.image))
    assert pe.parse_exceptions(reader, headers, mapped=True).count == 1000  # halving would keep only 500


def test_va_based_delay_descriptor_and_unreadable_tls_callbacks():
    def build(put, image_base):
        dll = put(b"old.dll\x00", 1)
        hint = put(struct.pack("<H", 0) + b"Fn\x00", 2)
        lookup = put(struct.pack("<II", image_base + hint, 0))  # the old format's name table holds VAs too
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


# --------------------------------------------------------------------------- hostile sizes and section counts


class _CountingZeros:
    """A memory image followed by zero-filled pages (a section with a huge VirtualSize), counting reads."""

    def __init__(self, data):
        self.data, self.calls = data, 0

    def __call__(self, offset, length):
        self.calls += 1
        return (self.data[offset:offset + length] + bytes(length))[:length]


def test_a_huge_exception_directory_is_walked_once_and_capped():
    span = 64 * 1024 * 1024
    built = synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_EXCEPTION: (put(struct.pack("<III", 0x1000, 0x1010, 0x1000)), span)})
    headers = pe.parse_headers(built.image)
    source = _CountingZeros(built.image)
    table = pe.parse_exceptions(SourceReader(source, span), headers, mapped=True)
    assert table.count == pe.MAX_EXCEPTION_ENTRIES and table.truncated
    pages = 12 * (pe.MAX_EXCEPTION_ENTRIES + 1) // SourceReader.PAGE + 2
    assert source.calls <= pages  # one linear walk over the capped span (a bisection re-reads it ~20 times)
    small = pe.parse_exceptions(built.image, headers, mapped=True)  # the bytes end first: their prefix is kept
    assert small.count == (len(built.image) - small.offset) // 12 and not small.truncated


def test_readable_prefix_of_both_readers():
    assert SourceReader(lambda o, n: bytes(n), 100).readable(10, 50) == 50
    assert SourceReader(lambda o, n: bytes(n), 100).readable(90, 50) == 10
    for bad in ((-1, 4), (0, 0), (100, 4)):
        assert SourceReader(lambda o, n: bytes(n), 100).readable(*bad) == 0
    gap = 0x1800  # the page at 0x1000 ends early
    gapped = SourceReader(lambda o, n: bytes(max(0, min(n, gap - o))), 0x4000)
    assert gapped.readable(0x10, 0x3000) == gap - 0x10 and gapped.readable(0x1900, 0x10) == 0
    assert gapped.readable(0x10, 0x100) == 0x100
    from nt_types.core.reader import ByteReader
    plain = ByteReader(bytes(100))
    assert plain.readable(90, 50) == 10 and plain.readable(100, 1) == 0 and plain.readable(-1, 1) == 0


def _many_sections(count):
    return [synth.SectionSpec(f"s{i}", bytes([0xC3]), 0x60000020) for i in range(count)]


def test_more_than_96_sections_parse_and_classify():
    built = synth.build_pe(64, sections=_many_sections(97), imports=[("ntoskrnl.exe", ["IoCreateDevice"])],
                           subsystem=1)
    headers = pe.parse_headers(built.file)
    assert len(headers.sections) == 98 and headers.section_starts  # 97 + the .rdata of the imports
    imports = pe.parse_imports(built.file, headers, mapped=False)
    assert pe.image_kind(headers, imports) == "kernel"  # was ParseError -> "user"
    for section in headers.sections:  # bisection finds the same file offsets as a scan
        assert headers.rva_to_offset(section.virtual_address, mapped=False) == section.raw_offset
        assert headers.rva_to_offset(section.virtual_address + 0x200, mapped=False) is None  # past the raw data
    last = headers.sections[-1]
    assert headers.rva_to_offset(last.virtual_address + 0x1000, mapped=False) is None  # beyond every section


def _swap_section_rvas(built, first, second):
    data = bytearray(built.file)
    headers = pe.parse_headers(built.file)
    a, b = headers.sections[first].header_offset + 12, headers.sections[second].header_offset + 12
    data[a:a + 4], data[b:b + 4] = data[b:b + 4], data[a:a + 4]
    return bytes(data)


def test_unsorted_sections_are_scanned_only_up_to_96():
    small = synth.build_pe(64, sections=_many_sections(4))
    unsorted = pe.parse_headers(_swap_section_rvas(small, 1, 2))
    assert unsorted.section_starts == () and len(unsorted.sections) == 4  # the scan still maps every section
    for section in unsorted.sections:
        assert unsorted.rva_to_offset(section.virtual_address, mapped=False) == section.raw_offset
    big = synth.build_pe(64, sections=_many_sections(97))
    with pytest.raises(ParseError, match="not sorted"):
        pe.parse_headers(_swap_section_rvas(big, 10, 20))

# --------------------------------------------------------------------------- caps are reported, not silent


def _parsed(image, parse, mapped=False):
    data = image.image if mapped else image.file
    return parse(data, pe.parse_headers(data), mapped=mapped)


def test_complete_walks_are_neither_truncated_nor_unterminated(image):
    imports = _parsed(image, pe.parse_imports)
    assert all(not d.thunks.truncated and d.thunks.terminated for d in imports)
    for parse in (pe.parse_delay_imports, pe.parse_debug, pe.parse_relocations, pe.parse_bound_imports,
                  pe.parse_certificates):
        result = _parsed(image, parse)
        assert isinstance(result, pe.Entries) and not result.truncated, parse.__name__
    tls = _parsed(image, pe.parse_tls)
    assert not tls.callbacks.truncated and tls.callbacks.terminated
    assert pe.Entries((1, 2)) == (1, 2) and pe.Entries() == ()  # still compares as a plain tuple


def test_thunk_cap_is_flagged_and_an_exact_fit_is_not(image, monkeypatch):
    monkeypatch.setattr(pe, "MAX_THUNKS", 1)  # ntdll.dll imports two functions
    ntdll = _parsed(image, pe.parse_imports)[0]
    assert len(ntdll.thunks) == 1 and ntdll.thunks.truncated and not ntdll.thunks.terminated
    monkeypatch.setattr(pe, "MAX_THUNKS", 2)  # the cap ends right at the terminator: nothing is missing
    ntdll = _parsed(image, pe.parse_imports)[0]
    assert len(ntdll.thunks) == 2 and not ntdll.thunks.truncated and ntdll.thunks.terminated


def test_an_unreadable_lookup_entry_ends_the_walk_without_a_terminator():
    built = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose"])])
    headers = pe.parse_headers(built.file)
    descriptor = pe.parse_imports(built.file, headers, mapped=False)[0]
    end = headers.rva_to_offset(descriptor.original_first_thunk, mapped=False) + 8
    reader = SourceReader(_Gapped(built.file, end), len(built.file))  # the terminator slot is unreadable
    walked = pe.parse_imports(reader, headers, mapped=False)[0].thunks
    assert len(walked) == 1 and not walked.truncated and not walked.terminated


def test_delay_descriptor_cap_is_flagged(monkeypatch):
    def build(put, image_base):
        names = [put(name + b"\x00", 1) for name in (b"one.dll", b"two.dll")]
        entries = b"".join(struct.pack("<IIIIIIII", 1, name, 0, 0, 0, 0, 0, 0) for name in names)
        return {pe.DIRECTORY_DELAY_IMPORT: (put(entries + bytes(32)), 96)}
    built = synth.build_pe(64, directories=build)
    headers = pe.parse_headers(built.file)
    full = pe.parse_delay_imports(built.file, headers, mapped=False)
    assert [d.dll_name for d in full] == ["one.dll", "two.dll"] and not full.truncated and full.terminated
    monkeypatch.setattr(pe, "MAX_IMPORT_DESCRIPTORS", 2)  # exactly at the terminator: complete
    assert not pe.parse_delay_imports(built.file, headers, mapped=False).truncated
    monkeypatch.setattr(pe, "MAX_IMPORT_DESCRIPTORS", 1)
    capped = pe.parse_delay_imports(built.file, headers, mapped=False)
    assert [d.dll_name for d in capped] == ["one.dll"] and capped.truncated and not capped.terminated


@pytest.mark.parametrize("name, parse, count, attribute", [
    ("MAX_TLS_CALLBACKS", pe.parse_tls, 2, "callbacks"),
    ("MAX_DEBUG_ENTRIES", pe.parse_debug, 2, None),
    ("MAX_CERTIFICATES", pe.parse_certificates, 2, None),
])
def test_directory_caps_are_flagged(image, monkeypatch, name, parse, count, attribute):
    def walk():
        result = _parsed(image, parse)
        return getattr(result, attribute) if attribute else result
    monkeypatch.setattr(pe, name, count)  # exactly as many as there are: complete
    assert len(walk()) == count and not walk().truncated
    monkeypatch.setattr(pe, name, count - 1)
    assert len(walk()) == count - 1 and walk().truncated


def test_relocation_block_cap_is_flagged(monkeypatch):
    def build(put, image_base):
        relocs = struct.pack("<IIHH", 0x1000, 12, 0xA000, 0xA008) * 2 + struct.pack("<II", 0x2000, 3)
        return {pe.DIRECTORY_BASERELOC: (put(relocs), len(relocs))}
    built = synth.build_pe(64, directories=build)
    headers = pe.parse_headers(built.file)
    assert len(pe.parse_relocations(built.file, headers, mapped=False)) == 2
    monkeypatch.setattr(pe, "MAX_RELOCATION_BLOCKS", 2)  # only a malformed block follows: not truncated
    assert not pe.parse_relocations(built.file, headers, mapped=False).truncated
    monkeypatch.setattr(pe, "MAX_RELOCATION_BLOCKS", 1)
    capped = pe.parse_relocations(built.file, headers, mapped=False)
    assert len(capped) == 1 and capped.truncated


def test_bound_import_cap_is_flagged(monkeypatch):
    names = b"a.dll\x00b.dll\x00"
    entries = [struct.pack("<IHH", 0x1111, 24, 0), struct.pack("<IHH", 0x2222, 30, 0), bytes(8)]
    built = synth.build_pe(64, directories=lambda put, base: _bound(put, entries, tail=names))
    headers = pe.parse_headers(built.file)
    assert [b.module for b in pe.parse_bound_imports(built.file, headers, mapped=False)] == ["a.dll", "b.dll"]
    monkeypatch.setattr(pe, "MAX_BOUND_IMPORTS", 2)
    assert not pe.parse_bound_imports(built.file, headers, mapped=False).truncated
    monkeypatch.setattr(pe, "MAX_BOUND_IMPORTS", 1)
    capped = pe.parse_bound_imports(built.file, headers, mapped=False)
    assert [b.module for b in capped] == ["a.dll"] and capped.truncated


def test_a_gap_in_the_exception_table_keeps_the_declared_count():
    entries = 10
    pdata = struct.pack("<III", 0x1000, 0x1010, 0x1000) * entries
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(pdata), len(pdata))})
    headers = pe.parse_headers(built.image)
    full = pe.parse_exceptions(built.image, headers, mapped=True)
    assert (full.count, full.declared, full.truncated) == (entries, entries, False)
    gap = full.offset + 12 * 4
    reader = SourceReader(_Gapped(built.image, gap), len(built.image))
    cut = pe.parse_exceptions(reader, headers, mapped=True)
    assert (cut.count, cut.declared, cut.truncated) == (4, entries, False)  # the drop is visible


def _export_tables(built):
    headers = pe.parse_headers(built.file)
    directory = pe.parse_exports(built.file, headers, mapped=False)
    return headers, directory


def test_every_name_of_an_aliased_ordinal_is_kept():
    built = synth.build_pe(64, exports={"dll": "alias.dll", "base": 1,
                                        "functions": [("Alpha", 0x10), ("Beta", 0x20), ("Gamma", 0x30)]})
    headers, directory = _export_tables(built)
    data = bytearray(built.file)
    ordinals = directory.ordinal_table
    struct.pack_into("<H", data, ordinals + 2, 0)  # Beta (sorted second) names index 0 as well
    aliased = pe.parse_exports(bytes(data), headers, mapped=False)
    assert [(e.ordinal, e.name) for e in aliased.exports] == [(1, "Alpha"), (1, "Beta"), (2, None), (3, "Gamma")]
    assert aliased.exports[0].rva == aliased.exports[1].rva and aliased.skipped_names == 0
    assert aliased.by_name("Beta").ordinal == 1


def test_unreadable_and_out_of_range_export_names_are_counted():
    built = synth.build_pe(64, exports={"dll": "skip.dll", "base": 1,
                                        "functions": [("Alpha", 0x10), ("Beta", 0x20), ("Gamma", 0x30)]})
    headers, directory = _export_tables(built)
    assert directory.skipped_names == 0
    data = bytearray(built.file)
    struct.pack_into("<I", data, directory.name_table, 0x7FFFFFF0)  # Alpha's string is not in the file
    struct.pack_into("<H", data, directory.ordinal_table + 4, 0x40)  # Gamma's index is out of range
    damaged = pe.parse_exports(bytes(data), headers, mapped=False)
    assert damaged.skipped_names == 2 and [e.name for e in damaged.exports] == [None, "Beta", None]


def test_dropped_resource_entries_are_counted(monkeypatch):
    tree = _parsed(synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_RESOURCE: (put(_resources()), len(_resources()))}), pe.parse_resources)
    assert tree.skipped == 0
    # the root claims 0x200 entries but its entry array runs past the input
    root = struct.pack("<IIHHHH", 0, 0, 4, 0, 0x100, 0x100)
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_RESOURCE: (put(root), len(root))})
    data = built.file[:pe.parse_headers(built.file).rva_to_offset(built.rvas[".rdata"], mapped=False) + 0x40]
    cut = pe.parse_resources(data, pe.parse_headers(data), mapped=False)
    assert cut.directories[0][1] == 0 and cut.skipped == 0x200
    # a subtree below the depth cap and a data entry past the end of the input
    monkeypatch.setattr(pe, "MAX_RESOURCE_DEPTH", 0)
    deep = _parsed(synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_RESOURCE: (put(_resources()), len(_resources()))}), pe.parse_resources)
    assert deep.skipped == 1 and deep.data == ()
    loose = struct.pack("<IIHHHH", 0, 0, 4, 0, 0, 1) + struct.pack("<II", 1, 0x7FFFFF00)
    far = _parsed(synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_RESOURCE: (put(loose), len(loose))}), pe.parse_resources)
    assert far.skipped == 1 and far.data == ()


@pytest.mark.parametrize("image_base", [0x10000000, 0x90000000])
def test_va_based_delay_name_table_entries_are_vas(image_base):
    """Old-format (VA-based) delay-load name tables hold VAs, also above 0x80000000 where the ordinal flag lies."""
    def build(put, _base):
        dll = put(b"old.dll\x00", 1)
        hint = put(struct.pack("<H", 0) + b"Fn\x00", 2)
        lookup = put(struct.pack("<IIII", image_base + hint, 0x80000009, hint, 0))
        iat = put(bytes(16))
        delay = struct.pack("<IIIIIIII", 0, image_base + dll, 0, image_base + iat, image_base + lookup, 0, 0, 0)
        return {pe.DIRECTORY_DELAY_IMPORT: (put(delay + bytes(32)), 64)}
    built = synth.build_pe(32, directories=build)
    data = bytearray(built.file)
    optional = built.nt_offset + 24
    struct.pack_into("<I", data, optional + 0x1C, image_base)  # ImageBase
    headers = pe.parse_headers(bytes(data))
    thunks = pe.parse_delay_imports(bytes(data), headers, mapped=False)[0].thunks
    assert thunks[0].name == "Fn" and thunks[0].ordinal is None
    assert thunks[1].ordinal == 9 and thunks[1].name is None
    assert thunks[2].name is None and thunks[2].ordinal is None  # a bare RVA is not a VA in this format


def test_sections_win_over_an_oversized_size_of_headers():
    built = synth.build_pe(64, sections=[CODE])
    data = bytearray(built.file)
    headers = pe.parse_headers(bytes(data))
    text = headers.sections[0]
    struct.pack_into("<I", data, headers.optional_offset + 0x3C, text.virtual_address + 0x1000)  # SizeOfHeaders
    wide = pe.parse_headers(bytes(data))
    assert wide.size_of_headers > text.virtual_address
    assert wide.rva_to_offset(text.virtual_address + 0x10, mapped=False) == text.raw_offset + 0x10
    assert wide.rva_to_offset(0x10, mapped=False) == 0x10  # below every section: the headers
    gap = text.virtual_address + 0xF00  # past .text's raw data but below SizeOfHeaders: not file-backed
    assert wide.rva_to_offset(gap, mapped=False) is None


# --------------------------------------------------------------------------- ARM64 / ARM64EC .pdata


def _pdata_pe(machine, entries, declared=None):
    blob = b"".join(struct.pack("<II", 0x1000 + 0x10 * i, 0x00200001 | (i << 2)) for i in range(entries))
    size = declared if declared is not None else len(blob)
    return synth.build_pe(64, machine=machine,
                          directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(blob or bytes(8)), size)})


@pytest.mark.parametrize("machine", [0xAA64, 0xA641])
@pytest.mark.parametrize("mapped", [False, True])
def test_arm64_exception_table_has_8_byte_entries(machine, mapped):
    built = _pdata_pe(machine, 5)
    data = built.image if mapped else built.file
    table = pe.parse_exceptions(data, pe.parse_headers(data), mapped=mapped)
    assert (table.count, table.declared, table.entry_size, table.truncated) == (5, 5, 8, False)
    assert pe.EXCEPTION_ENTRY_SIZES[machine] == 8


def test_arm64_exception_table_with_an_unreadable_tail_and_the_cap(monkeypatch):
    built = _pdata_pe(0xAA64, 4, declared=8 * 64)  # the directory claims more than there is
    image = bytes(built.image)
    headers = pe.parse_headers(image)
    rva = headers.directory(pe.DIRECTORY_EXCEPTION)[0]
    cut = pe.parse_exceptions(image[:rva + 8 * 4], headers, mapped=True)
    assert cut.count == 4 and cut.declared == 64 and not cut.truncated and cut.entry_size == 8
    monkeypatch.setattr(pe, "MAX_EXCEPTION_ENTRIES", 2)
    five = _pdata_pe(0xAA64, 5).image
    capped = pe.parse_exceptions(five, pe.parse_headers(five), mapped=True)
    assert (capped.count, capped.truncated, capped.declared, capped.entry_size) == (2, True, 5, 8)


def test_x64_exception_table_keeps_12_byte_entries_and_other_machines_none():
    x64 = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(bytes(24)), 24)})
    table = pe.parse_exceptions(x64.file, pe.parse_headers(x64.file), mapped=False)
    assert (table.count, table.entry_size) == (2, 12)
    assert pe.ExceptionTable(0, 1).entry_size == 12  # the default keeps the x64 shape
    for machine in (0x1C4, 0x14C, 0x200):  # ARMNT, i386, IA64: not typed
        other = _pdata_pe(machine, 2)
        assert pe.parse_exceptions(other.file, pe.parse_headers(other.file), mapped=False) is None


def _arm64ec_pe(chpe, config_size=0x140, entries=4, load_config=None):
    """An AMD64-headed image (as a linked ARM64EC image is) with 8-byte .pdata entries and a load config."""
    blob = b"".join(struct.pack("<II", 0x1000 + 0x10 * i, 0x00200001 | (i << 2)) for i in range(entries))

    def directories(put, base):
        config = bytearray(0x140)
        struct.pack_into("<I", config, 0, config_size)
        struct.pack_into("<Q", config, 0xC8, chpe)
        found = load_config if load_config is not None else (put(bytes(config), 8), 0x140)
        return {pe.DIRECTORY_EXCEPTION: (put(blob), len(blob)), pe.DIRECTORY_LOAD_CONFIG: found}
    return synth.build_pe(64, directories=directories)


@pytest.mark.parametrize("mapped", [False, True])
def test_arm64ec_image_with_an_amd64_header_has_8_byte_entries(mapped):
    built = _arm64ec_pe(0x180005000)
    data = built.image if mapped else built.file
    headers = pe.parse_headers(data)
    assert headers.machine == 0x8664
    table = pe.parse_exceptions(data, headers, mapped=mapped)
    assert (table.count, table.declared, table.entry_size) == (4, 4, 8)


@pytest.mark.parametrize("chpe, config_size, load_config", [
    (0, 0x140, None),  # no CHPE metadata: a plain x64 image
    (0x180005000, 0xC8, None),  # the Size does not cover CHPEMetadataPointer
    (0x180005000, 0x140, (0x7FFF0000, 0x140)),  # the load configuration is not backed by the input
])
def test_amd64_image_without_chpe_metadata_keeps_12_byte_entries(chpe, config_size, load_config):
    built = _arm64ec_pe(chpe, config_size, entries=3, load_config=load_config)  # 24 bytes: two x64 entries
    table = pe.parse_exceptions(built.file, pe.parse_headers(built.file), mapped=False)
    assert (table.count, table.entry_size) == (2, 12)


def test_arm64_exception_directory_not_backed_by_the_input():
    built = _pdata_pe(0xAA64, 2)
    headers = pe.parse_headers(built.file)
    rva = headers.directory(pe.DIRECTORY_EXCEPTION)[0]
    with pytest.raises(ParseError):
        pe.parse_exceptions(built.file[:headers.rva_to_offset(rva, mapped=False) + 4], headers, mapped=False)
