"""Enumerations and function-pointer typedefs in the dialect, truncated structures, system-call stubs and the
edge cases of the prototype queries and directory parsers."""

import dataclasses
import gzip
import json
import struct
from pathlib import Path

import pytest

import synth
from nt_types.core import cparser as C
from nt_types.core import headers as H
from nt_types.core import pe
from nt_types.core import prototypes as P
from nt_types.core import syscalls as S
from nt_types.core.errors import ParseError
from nt_types.core.layout import TypeTable

ENUMS = """
enum COLOR : uint8_t { Red, Green = 5, Blue, };
enum SIGNED : int16_t { Low = -0x8000, High = 0x7fff };
typedef enum COLOR COLOR_T;
typedef uint32_t (__stdcall* PCALLBACK)(COLOR_T Color, void* Context, ...);
typedef void (* PPLAIN)(void);
struct USES { enum COLOR Color; uint8_t Pad; enum SIGNED Value; PCALLBACK Callback; COLOR_T Alias; };
"""


def test_enum_and_function_pointer_round_trip():
    decls = C.parse_declarations(ENUMS)
    color, signed, alias, callback, plain, uses = decls
    assert color.members == (("Red", 0), ("Green", 5), ("Blue", 6)) and color.value("Blue") == 6
    assert color.value("Purple") is None and color.kind == "enum"
    assert signed.members[0] == ("Low", -0x8000)
    assert callback.function.variadic and callback.function.convention == "__stdcall"
    assert plain.function.params == () and plain.function.convention is None
    assert C.parse_declarations(C.render_declarations(decls)) == decls
    text = C.render_declarations(decls)
    assert "enum COLOR : uint8_t\n{\n    Red = 0x0,\n    Green = 0x5,\n    Blue = 0x6\n};" in text
    assert "Low = -0x8000" in text and "typedef uint32_t (__stdcall* PCALLBACK)(COLOR_T Color, void* Context, ...);" in text
    assert "typedef void (* PPLAIN)(void);" in text
    portable = C.render_declarations(decls, style="portable", bitness=32)
    assert "typedef uint8_t COLOR;" in portable and "    COLOR Color;" in portable
    table = TypeTable(decls)
    layout = table.layout("USES", 32)
    assert [(m.name, m.offset, m.size) for m in layout.members] == [
        ("Color", 0, 1), ("Pad", 1, 1), ("Value", 2, 2), ("Callback", 4, 4), ("Alias", 8, 1)]
    assert table.layout("USES", 64).member("Callback").size == 8
    assert table.enum_names == ("COLOR", "SIGNED") and table.enum("COLOR") is color
    assert table.function_pointer("PCALLBACK") is callback.function and table.function_pointer("USES") is None
    assert C.dependencies(callback) == C.Dependencies(frozenset(), frozenset({"COLOR_T"}))
    portable_table = TypeTable.from_text(portable)
    assert portable_table.layout("USES", 32).size == layout.size


@pytest.mark.parametrize("text, message", [
    ("enum E { A };", r"expected ':'"),
    ("enum E : float { A };", "base type of an enum"),
    ("enum E : uint8_t { };", "empty enum"),
    ("enum E : uint8_t { A, A };", "duplicate enum member"),
    ("enum E : uint8_t { A = 256 };", "does not fit in uint8_t"),
    ("enum E : uint8_t { A = -1 };", "does not fit"),
    ("enum E : int8_t { A = 127, B };", "does not fit in int8_t"),
    ("enum E : uint8_t { A B };", r"expected '\}'"),
    ("enum E : uint8_t { A }", r"expected ';'"),
    ("enum E : uint8_t { struct };", "enum member name"),
    ("enum E : uint8_t { A }; enum F : uint8_t { A };", "already a member of 'E'"),
    ("enum E : uint8_t { A }; struct E { uint8_t x; };", "defined more than once"),
    ("struct T { uint8_t y; }; struct S { enum T x; };", "is not an enum"),
    ("typedef void (__pascal* P)(void);", r"expected '\*'"),
    ("typedef void (* P(void);", r"expected '\)'"),
    ("typedef void (* P)(uint8_t a, uint8_t a);", "duplicate parameter"),
])
def test_rejected_enums_and_function_pointers(text, message):
    with pytest.raises(ParseError, match=message):
        TypeTable(C.parse_declarations(text))


def test_enum_member_cap(monkeypatch):
    monkeypatch.setattr(C, "MAX_ENUM_MEMBERS", 2)
    assert C.parse_declarations("enum E : uint8_t { A, B };")
    with pytest.raises(ParseError, match="more than 2 enum members"):
        C.parse_declarations("enum E : uint8_t { A, B, C };")


def test_function_pointer_render_errors():
    decl = C.parse_declarations("typedef void (* P)(void);")[0]
    with pytest.raises(ValueError, match="calling convention"):
        C.render_function_pointer(decl.function, convention="__pascal")
    assert C.render_function_pointer(decl.function, convention="__cdecl") == "void (__cdecl* P)(void)"


def test_truncated_definitions():
    name, text = H.truncated_definition("IMAGE_LOAD_CONFIG_DIRECTORY32", 0x48)
    assert name == "IMAGE_LOAD_CONFIG_DIRECTORY32_48" and "SEHandlerCount" in text and "GuardFlags" not in text
    table = TypeTable.from_text(H.bundle(["IMAGE_LOAD_CONFIG_DIRECTORY32"]) + "\n" + text)
    assert table.layout(name, 32).size == 0x48
    odd = H.truncated_definition("IMAGE_LOAD_CONFIG_DIRECTORY32", 0x4A)[1]
    assert "__padding uint8_t _48[2];" in odd
    assert H.truncated_definition("IMAGE_DOS_HEADER", 0x40) == ("IMAGE_DOS_HEADER", None)
    section = H.truncated_definition("IMAGE_SECTION_HEADER", 0x10)[1]  # a named inline union (Misc) is one member
    assert "Misc;" in section and "SizeOfRawData" not in section
    pcb = H.truncated_definition("PS_CREATE_INFO64", 0x10)[1]
    assert "State" in pcb and "InitState" not in pcb
    for bad in ("NOPE", "PROCESSINFOCLASS", "_KTHREAD", "LARGE_INTEGER"):
        with pytest.raises(KeyError):
            H.truncated_definition(bad, 8)
    for size in (0, -1, "8"):
        with pytest.raises(ValueError):
            H.truncated_definition("IMAGE_DOS_HEADER", size)


# --------------------------------------------------------------------------- system calls


@pytest.mark.parametrize("arch, code, number, gate", [
    ("x64", "4c8bd1b80f000000f604250803fe7f0175030f05c3cd2ec3", 0x0F, "syscall"),  # 24H2 NtClose
    ("x64", "4c8bd1b8180000000f05c3", 0x18, "syscall"),
    ("x64", "b8180000004c8bd10f05c3", 0x18, "syscall"),  # reordered
    ("x64", "4989cab8260000000f05c3", 0x26, "syscall"),  # mov r10, rcx encoded 49 89 CA
    ("x86", "b80f000300ba20a2334bffd2c20400", 0x0F, "wow64 (call edx)"),  # 24H2 SysWOW64 NtClose
    ("x86", "b80f00000064ff15c0000000c20400", 0x0F, "wow64 (fs:[0C0h])"),
    ("x86", "b80f000000ba0003fe7fff12c20400", 0x0F, "KiFastSystemCall"),
    ("x86", "b80f0000008d542404cd2ec20400", 0x0F, "int 2e"),
    ("x86", "b80f0000008bd40f34c3", 0x0F, "sysenter"),
])
def test_syscall_stubs(arch, code, number, gate):
    stub = S.find_syscall_stub(bytes.fromhex(code), arch)
    assert (stub.number, stub.gate) == (number, gate)


@pytest.mark.parametrize("arch, code", [
    ("x64", "4c8bd1b80f000000c3"),  # no syscall
    ("x64", "4c8bd1b8"),  # truncated
    ("x64", "4c8bd1b8000001000f05"),  # not a service number
    ("x64", "b80f000000c3"),  # no mov r10, rcx
    ("x64", "4889c8b80f0000000f05"),
    ("x86", "b80f000000c3"),
    ("x86", "b80f00"),
    ("x86", "90b80f0000000f34"),  # not at the start
])
def test_not_syscall_stubs(arch, code):
    assert S.find_syscall_stub(bytes.fromhex(code), arch) is None


@pytest.mark.parametrize("code", [
    "b8100000008b15ba304000ffd2c3",  # mov eax, 10h; mov edx, [4030BAh]; call edx: BA is a displacement byte
    "b8100000008b0d0f344000c3",  # mov ecx, [40340Fh]: 0F 34 inside a displacement is not sysenter
    "b81000000068cd2e4000c3",  # push 402ECDh: CD 2E inside an immediate is not int 2Eh
    "b810000000ba00000000909090ffd2c3",  # mov edx, 0 then call edx further on: not the stub shape
])
def test_gate_bytes_inside_other_instructions_are_not_stubs(code):
    assert S.find_syscall_stub(bytes.fromhex(code), "x86") is None


def test_service_names():
    exports = json.loads(gzip.decompress((Path(__file__).parent / "data" / "ntdll_exports.json.gz").read_bytes())
                         .decode("utf-8"))
    assert set(S.SERVICE_NAMES_24H2.values()) <= set(exports["x64"])
    assert S.service_name(0x0F, "24h2") == "NtClose" and S.service_name(0x18, "24h2") == "NtAllocateVirtualMemory"
    assert S.service_name(0x19, "24h2") == "NtQueryInformationProcess"
    assert S.service_name(0x0F, "none") is None and S.service_name(0xFFFF, "24h2") is None
    with pytest.raises(ValueError):
        S.service_name(1, "w7")
    with pytest.raises(TypeError):
        S.find_syscall_stub("b8", "x86")
    with pytest.raises(ValueError):
        S.find_syscall_stub(b"\xb8", "arm64")
    assert S.find_syscall_stub(bytearray.fromhex("4c8bd1b80f0000000f05"), "x64").raw == 0x0F


# --------------------------------------------------------------------------- prototype queries


def test_prototype_query_errors():
    for query in (P.is_noreturn, P.exported_in, P.convention):
        with pytest.raises(KeyError):
            query("NtNope", 64)
        with pytest.raises(ValueError):
            query("NtClose", 16)
    for query in (P.argument_bytes, P.stack_bytes, P.expected_return_pop):
        with pytest.raises(KeyError):
            query("NtNope")
    with pytest.raises(ValueError):
        P.support_text("ULONG", 16)
    with pytest.raises(ValueError):
        P.support_table(16)
    assert P.argument_bytes("DbgPrint") is None and P.expected_return_pop("DbgPrint") == 0
    assert P.expected_return_pop("NtClose") == 4 and P.is_noreturn("RtlUnwind", 64)
    assert not P.is_noreturn("RtlUnwind", 32) and P.is_noreturn("RtlRestoreContext", 32)
    assert P.render_prototype("RtlUnwind", 64).endswith("__noreturn")
    assert not P.render_prototype("RtlUnwind", 32).endswith("__noreturn")
    assert P.exported_in("RtlVirtualUnwind", 64) and not P.exported_in("RtlVirtualUnwind", 32)


def test_struct_returns_use_a_hidden_pointer():
    assert P.argument_bytes("RtlConvertLongToLargeInteger") == 4  # an 8-byte struct comes back in edx:eax
    table = P.support_table(32)
    decl = C.parse_prototype("KSYSTEM_TIME f(ULONG a)")
    assert sum(P._argument_sizes(table, decl)) == 8  # 12 bytes: the caller passes a pointer first


def test_callbacks_are_function_pointers():
    for name in ("PIO_APC_ROUTINE", "PUSER_THREAD_START_ROUTINE", "PVECTORED_EXCEPTION_HANDLER", "PPS_APC_ROUTINE",
                 "PLDR_DLL_NOTIFICATION_FUNCTION", "WORKERCALLBACKFUNC", "PTIMER_APC_ROUTINE", "PLDR_ENUM_CALLBACK"):
        for bits in (32, 64):
            assert P.support_table(bits).function_pointer(name) is not None, name
    assert "__stdcall" in P.support_text("PIO_APC_ROUTINE", 32) and "__stdcall" not in P.support_text(
        "PIO_APC_ROUTINE", 64)


def test_well_known_structures_are_real_types():
    for name, bundled in (("PCONTEXT", "CONTEXT32"), ("PEXCEPTION_RECORD", "EXCEPTION_RECORD32"),
                          ("PRTL_CRITICAL_SECTION", "RTL_CRITICAL_SECTION32"), ("PSID", "SID"),
                          ("PPS_ATTRIBUTE_LIST", "PS_ATTRIBUTE_LIST32"), ("PINITIAL_TEB", "INITIAL_TEB32"),
                          ("PRTL_OSVERSIONINFOW", "OSVERSIONINFOW"), ("PRUNTIME_FUNCTION", "IMAGE_RUNTIME_FUNCTION_ENTRY"),
                          ("PTOKEN_PRIVILEGES", "TOKEN_PRIVILEGES"), ("PACL", "ACL"),
                          ("PFILE_BASIC_INFORMATION", "FILE_BASIC_INFORMATION")):
        assert bundled in P.header_types_for([name], 32), name
    assert P.support_table(64).layout("OBJECT_ATTRIBUTES", 64).member("Attributes").type_text == \
        "enum OBJECT_ATTRIBUTE_FLAGS"
    assert "PROCESSINFOCLASS" in P.header_types_for(["PROCESSINFOCLASS"], 64)


def test_flag_parameters_use_enumerations():
    assert "PAGE_PROTECTION Protect" in P.PROTOTYPES["NtAllocateVirtualMemory"]
    assert "FILE_CREATE_OPTIONS CreateOptions" in P.PROTOTYPES["NtCreateFile"]
    assert "THREAD_CREATE_FLAGS CreateFlags" in P.PROTOTYPES["NtCreateThreadEx"]
    assert P.stack_bytes("NtCreateFile") == 44  # same argument size as ULONG
    assert all(name in P.PROTOTYPES for name in P.FLAG_PARAMETERS)


# --------------------------------------------------------------------------- directory parser edge cases


def test_debug_entries_fall_back_to_the_file_pointer():
    def build(put, base):
        rsds = struct.pack("<I", 0x53445352) + bytes(16) + struct.pack("<I", 2) + b"y.pdb\x00"
        at = put(rsds)
        return {pe.DIRECTORY_DEBUG: (put(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(rsds), 0, at)), 28)}
    built = synth.build_pe(64, directories=build)
    headers = pe.parse_headers(built.file)
    rdata = next(s for s in headers.sections if s.name == ".rdata")
    entry_rva = headers.directory(pe.DIRECTORY_DEBUG)[0]
    file = bytearray(built.file)
    # point PointerToRawData at the record's file offset (the builder wrote its RVA there)
    entry_offset = headers.rva_to_offset(entry_rva, mapped=False)
    record_rva = struct.unpack_from("<I", file, entry_offset + 0x18)[0]
    struct.pack_into("<I", file, entry_offset + 0x18, record_rva - rdata.virtual_address + rdata.raw_offset)
    entry = pe.parse_debug(bytes(file), headers, mapped=False)[0]
    assert entry.codeview is not None and entry.codeview.pdb_name == "y.pdb"
    assert pe.parse_debug(built.image, pe.parse_headers(built.image), mapped=True)[0].codeview is None


def test_exception_table_with_an_unreadable_tail():
    built = synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_EXCEPTION: (put(bytes(12 * 4)), 12 * 64)})  # the directory claims more than there is
    image = bytes(built.image)
    headers = pe.parse_headers(image)
    rva = headers.directory(pe.DIRECTORY_EXCEPTION)[0]
    table = pe.parse_exceptions(image[:rva + 12 * 4], headers, mapped=True)
    assert 0 < table.count <= 4


def test_resource_entries_with_unreadable_names_and_children():
    blob = struct.pack("<IIHHHH", 0, 0, 0, 0, 1, 2) + struct.pack("<II", 0x80FFFFF0, 0x40) \
        + struct.pack("<II", 7, 0x7FFFFF00)
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_RESOURCE: (put(blob), len(blob))})
    tree = pe.parse_resources(built.image, pe.parse_headers(built.image), mapped=True)
    assert tree.strings == () and len(tree.directories) == 1


def test_parsers_accept_a_source_reader_and_bytes_alike():
    from nt_types.core.reader import SourceReader
    built = synth.build_pe(32, imports=[("ntdll.dll", ["NtClose"])])
    reader = SourceReader(lambda o, n: built.file[o:o + n], len(built.file))
    headers = pe.parse_headers(reader)
    assert pe.parse_imports(reader, headers, mapped=False) == pe.parse_imports(built.file, headers, mapped=False)
    zero = dataclasses.replace(headers, section_alignment=0)
    assert zero.rva_to_offset(headers.sections[0].virtual_address, mapped=False) is not None


def test_win32k_service_numbers():
    assert S.is_win32k_service(0x1000) and S.is_win32k_service(0x1FFF) and S.is_win32k_service(0x10A5)
    assert not S.is_win32k_service(0x0FFF) and not S.is_win32k_service(0x2000) and not S.is_win32k_service(0)
    assert (S.WIN32K_FIRST, S.WIN32K_LAST) == (0x1000, 0x1FFF)
    assert S.service_name(0x1000, "24h2") is None  # the ntdll table does not name win32k services
    stub = S.find_syscall_stub(bytes.fromhex("4c8bd1b8a5100000") + b"\x0f\x05\xc3", "x64")
    assert stub is not None and stub.number == 0x10A5 and S.is_win32k_service(stub.number)


def test_arm64_runtime_function_entry_layout():
    table = TypeTable.from_text(H.bundle(["IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY"]))
    layout = table.layout("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY", 64)
    assert layout.size == 8 and layout.align == 4
    assert table.resolve("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY", "BeginAddress", 64).offset == 0
    assert table.resolve("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY", "UnwindData", 64).offset == 4
    # winnt.h: Flag:2 FunctionLength:11 RegF:3 RegI:4 H:1 CR:2 FrameSize:9 in one 32-bit unit at 4
    expected = {"Flag": (0, 2), "FunctionLength": (2, 11), "RegF": (13, 3), "RegI": (16, 4), "H": (20, 1),
                "CR": (21, 2), "FrameSize": (23, 9)}
    for name, (bit, width) in expected.items():
        found = table.resolve("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY", name, 64)
        assert (found.offset, found.member.bit_offset, found.member.bit_width) == (4, bit, width), name
