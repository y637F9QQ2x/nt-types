"""Report details of Apply ntdll Prototypes and Apply PE Header Types: untyped resolver calls, win32k stubs,
the system-call table against the selected build, problem lines first, and ARM64 exception directories."""

import struct
from types import SimpleNamespace

import binaryninja as bn
import pytest

import synth
from nt_types import bn_adapter as A
from nt_types import plugin as P
from nt_types.core import builds, pe

TITLE = f"{P.MENU}: prototypes"


@pytest.fixture(autouse=True)
def _fresh_registration(monkeypatch):
    monkeypatch.setattr(P, "_REGISTERED", False)


def _view(arch="x86_64", **kwargs):
    return bn.BinaryView(b"\x00" * 0x100, start=0x1000, arch=arch, **kwargs)


def _report_text(title=TITLE):
    return next(contents for _v, t, contents, _p in reversed(bn.REPORTS) if t == title)


def _logged(level):
    return [text for lvl, text, _logger in bn.LOG if lvl == level]


def _op(name, **fields):
    return SimpleNamespace(operation=SimpleNamespace(name=name), **fields)


def _call(address, resolver, name_operand, *, extra=()):
    return _op("MLIL_CALL", address=address, dest=_op("MLIL_IMPORT", constant=resolver),
               params=[_op("MLIL_CONST", constant=0), name_operand, *extra], output=[bn.Variable(f"rax_{address:x}")])


def _resolver_view():
    view = _view()
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1090, "GetProcAddress"))
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1098, "LdrGetProcedureAddress"))
    view._write(0x1050, b"LoadLibraryA\x00")
    return view


# --------------------------------------------------------------------------- untyped resolver calls


def test_untyped_resolver_calls_are_counted_with_a_reason_each():
    view = _resolver_view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="loader", user_name=True)
    func.mlil = SimpleNamespace(instructions=[
        _call(0x1000, 0x1090, _op("MLIL_VAR", src="var_40")),  # a stack string
        _call(0x1004, 0x1090, _op("MLIL_CONST", constant=0x73)),  # ordinal 115
        _call(0x1008, 0x1098, _op("MLIL_CONST", constant=0)),  # LdrGetProcedureAddress(h, NULL, ordinal, &p)
        _call(0x100C, 0x1090, _op("MLIL_CONST_PTR", constant=0x1050)),  # a kernel32 export
        _call(0x1010, 0x1090, _op("MLIL_CONST_PTR", constant=0x7FFF0000)),  # an address with no bytes
        _call(0x1014, 0x1090, _op("MLIL_CONST_PTR", constant=0x10F0)),  # a high word of zero: an ordinal
    ])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert (resolved.calls, resolved.typed, resolved.globals) == (0, 0, 0)
    assert (resolved.nonconstant_names, resolved.ordinal_names, resolved.unknown_exports) == (2, 3, 1)
    assert resolved.unresolved_details == [
        "0x1000 GetProcAddress: the name argument is not a constant (a stack string or a computed name); not typed",
        "0x1004 GetProcAddress: by ordinal 115; not typed",
        "0x1008 LdrGetProcedureAddress: by ordinal; not typed",
        "0x100c GetProcAddress(\"LoadLibraryA\"): no bundled prototype; not typed",
        "0x1010 GetProcAddress: the name at 0x7fff0000 is not readable; not typed",
        "0x1014 GetProcAddress: by ordinal 4336; not typed",
    ]
    assert resolved.details == [] and resolved.kept_details == []


def test_getprocaddress_ordinal_is_not_read_as_a_string_in_a_view_based_at_0():
    view = bn.BinaryView(b"\x00" * 0x200, start=0, arch="x86_64")
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x190, "GetProcAddress"))
    view._write(0x73, b"NtClose\x00")  # an export with a bundled prototype where ordinal 115 points
    view._write(0x40, b"Foo\x00")
    func = view.add_fake_function(0x100, [(0x100, b"\x90" * 4)], name="loader", user_name=True)
    func.mlil = SimpleNamespace(instructions=[_call(0x100, 0x190, _op("MLIL_CONST", constant=0x73)),
                                              _call(0x104, 0x190, _op("MLIL_CONST", constant=0x40)),
                                              _call(0x108, 0x190, _op("MLIL_CONST_PTR", constant=0x40))])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert (resolved.calls, resolved.typed) == (0, 0)
    assert (resolved.ordinal_names, resolved.unknown_exports) == (2, 1)
    assert resolved.unresolved_details == ["0x100 GetProcAddress: by ordinal 115; not typed",
                                           "0x104 GetProcAddress: by ordinal 64; not typed",
                                           "0x108 GetProcAddress(\"Foo\"): no bundled prototype; not typed"]


def test_ldr_resolver_with_an_empty_ansi_name_is_by_ordinal():
    view = _resolver_view()
    view._write(0x1070, struct.pack("<HHIQ", 0, 0, 0, 0))  # ANSI_STRING: Length 0, Buffer NULL
    view._write(0x1080, struct.pack("<HHIQ", 0, 8, 0, 0x1050))  # Length 0, a readable buffer
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="loader", user_name=True)
    out = _op("MLIL_ADDRESS_OF", src="var_8")
    func.mlil = SimpleNamespace(instructions=[
        _call(0x1000, 0x1098, _op("MLIL_CONST_PTR", constant=0x1070), extra=(_op("MLIL_CONST", constant=7), out)),
        _call(0x1004, 0x1098, _op("MLIL_CONST_PTR", constant=0x1080), extra=(_op("MLIL_VAR", src="ord"), out)),
    ])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert (resolved.calls, resolved.nonconstant_names, resolved.ordinal_names) == (0, 0, 2)
    assert resolved.unresolved_details == ["0x1000 LdrGetProcedureAddress: empty name, by ordinal 7; not typed",
                                           "0x1004 LdrGetProcedureAddress: empty name, by ordinal; not typed"]


def test_a_wrapper_named_like_the_resolver_is_not_counted():
    view = _resolver_view()
    wrapper = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="GetProcAddressStub", user_name=True)
    wrapper.mlil = SimpleNamespace(instructions=[_call(0x1000, 0x1090, _op("MLIL_VAR", src="arg2")),
                                                 _call(0x1004, 0x1090, _op("MLIL_CONST_PTR", constant=0x7FFF0000))])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert resolved.nonconstant_names == 0 and resolved.unresolved_details == []


def test_the_report_counts_untyped_resolver_calls_only_when_there_are_some():
    P._register_settings()
    view = _resolver_view()
    view._write(0x1060, b"NtClose\x00")
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="loader", user_name=True)
    func.mlil = SimpleNamespace(instructions=[_call(0x1000, 0x1090, _op("MLIL_CONST_PTR", constant=0x1060))])
    P.apply_ntdll_prototypes(view)
    assert "Resolver calls" not in _report_text() and "API Typer" not in _report_text()
    func.mlil = SimpleNamespace(instructions=[
        _call(0x1000, 0x1090, _op("MLIL_VAR", src="var_40")),
        _call(0x1004, 0x1090, _op("MLIL_CONST", constant=0x73)),
        _call(0x1008, 0x1090, _op("MLIL_CONST_PTR", constant=0x1050)),
    ])
    task = P.apply_ntdll_prototypes(view)
    text = _report_text()
    assert task.resolved.nonconstant_names == task.resolved.ordinal_names == task.resolved.unknown_exports == 1
    for row in ("| Resolver calls with a non-constant name | 1 |", "| Resolver calls by ordinal | 1 |",
                "| Resolver calls for an export without a bundled prototype | 1 |"):
        assert row in text, row
    assert "API Typer" in text and "by ordinal 115; not typed" in text
    assert "LoadLibraryA" in text


def test_only_an_export_without_a_prototype_needs_no_note():
    P._register_settings()
    view = _resolver_view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="loader", user_name=True)
    func.mlil = SimpleNamespace(instructions=[_call(0x1000, 0x1090, _op("MLIL_CONST_PTR", constant=0x1050))])
    P.apply_ntdll_prototypes(view)
    text = _report_text()
    assert "| Resolver calls for an export without a bundled prototype | 1 |" in text
    assert "API Typer" not in text and "non-constant name |" not in text


# --------------------------------------------------------------------------- system-call stubs


def _stub_view(number):
    view = _view()
    code = bytes.fromhex("4c8bd1b8") + struct.pack("<I", number)
    stub = view.add_fake_function(0x1000, [(0x1000, code), (0x1008, b"\x0f\x05"), (0x100a, b"\xc3")])
    return view, stub


def test_win32k_stub_says_why_it_is_not_named():
    view, stub = _stub_view(0x10A5)
    resolved = A.type_resolved_pointers(view, view.functions, 64, syscall_table="24h2")
    assert resolved.stubs == 1 and resolved.named_stubs == 0
    assert stub.comments[0x1000] == "[nt-types] direct system call 0x10a5 via syscall (win32k service table, not named)"
    A.type_resolved_pointers(view, view.functions, 64, syscall_table="24h2")  # a re-run replaces the line
    assert stub.comments[0x1000].count("[nt-types]") == 1
    A.type_resolved_pointers(view, view.functions, 64, syscall_table="none")
    assert stub.comments[0x1000].endswith("(set nt_types.syscallTable to name it)")


def test_ntdll_numbers_without_a_name_and_named_stubs():
    view, stub = _stub_view(0x0FFE)  # in the ntdll range but not in the 24H2 table
    resolved = A.type_resolved_pointers(view, view.functions, 64, syscall_table="24h2")
    assert stub.comments[0x1000] == "[nt-types] direct system call 0xffe via syscall"
    assert resolved.named_stubs == 0
    view, stub = _stub_view(0x0F)
    resolved = A.type_resolved_pointers(view, view.functions, 64, syscall_table="24h2")
    assert resolved.named_stubs == 1 and "NtClose in Windows 11 24H2 numbering" in stub.comments[0x1000]


@pytest.mark.parametrize("table, build, noted", [
    ("24h2", "7sp1", True), ("24h2", "22h2", True), ("24h2", "24h2", False), ("none", "7sp1", False),
])
def test_a_note_when_the_syscall_table_does_not_match_the_selected_build(table, build, noted):
    P._register_settings()
    bn.Settings().set_string("nt_types.syscallTable", table)
    bn.Settings().set_string("nt_types.windowsBuild", build)
    view, _stub = _stub_view(0x0F)
    P.apply_ntdll_prototypes(view)
    text = _report_text()
    note = (f"1 direct system calls are named with Windows 11 24H2 service numbers (nt_types.syscallTable), but "
            f"nt_types.windowsBuild is {builds.build(build).label}")
    assert (note in text) is noted


def test_no_build_note_when_no_stub_was_named():
    P._register_settings()
    bn.Settings().set_string("nt_types.syscallTable", "24h2")
    bn.Settings().set_string("nt_types.windowsBuild", "7sp1")
    view, _stub = _stub_view(0x10A5)  # win32k: not named
    P.apply_ntdll_prototypes(view)
    assert "service numbers differ between builds" not in _report_text()


# --------------------------------------------------------------------------- detail order


def test_problems_first_keeps_each_group_in_order():
    lines = ["0x1 function NtClose: NTSTATUS NtClose(HANDLE Handle)",
             "0x2 function NtOpenFile: kept (it has a user type; set nt_types.overwritePrototypes to replace it)",
             "0x3 import NtReadFile: pointer to NTSTATUS NtReadFile(...)",
             "0x4 GetProcAddress: by ordinal 5; not typed",
             "0x5 function RtlVirtualUnwind: skipped (exists only in the 64-bit ntdll.dll)",
             "0x6 function NtWriteFile: error: boom"]
    assert P._problems_first(lines) == [lines[1], lines[3], lines[4], lines[5], lines[0], lines[2]]
    assert P._problems_first([]) == []


def test_report_shows_problem_lines_first_and_logs_every_line_when_capped(monkeypatch):
    P._register_settings()
    monkeypatch.setattr(P, "_MAX_REPORT_DETAILS", 2)
    view = _resolver_view()
    view.add_fake_function(0x1020, [(0x1020, b"\xc3")], name="NtClose", user_name=True)
    view.add_fake_function(0x1030, [(0x1030, b"\xc3")], name="NtOpenFile", user_name=True)
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="loader", user_name=True)
    func.mlil = SimpleNamespace(instructions=[_call(0x1000, 0x1090, _op("MLIL_VAR", src="var_40"))])
    task = P.apply_ntdll_prototypes(view)
    assert task.summary.functions == 2 and task.summary.imports == 1  # the LdrGetProcedureAddress import too
    text = _report_text()
    details = text.split("## Details", 1)[1]
    assert details.index("not a constant") < details.index("NtClose") and "NtOpenFile" not in details
    assert "- ... 2 more" in details
    assert "The report lists the first 2 of 4 details, problems first; the log has all of them." in text
    full = next(t for t in _logged("info") if t.startswith("Apply ntdll Prototypes, all 4 details:"))
    assert "NtClose" in full and "NtOpenFile" in full and "not a constant" in full
    assert "import LdrGetProcedureAddress" in full


def test_report_under_the_cap_logs_no_detail_list():
    P._register_settings()
    view = _view()
    view.add_fake_function(0x1020, [(0x1020, b"\xc3")], name="NtClose", user_name=True)
    P.apply_ntdll_prototypes(view)
    assert "the log has all of them" not in _report_text()
    assert not any(t.startswith("Apply ntdll Prototypes, all") for t in _logged("info"))


# --------------------------------------------------------------------------- ARM64 exception directory


def _pe_summary(built):
    view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    return view, A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)


@pytest.mark.parametrize("machine", [0xAA64, 0xA641])
def test_arm64_exception_directory_is_typed_with_8_byte_entries(machine):
    blob = struct.pack("<IIII", 0x1000, 0x00200001, 0x1040, 0x00400001)
    built = synth.build_pe(64, machine=machine,
                           directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(blob), len(blob))})
    view, summary = _pe_summary(built)
    assert any(d.endswith("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY[2]") for d in summary.defined)
    assert not any("IMAGE_RUNTIME_FUNCTION_ENTRY[" in d for d in summary.defined)
    assert "IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY" in view.types
    assert not [w for w in summary.warnings if w.startswith("exception directory")]


def test_arm64ec_image_with_an_amd64_header_is_typed_with_8_byte_entries():
    blob = struct.pack("<IIII", 0x1000, 0x00200001, 0x1040, 0x00400001)

    def directories(put, base):
        config = bytearray(0x140)
        struct.pack_into("<I", config, 0, 0x140)
        struct.pack_into("<Q", config, 0xC8, base + 0x5000)  # CHPEMetadataPointer: an ARM64EC image
        return {pe.DIRECTORY_EXCEPTION: (put(blob), len(blob)), pe.DIRECTORY_LOAD_CONFIG: (put(bytes(config), 8),
                                                                                           0x140)}
    built = synth.build_pe(64, directories=directories)
    assert pe.parse_headers(built.image).machine == 0x8664
    _view_, summary = _pe_summary(built)
    assert any(d.endswith("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY[2]") for d in summary.defined)
    assert not any("IMAGE_RUNTIME_FUNCTION_ENTRY[" in d for d in summary.defined)


def test_arm64_exception_directory_with_an_unreadable_tail_warns(monkeypatch):
    built = synth.build_pe(64, machine=0xAA64)
    monkeypatch.setattr(pe, "parse_exceptions", lambda *a, **k: pe.ExceptionTable(0x200, 2, False, 5, 8))
    _view_, summary = _pe_summary(built)
    assert ("exception directory: declares 5 entries; only the first 2 are typed (the rest are not readable)"
            in summary.warnings)
    assert any(d.endswith("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY[2]") for d in summary.defined)


@pytest.mark.parametrize("machine", [0x1C4, 0x14C])
def test_an_exception_directory_of_another_machine_is_reported(machine):
    bits = 32
    built = synth.build_pe(bits, machine=machine,
                           directories=lambda put, base: {pe.DIRECTORY_EXCEPTION: (put(bytes(16)), 16)})
    _view_, summary = _pe_summary(built)
    assert f"exception directory: machine {machine:#x} entries not typed (0x10 bytes)" in summary.warnings
    assert not any("RUNTIME_FUNCTION_ENTRY" in d for d in summary.defined)


def test_no_exception_warning_without_an_exception_directory():
    for machine in (0x14C, 0x1C4):
        _view_, summary = _pe_summary(synth.build_pe(32, machine=machine))
        assert not [w for w in summary.warnings if w.startswith("exception directory")]
