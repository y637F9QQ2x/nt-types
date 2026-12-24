"""Binary Ninja glue: Windows build layouts, the manual prototype path, resolver results and PE symbols."""

import re
import struct
from types import SimpleNamespace

import binaryninja as bn
import pytest

import synth
from nt_types import bn_adapter as A
from nt_types import plugin as P
from nt_types.core import builds, prototypes
from nt_types.core.pe import parse_headers
from nt_types.core.reader import SourceReader

BSTORE64 = bytes.fromhex("65488b042590170000")  # mov rax, gs:[1790h]: BStoreLimit in 7 SP1 .. 1809, Unused later
PEB64_LOAD = bytes.fromhex("65488b042560000000")  # mov rax, gs:[60h]


@pytest.fixture(autouse=True)
def _fresh_registration(monkeypatch):
    monkeypatch.setattr(P, "_REGISTERED", False)


def _view(arch="x86_64", **kwargs):
    return bn.BinaryView(b"\x00" * 0x100, start=0x1000, arch=arch, **kwargs)


def _report_text(title):
    return next(contents for _v, t, contents, _p in reversed(bn.REPORTS) if t == title)


def _set(name, value):
    P._register_settings()
    setter = bn.Settings().set_bool if isinstance(value, bool) else bn.Settings().set_string
    setter(f"nt_types.{name}", value)


def _op(name, **fields):
    return SimpleNamespace(operation=SimpleNamespace(name=name), **fields)


# --------------------------------------------------------------------------- Windows build


def test_windows_build_setting():
    P._register_settings()
    props = dict(P.SETTINGS)["windowsBuild"]
    assert props["enum"] == list(builds.BUILD_KEYS) and props["default"] == "24h2"
    assert len(props["enumDescriptions"]) == len(props["enum"])
    assert "Windows 7 SP1 (6.1.7601.17514)" in props["enumDescriptions"]
    assert P.Options.from_settings().windows_build == "24h2"
    bn.Settings().set_string("nt_types.windowsBuild", "7SP1")
    assert P.Options.from_settings().windows_build == "7sp1"
    bn.Settings().set_string("nt_types.windowsBuild", "nt4")
    assert P.Options.from_settings().windows_build == "24h2"  # unknown values fall back to the default


def test_define_native_types_uses_the_build_layouts():
    _set("windowsBuild", "7sp1")
    view = _view()
    task = P.import_native_types(view)
    assert "TEB64" in task.summary.defined
    parsed = "\n".join(text for _kind, text in bn.PARSES)
    assert "FlsBitmapBits" in parsed and "Win32ClientProcInfo" not in parsed  # the 7 SP1 PEB, not 24H2's
    assert "Layouts: Windows 7 SP1 (6.1.7601.17514)" in _report_text("NT Types: types")
    bn.PARSES.clear()
    _set("windowsBuild", "24h2")
    again = P.import_native_types(view)
    assert "PEB64" in again.summary.defined  # defined by us before: replaced by the new build's layout
    assert "Win32ClientProcInfo" in "\n".join(text for _kind, text in bn.PARSES)


def test_build_dependent_accesses_are_marked():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, BSTORE64), (0x1009, PEB64_LOAD)])
    func.written[0x1009] = [bn.Variable("peb")]
    summary = P.annotate_view(view).summary
    assert summary.build_dependent == 1 and summary.build == "24h2"
    assert func.comments[0x1000] == "[nt-types] read TEB64.Unused (mov gs:[0x1790]) [Windows 11 24H2 layout]"
    assert func.comments[0x1009].endswith("(mov gs:[0x60])")  # every build has the PEB pointer there
    report = _report_text("NT Types: FS/GS accesses")
    assert "1 accesses touch members that other Windows builds lay out differently" in report
    assert "Layouts: Windows 11 24H2" in report and "| Build-dependent members | 1 |" in report
    _set("windowsBuild", "7sp1")
    summary = P.annotate_view(view).summary
    assert summary.build == "7sp1"
    assert func.comments[0x1000] == ("[nt-types] read TEB64.BStoreLimit (mov gs:[0x1790]) "
                                     "[Windows 7 SP1 layout]")
    assert "named after the Windows 7 SP1 layout" in _report_text("NT Types: FS/GS accesses")
    assert func.comments[0x1000].count("[nt-types]") == 1  # re-annotating replaces the line


def test_accesses_past_the_end_of_an_older_teb():
    _set("windowsBuild", "1809")
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, bytes.fromhex("65488b042550180000"))])  # gs:[1850h]
    P.annotate_view(view)
    assert func.comments[0x1000] == ("[nt-types] read TEB64+0x1850 (outside the structure) (mov gs:[0x1850]) "
                                     "[Windows 10 1809 layout]")


def test_show_type_layout_and_shared_data_follow_the_build():
    _set("windowsBuild", "7sp1")
    labels = [P._layout_label(n) for n, _b in P._layout_choices()]
    bn.queue_response("get_choice_input", labels.index("PEB64 (64-bit)"))
    markdown = P.show_type_layout(_view())
    assert markdown.startswith("# PEB64 (64-bit), Windows 7 SP1 layout\n") and ": 0x380 bytes" in markdown
    bn.queue_response("get_choice_input", labels.index("GUID"))
    assert P.show_type_layout(_view()).startswith("# GUID\n")  # the same in every build: no build named
    bn.STATE["ui"] = True
    P.define_shared_data_command(_view())
    assert "KUSER_SHARED_DATA (Windows 7 SP1 layout)" in bn.MESSAGES[-1][1]
    assert any("AltArchitecturePad" in text for _k, text in bn.PARSES)  # a member only the old layout has


def test_other_commands_import_the_build_layouts():
    _set("windowsBuild", "8.1")
    view = _view()
    view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="RtlGetCurrentPeb", user_name=True)
    P.apply_ntdll_prototypes(view)
    built = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose"])])
    pe_view = bn.BinaryView(built.image, start=0x400000, view_type="PE")
    assert P.apply_pe_headers_command(pe_view, 0x400000).summary is not None
    texts = [text for _kind, text in bn.PARSES if "struct PEB64\n{" in text]
    assert texts and all("Win32ClientProcInfo" not in t for t in texts)  # PEB64 came in the 8.1 layout


# --------------------------------------------------------------------------- Apply Prototype at Address...


def test_ask_text_tells_cancel_from_an_empty_answer():
    bn.queue_response("get_text_line_input", None)
    assert A.ask_text("p", "t") is None
    bn.queue_response("get_text_line_input", "   ")
    assert A.ask_text("p", "t") == ""
    bn.queue_response("get_text_line_input", b" NtClose \n")
    assert A.ask_text("p", "t") == "NtClose"


def test_cancel_applies_nothing():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="NtClose", user_name=True)
    bn.queue_response("get_text_line_input", None)  # Cancel, although a current name exists
    assert P.apply_prototype_at_address(view, 0x1000) is None
    assert not func.has_user_type and func.user_type is None
    plain = view.add_fake_function(0x1010, [(0x1010, b"\xc3")])
    bn.queue_response("get_text_line_input", None)  # Cancel without a current name: no list either
    assert P.apply_prototype_at_address(view, 0x1010) is None
    assert not plain.has_user_type and not [n for n, _a in bn.PROMPTS if n == "get_choice_input"]
    assert view.mutations == []


def test_the_picker_offers_only_the_views_exports():
    view = _view("x86")
    view.add_fake_function(0x1000, [(0x1000, b"\xc3")])
    bn.queue_response("get_text_line_input", "")
    bn.queue_response("get_choice_input", None)
    assert P.apply_prototype_at_address(view, 0x1000) is None
    prompt, _title, listed = [args for n, args in bn.PROMPTS if n == "get_choice_input"][-1]
    assert "32-bit" in prompt and "RtlVirtualUnwind" not in listed and "NtClose" in listed
    assert listed == [n for n in prototypes.canonical_names() if prototypes.exported_in(n, 32)]
    assert len(listed) < len(prototypes.canonical_names())
    listing = P.list_prototypes(view)  # the two views agree
    assert all(f"| {name} |" in listing for name in listed[:50])
    # a typo is matched against the same list
    bn.queue_response("get_text_line_input", "RtlVirtualUnwnd")
    bn.queue_response("get_choice_input", None)
    P.apply_prototype_at_address(view, 0x1000)
    matches = [args for n, args in bn.PROMPTS if n == "get_choice_input"][-1][2]
    assert "RtlVirtualUnwind" not in matches


def test_the_current_name_is_not_offered_when_the_bitness_lacks_it():
    view = _view("x86")
    view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="RtlVirtualUnwind", user_name=True)
    bn.queue_response("get_text_line_input", None)
    P.apply_prototype_at_address(view, 0x1000)
    prompt = [args for n, args in bn.PROMPTS if n == "get_text_line_input"][-1][0]
    assert "pick from the list" in prompt and "use RtlVirtualUnwind" not in prompt


def test_manual_apply_refuses_what_the_batch_pass_skips():
    view = _view("x86")
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")])
    with pytest.raises(ValueError, match="exists only in the 64-bit ntdll.dll; this is a 32-bit view"):
        A.apply_prototype_at(view, 0x1000, "RtlVirtualUnwind", 32)
    func.stack_adjustment = bn.OffsetWithConfidence(8)  # ret 8, NtClose pops 4
    with pytest.raises(ValueError, match="is not NtClose: it returns with ret 0x8; NtClose pops 0x4 bytes"):
        A.apply_prototype_at(view, 0x1000, "NtClose", 32)
    assert not func.has_user_type
    assert "RtlInitUnicodeString" in A.apply_prototype_at(view, 0x1000, "RtlInitUnicodeString", 32)  # ret 8 fits
    unknown = view.add_fake_function(0x1010, [(0x1010, b"\xc3")])  # no stack adjustment known: applied
    assert "NtClose" in A.apply_prototype_at(view, 0x1010, "NtClose", 32) and unknown.has_user_type
    bn.STATE["ui"] = True  # through the command: an error message, nothing applied
    bn.queue_response("get_text_line_input", "NtClose")
    assert P._safe(P.apply_prototype_at_address)(view, 0x1000).result is None
    assert "ret 0x8" in bn.MESSAGES[-1][1] and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert "RtlInitUnicodeString" in func.user_type.text  # unchanged


def test_data_pointers_keep_their_names():
    view = _view()
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x10C8, "__imp_MyWrapper"))
    text = A.apply_prototype_at(view, 0x10C8, "NtOpenProcess", 64)
    assert view.data_vars[0x10C8].name is None  # the import symbol stays
    assert text.startswith("data variable __imp_MyWrapper at 0x10c8") and "kept the name __imp_MyWrapper" in text
    assert "NtOpenProcess" in view.data_vars[0x10C8].type.target.text
    view.symbols.append(bn.Symbol(bn.SymbolType.DataSymbol, 0x10D0, "data_10d0"))  # a default name is replaced
    A.apply_prototype_at(view, 0x10D0, "NtClose", 64)
    assert view.data_vars[0x10D0].name == "NtClose"
    assert A.is_default_name("data_401000") and A.is_default_name("sub_1") and not A.is_default_name("data_")
    assert not A.is_default_name("data_main") and not A.is_default_name("__imp_MyWrapper")


def test_a_call_through_a_named_slot_keeps_the_slot_name():
    view = _view()
    caller = view.add_fake_function(0x1000, [(0x1000, b"\x90"), (0x1001, b"\xff\x15\x00\x00\x00\x00"),
                                             (0x1007, b"\xc3")])
    caller.llil[0x1001] = _op("LLIL_CALL", dest=_op("LLIL_LOAD", src=SimpleNamespace(constant=0x10C8)))
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x10C8, "__imp_MyWrapper"))
    bn.queue_response("get_text_line_input", "NtOpenProcess")
    text = P.apply_prototype_at_address(view, 0x1001).result
    assert view.data_vars[0x10C8].name is None and "kept the name __imp_MyWrapper" in text


# --------------------------------------------------------------------------- resolver results


def _getprocaddress_view():
    view = _view()
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1090, "GetProcAddress"))
    view._write(0x1050, b"NtQueryInformationProcess\x00")
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="resolve", user_name=True)
    out = bn.Variable("rax_1")
    call = _op("MLIL_CALL", address=0x1000, dest=_op("MLIL_IMPORT", constant=0x1090),
               params=[_op("MLIL_CONST", constant=0), _op("MLIL_CONST_PTR", constant=0x1050)], output=[out])
    store = _op("MLIL_STORE", address=0x1004, dest=_op("MLIL_CONST_PTR", constant=0x10C0), src=SimpleNamespace(src=out))
    func.mlil = SimpleNamespace(instructions=[call, store])
    return view, func, out


def test_rerunning_the_resolver_pass_is_up_to_date():
    view, func, _out = _getprocaddress_view()
    first = P.apply_ntdll_prototypes(view).resolved
    assert (first.typed, first.globals, first.up_to_date, first.kept) == (1, 1, 0, 0)
    second = P.apply_ntdll_prototypes(view).resolved
    assert (second.typed, second.globals, second.up_to_date, second.kept) == (0, 0, 2, 0)
    report = _report_text("NT Types: prototypes")
    assert "| GetProcAddress/LdrGetProcedureAddress results typed | 0 |" in report
    assert "| Already up to date | 2 |" in report


def test_resolver_results_respect_the_overwrite_settings():
    view, func, out = _getprocaddress_view()
    func.user_vars["rax_1"] = (bn.Type("FARPROC"), "rax_1")  # typed by hand
    out.type = bn.Type("FARPROC")
    pointer = bn.Type.pointer(view.arch, bn.Type("int (*)(void)", bn.TypeClass.FunctionTypeClass))
    view.define_user_data_var(0x10C0, pointer, "pMine")
    resolved = P.apply_ntdll_prototypes(view).resolved
    assert (resolved.typed, resolved.globals, resolved.kept) == (0, 0, 2)
    assert func.user_vars["rax_1"][0].text == "FARPROC" and view.data_vars[0x10C0].name == "pMine"
    report = _report_text("NT Types: prototypes")
    assert "kept the type of the variable you typed (set nt_types.overwriteVariables" in report
    assert "set nt_types.overwritePrototypes to replace it" in report and "| Existing types kept | 2 |" in report
    _set("overwriteVariables", True)
    resolved = P.apply_ntdll_prototypes(view).resolved
    assert (resolved.typed, resolved.kept) == (1, 1) and "NtQueryInformationProcess" in out.type.target.text
    _set("overwritePrototypes", True)
    resolved = P.apply_ntdll_prototypes(view).resolved
    assert resolved.globals == 1 and resolved.up_to_date == 1
    assert "NtQueryInformationProcess" in view.data_vars[0x10C0].type.target.text


def _ldr_view(name="LdrGetProcedureAddress"):
    view = _view()
    resolver = view.add_fake_function(0x1080, [(0x1080, b"\xc3")], name=name, user_name=True)
    view._write(0x1060, b"NtClose\x00")
    view._write(0x1040, struct.pack("<HHIQ", 7, 8, 0, 0x1060))  # ANSI_STRING
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="caller", user_name=True)
    return view, resolver, func


def _ldr_call(resolver, out_argument, extra=()):
    return _op("MLIL_CALL", address=0x1000, dest=_op("MLIL_CONST_PTR", constant=resolver.start),
               params=[_op("MLIL_VAR"), _op("MLIL_CONST_PTR", constant=0x1040), _op("MLIL_CONST", constant=0),
                       out_argument, *extra], output=[bn.Variable("status")])


def test_ldrgetprocedureaddress_types_a_global_output_argument():
    view, resolver, func = _ldr_view()
    func.mlil = SimpleNamespace(instructions=[_ldr_call(resolver, _op("MLIL_CONST_PTR", constant=0x10E0))])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert (resolved.calls, resolved.globals, resolved.typed) == (1, 1, 0)
    assert view.data_vars[0x10E0].name == "pNtClose" and "NtClose" in view.data_vars[0x10E0].type.target.text
    assert A.type_resolved_pointers(view, view.functions, 64).up_to_date == 1


def test_ldrgetprocedureaddressex_types_a_local_output_variable():
    view, resolver, func = _ldr_view("LdrGetProcedureAddressEx")
    local = bn.Variable("var_18")
    func.mlil = SimpleNamespace(instructions=[_ldr_call(resolver, _op("MLIL_ADDRESS_OF", src=local),
                                                        extra=(_op("MLIL_CONST", constant=0),))])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert (resolved.calls, resolved.typed, resolved.globals) == (1, 1, 0)
    assert "NtClose" in func.user_vars["var_18"][0].target.text
    assert any("ProcedureAddress argument points at" in d for d in resolved.details)
    assert "status" not in func.user_vars  # the NTSTATUS result is not the export


def test_ldrgetprocedureaddress_with_another_output_argument_is_reported():
    view, resolver, func = _ldr_view("LdrGetProcedureAddressForCaller")
    func.mlil = SimpleNamespace(instructions=[_ldr_call(resolver, _op("MLIL_VAR", value=SimpleNamespace(value=0x10E0)))])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert resolved.calls == 1 and resolved.typed == resolved.globals == 0 and 0x10E0 not in view.data_vars
    assert any("neither a global nor the address of a local variable" in d for d in resolved.details)
    short = _op("MLIL_CALL", address=0x1000, dest=_op("MLIL_CONST_PTR", constant=resolver.start),
                params=[_op("MLIL_VAR"), _op("MLIL_CONST_PTR", constant=0x1040)], output=[])
    func.mlil = SimpleNamespace(instructions=[short])
    assert A.type_resolved_pointers(view, view.functions, 64).typed == 0  # too few arguments: nothing typed


def test_resolved_exports_of_the_other_bitness_are_not_typed():
    view = _view("x86")
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1090, "GetProcAddress"))
    view._write(0x1050, b"RtlVirtualUnwind\x00")
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="resolve", user_name=True)
    call = _op("MLIL_CALL", address=0x1000, dest=_op("MLIL_IMPORT", constant=0x1090),
               params=[_op("MLIL_CONST", constant=0), _op("MLIL_CONST_PTR", constant=0x1050)],
               output=[bn.Variable("eax")])
    func.mlil = SimpleNamespace(instructions=[call])
    resolved = A.type_resolved_pointers(view, view.functions, 32)
    assert resolved.typed == 0 and "eax" not in func.user_vars
    assert any("exists only in the 64-bit ntdll.dll" in d for d in resolved.details)


# --------------------------------------------------------------------------- PE symbols in the file layout


def _tls_directories(code_rva):
    def directories(put, base):
        callbacks = put(struct.pack("<QQ", base + code_rva + 4, 0), 8)
        tls = struct.pack("<QQQQII", 0, 0, base + code_rva, base + callbacks, 0, 0)
        return {9: (put(tls, 8), len(tls))}
    return directories


def test_file_layout_symbols_sit_at_file_offsets():
    code = synth.SectionSpec(".text", b"\xc3" * 0x20)
    code_rva = synth.build_pe(64, sections=[code]).rvas[".text"]
    built = synth.build_pe(64, sections=[code], exports={"dll": "x.dll", "base": 1, "functions": [("f", 0)]},
                           directories=_tls_directories(code_rva))
    image = parse_headers(SourceReader(lambda o, n: built.file[o:o + n], len(built.file)))
    rva = built.export_rvas["f"]
    offset = image.rva_to_offset(rva, mapped=False)
    assert offset != rva and offset == 0x200  # file-layout case: RVA 0x1000, file offset 0x200
    view = bn.BinaryView(built.file, start=0x5000, view_type="Raw")
    summary = A.apply_pe_headers(view, 0x5000, mapped=False)
    functions = {s.name: s.address for s in view.user_symbols.values() if s.type == bn.SymbolType.FunctionSymbol}
    assert functions["f"] == 0x5000 + offset and 0x5000 + rva not in view.user_symbols
    assert functions["TlsCallback_0"] == 0x5000 + image.rva_to_offset(code_rva + 4, mapped=False)
    assert f"{0x5000 + offset:#x} function f" in summary.symbols
    mapped_view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    A.apply_pe_headers(mapped_view, 0x400000, mapped=True)
    mapped = {s.name: s.address for s in mapped_view.user_symbols.values()}
    assert mapped["f"] == 0x400000 + rva and mapped["TlsCallback_0"] == 0x400000 + code_rva + 4


def test_file_layout_symbols_without_file_data_are_reported():
    code = synth.SectionSpec(".text", b"\xc3" * 0x20)
    built = synth.build_pe(64, sections=[code], exports={"dll": "x.dll", "base": 1, "functions": [("f", 0)]})
    image = parse_headers(SourceReader(lambda o, n: built.file[o:o + n], len(built.file)))
    beyond = image.size_of_image + 0x1000  # an export RVA past every section
    data = bytearray(built.file)
    eat_offset = _export_address_table(built, image)
    struct.pack_into("<I", data, eat_offset, beyond)
    view = bn.BinaryView(bytes(data), start=0, view_type="Raw")
    summary = A.apply_pe_headers(view, 0, mapped=False)
    assert not any(s.name == "f" for s in view.user_symbols.values())
    assert any(w.startswith(f"f (RVA {beyond:#x}) not named: no section of the file holds it") for w in summary.warnings)


def _export_address_table(built, image):
    from nt_types.core.pe import parse_exports
    reader = SourceReader(lambda o, n: built.file[o:o + n], len(built.file))
    return parse_exports(reader, image, mapped=False).address_table  # a file offset in the file layout


# --------------------------------------------------------------------------- PE header, resolver and access-annotation edge cases


def _two_codeview_entries(put, base):
    rsds = struct.pack("<I", 0x53445352) + bytes(16) + struct.pack("<I", 1) + b"x.pdb\x00"
    rsds_rva = put(rsds)
    entry = struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(rsds), rsds_rva, 0)
    return {6: (put(entry * 2), 2 * len(entry))}  # two CODEVIEW entries naming one RSDS record


def test_codeview_entries_share_one_truncated_definition():
    built = synth.build_pe(64, directories=_two_codeview_entries)
    view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    real = view.parse_types_from_string

    def strict(text, *args, **kwargs):  # a C parser rejects a structure defined twice
        names = re.findall(r"struct (\w+)\s*\{", text)
        twice = sorted({name for name in names if names.count(name) > 1})
        if twice:
            raise SyntaxError(f"redefinition of '{twice[0]}'")
        return real(text, *args, **kwargs)

    view.parse_types_from_string = strict
    summary = A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)
    assert sum("CodeView RSDS record" in entry for entry in summary.defined) == 2
    assert "CV_INFO_PDB70_18" in view.types


def test_a_rejected_truncated_definition_does_not_undo_the_other_headers():
    built = synth.build_pe(64, directories=_two_codeview_entries)
    view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    real = view.parse_types_from_string

    def rejected(text, *args, **kwargs):  # the bundle parses; the truncated CodeView definition does not
        if "CV_INFO_PDB70_18" in text:
            raise SyntaxError("rejected")
        return real(text, *args, **kwargs)

    view.parse_types_from_string = rejected
    summary = A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)
    assert any(w.startswith("truncated header types not defined: rejected") for w in summary.warnings)
    assert any(entry.endswith(" IMAGE_DOS_HEADER") for entry in summary.defined)


def test_a_call_through_a_computed_slot_is_not_a_data_pointer():
    view = _view()
    caller = view.add_fake_function(0x1000, [(0x1000, b"\x90"), (0x1001, b"\xff\x56\x10"), (0x1004, b"\xc3")])

    def call_through(value):
        return _op("LLIL_CALL", dest=_op("LLIL_LOAD", src=_op("LLIL_ADD", value=value)))

    undetermined = SimpleNamespace(type=SimpleNamespace(name="UndeterminedValue"), value=0)  # call [esi+10h]
    caller.llil[0x1001] = call_through(undetermined)
    with pytest.raises(ValueError, match="the cursor is inside"):
        A.apply_prototype_at(view, 0x1001, "NtClose", 64)
    assert 0 not in view.data_vars
    stack = SimpleNamespace(type=SimpleNamespace(name="StackFrameOffset"), value=-0x14)  # call [ebp-10h]
    caller.llil[0x1001] = call_through(stack)
    assert A._call_target(caller, 0x1001) is None
    known = SimpleNamespace(type=SimpleNamespace(name="ConstantPointerValue"), value=0x10C8)  # data flow knows it
    caller.llil[0x1001] = call_through(known)
    assert A._call_target(caller, 0x1001) == ("slot", 0x10C8)
    caller.llil[0x1001] = _op("LLIL_CALL", dest=_op("LLIL_LOAD", src=_op("LLIL_CONST_PTR", constant=0x10D0)))
    assert A._call_target(caller, 0x1001) == ("slot", 0x10D0)


def test_an_upper_half_ansi_string_is_read_at_its_unsigned_address():
    high = 0xFFFF800000000000
    view = bn.BinaryView(b"\x00" * 0x100, start=high, arch="x86_64")
    real_read = view.read

    def read(addr, length):  # BinaryView.read in Binary Ninja 6.0 rejects a negative address
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        return real_read(addr, length)

    view.read = read
    resolver = view.add_fake_function(high + 0x80, [(high + 0x80, b"\xc3")], name="LdrGetProcedureAddressEx",
                                      user_name=True)
    view._write(high + 0x60, b"NtClose\x00")
    view._write(high + 0x40, struct.pack("<HHIQ", 7, 8, 0, high + 0x60))
    func = view.add_fake_function(high, [(high, b"\x90" * 4)], name="caller", user_name=True)
    local = bn.Variable("var_18")
    signed = high + 0x40 - (1 << 64)  # MLIL sign-extends the constant
    call = _op("MLIL_CALL", address=high, dest=_op("MLIL_CONST_PTR", constant=resolver.start),
               params=[_op("MLIL_VAR"), _op("MLIL_CONST_PTR", constant=signed), _op("MLIL_CONST", constant=0),
                       _op("MLIL_ADDRESS_OF", src=local), _op("MLIL_CONST", constant=0)],
               output=[bn.Variable("status")])
    func.mlil = SimpleNamespace(instructions=[call])
    resolved = A.type_resolved_pointers(view, [func], 64)
    assert (resolved.calls, resolved.typed) == (1, 1)
    assert "NtClose" in func.user_vars["var_18"][0].target.text


def test_resolver_references_match_functions_without_scanning_them_all():
    compares = []

    class Fn:
        __hash__ = None

        def __init__(self, start, name="sub"):
            self.start, self.name = start, name

        def __eq__(self, other):
            compares.append(1)
            return isinstance(other, Fn) and other.start == self.start

        def get_low_level_il_at(self, address):
            return None

    functions = [Fn(0x10000 + i) for i in range(2000)] + [Fn(0x9000, "GetProcAddress")]
    refs = [SimpleNamespace(function=Fn(0x10000 + 1999 - i % 50), address=0) for i in range(200)]
    refs.append(SimpleNamespace(function=Fn(0x5000), address=0))  # not a wanted function
    view = SimpleNamespace(get_code_refs=lambda address: refs if address == 0x9000 else [], functions=functions)
    assert list(A._resolver_calls(view, functions)) == []
    assert len(compares) <= 2 * len(refs)  # one comparison per reference, not one per function


def test_a_failed_structure_import_is_not_retried_for_every_access(monkeypatch):
    view = _view()
    funcs = [view.add_fake_function(0x1000 + 0x10 * i, [(0x1000 + 0x10 * i, PEB64_LOAD)]) for i in range(3)]
    calls = []

    def failing(*args, **kwargs):
        calls.append(args)
        raise RuntimeError("Binary Ninja rejected the bundle")

    monkeypatch.setattr(A, "import_types", failing)
    summary = A.annotate_accesses(view, funcs)
    assert len(calls) == 1
    assert (summary.pointers, summary.errors, summary.typed) == (3, 3, 0)


def test_the_access_log_is_bounded(monkeypatch):
    lines = [f"{0x1000 + i:#x} f: read PEB64*" for i in range(P._MAX_LOGGED_ACCESSES + 100)]
    monkeypatch.setattr(A, "annotate_accesses",
                        lambda *args, **kwargs: A.AccessSummary(functions=1, found=len(lines), details=lines))
    P.AccessTask(_view(), [], "FS/GS accesses in test").run()
    logged = [text for _level, text, _logger in bn.LOG if text.startswith("FS/GS accesses:")]
    assert len(logged) == 1 and logged[0].count("\n") == P._MAX_LOGGED_ACCESSES + 1
    assert logged[0].endswith("\n... 100 more")