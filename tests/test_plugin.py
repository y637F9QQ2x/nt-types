"""The Binary Ninja glue (plugin.py, bn_adapter.py) against the fake API in tests/fake_binaryninja."""

import importlib.util
import json
import os
import random
import string
import struct
from types import SimpleNamespace

import binaryninja as bn
import pytest

import synth
from nt_types import bn_adapter as A
from nt_types import plugin as P
from nt_types.core import headers, pe, prototypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PEB64_LOAD = bytes.fromhex("65488b042560000000")  # mov rax, gs:[60h]
PEB32_LOAD = bytes.fromhex("64a130000000")  # mov eax, fs:[30h]
LAST_ERROR64 = bytes.fromhex("658b042568000000")  # mov eax, gs:[68h]
THREAD64_LOAD = bytes.fromhex("65488b042588010000")  # mov rax, gs:[188h]

EXPECTED_COMMANDS = {
    "NT Types\\Define Native Types (PEB/TEB/PE)": "view",
    "NT Types\\Apply ntdll Prototypes": "view",
    "NT Types\\Apply Prototype at Address...": "address",
    "NT Types\\Annotate PEB/TEB Accesses": "view",
    "NT Types\\Annotate PEB/TEB Accesses in Current Function": "function",
    "NT Types\\Remove PEB/TEB Annotations": "view",
    "NT Types\\Remove PEB/TEB Annotations in Current Function": "function",
    "NT Types\\Define KUSER_SHARED_DATA": "view",
    "NT Types\\Apply PE Header Types at Address...": "address",
    "NT Types\\Show Type Layout...": "view",
    "NT Types\\List Bundled Prototypes": "view",
}


@pytest.fixture(autouse=True)
def _fresh_registration(monkeypatch):
    monkeypatch.setattr(P, "_REGISTERED", False)


def _registered():
    P.register()
    return {c["name"]: c for c in bn.PluginCommand.registered}


def _command(name):
    return _registered()[f"NT Types\\{name}"]["action"]


def _view(arch="x86_64", **kwargs):
    return bn.BinaryView(b"\x00" * 0x100, start=0x1000, arch=arch, **kwargs)


def _logged(level):
    return [text for lvl, text, _logger in bn.LOG if lvl == level]


def _report_text(title):
    return next(contents for _v, t, contents, _p in reversed(bn.REPORTS) if t == title)


# --------------------------------------------------------------------------- registration


def test_register_commands_and_settings():
    commands = _registered()
    assert {name: c["kind"] for name, c in commands.items()} == EXPECTED_COMMANDS
    assert all(c["description"] for c in commands.values())
    settings = bn.Settings()
    for name, props in P.SETTINGS:
        assert settings.contains(f"nt_types.{name}")
    for name in ("overwriteVariables", "addTags", "defineAliases", "createPeSymbols", "syscallTable"):
        assert settings.contains(f"nt_types.{name}")
    P.register()  # idempotent
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    # command labels that open a dialog end with "...", as Binary Ninja's own do
    assert all(name.endswith("...") for name in EXPECTED_COMMANDS if "Address" in name or "Layout" in name)


def test_entry_point_registers_under_any_package_name():
    package = "pkg_" + "".join(random.choice(string.ascii_lowercase) for _ in range(12))
    spec = importlib.util.spec_from_file_location(package, os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=[ROOT])
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[package] = module
    try:
        spec.loader.exec_module(module)
        assert {c["name"] for c in bn.PluginCommand.registered} == set(EXPECTED_COMMANDS)
    finally:
        for name in [m for m in sys.modules if m == package or m.startswith(package + ".")]:
            del sys.modules[name]


def test_validity_checks():
    commands = _registered()
    view = _view()
    arm = bn.BinaryView(b"\x00" * 16, arch="aarch64", address_size=None)
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")])
    arm_func = arm.add_fake_function(0, [(0, b"\x00\x00\x00\x00")])
    assert commands["NT Types\\Define Native Types (PEB/TEB/PE)"]["is_valid"](view) is True
    assert commands["NT Types\\Define Native Types (PEB/TEB/PE)"]["is_valid"](None) is False
    assert commands["NT Types\\Annotate PEB/TEB Accesses in Current Function"]["is_valid"](view, func) is True
    assert commands["NT Types\\Annotate PEB/TEB Accesses in Current Function"]["is_valid"](arm, arm_func) is False
    assert commands["NT Types\\Annotate PEB/TEB Accesses"]["is_valid"](view) is True
    assert commands["NT Types\\Annotate PEB/TEB Accesses"]["is_valid"](arm) is False  # no x86/x64 code


def test_options_defaults_and_invalid_values():
    P._register_settings()
    options = P.Options.from_settings()
    assert options == P.Options("auto", False, False, True, True, "auto", True, False, True, True, True, "none")
    bn.Settings().set_string("nt_types.bitness", "bogus")
    assert P.Options.from_settings().bitness == "auto"
    bn.Settings().set_string("nt_types.syscallTable", "24H2")
    assert P.Options.from_settings().syscall_table == "24h2"
    bn.Settings.reset()
    assert P.Options.from_settings() == options  # unregistered keys fall back to our defaults


def test_setting_descriptions_name_their_scope():
    props = dict(P.SETTINGS)
    assert "Overwrite typed variables" in props["overwritePrototypes"]["description"]
    assert "Annotate PEB/TEB Accesses" in props["overwriteVariables"]["description"]
    assert props["overwriteVariables"]["default"] is False


# --------------------------------------------------------------------------- type import


def test_define_native_types_command():
    view = _view()
    task = _command("Define Native Types (PEB/TEB/PE)")(view)
    expected = {headers.type_name(n, 64) for n in headers.HEADER_NAMES}
    assert expected <= set(task.summary.defined)
    assert expected <= set(view.types)
    assert "_KTHREAD" not in view.types  # opaque: declared, never defined
    assert {"PEB", "PPEB", "TEB", "PTEB", "RTL_CRITICAL_SECTION"} <= set(task.summary.aliases)
    assert "KPCR" not in task.summary.aliases  # no kernel structures in a user-mode view
    state = json.loads(view.metadata[A.STATE_KEY])
    assert state["format"] == "nt-types-state" and state["version"] == A.STATE_VERSION == 1
    assert set(state["defined_types"]) >= set(task.summary.defined) | set(task.summary.aliases)
    assert A.METADATA_KEY not in view.metadata  # the older plain list is read, never written
    assert task.summary.style == "bn" and task.summary.parser == "view"  # no platform: parsed in the view
    assert view.undo_groups >= 1
    assert "Aliases defined" in _report_text("NT Types: types")
    with_platform = _view(platform=bn.Platform(bn.Architecture("x86_64")))
    assert A.import_types(with_platform, ["PEB64"]).parser == "isolated"
    assert any("syntax" in t for t in _logged("debug"))  # parser details are debug output


def test_aliases_respect_existing_names():
    view = _view(platform=bn.Platform(bn.Architecture("x86_64"), types={"PPEB": bn.Type("struct winternl_PEB*")}))
    A.import_types(view, ["PEB64", "TEB64"])
    defined = A.define_aliases(view, 64)
    assert "PEB" in defined and "PPEB" not in defined and "KPCR" not in defined
    assert A.define_aliases(view, 64) == [] or "PEB" not in A.define_aliases(view, 64)


def test_import_keeps_foreign_user_types_and_replaces_own():
    view = _view()
    view.types["PEB64"] = bn.Type("struct PEB64", width=0x10)
    summary = A.import_types(view, ["PEB64"])
    assert "PEB64" in summary.kept and "PEB64" not in summary.defined
    assert any("PEB64" in w and "0x10" in w for w in summary.warnings)
    again = A.import_types(view, ["TEB64"])
    assert "UNICODE_STRING64" in again.defined  # defined by us before: replaced, not kept
    replaced = A.import_types(view, ["PEB64"], replace_user_types=True)
    assert "PEB64" in replaced.defined


def test_types_named_in_the_older_plain_list_count_as_ours():
    view = _view()
    view.types["PEB64"] = bn.Type("struct PEB64", width=0x10)
    view.metadata[A.METADATA_KEY] = ["PEB64", "OLD_TYPE"]  # what earlier versions stored
    summary = A.import_types(view, ["PEB64"])
    assert "PEB64" in summary.defined and "PEB64" not in summary.kept
    state = json.loads(view.metadata[A.STATE_KEY])
    assert {"PEB64", "OLD_TYPE"} <= set(state["defined_types"])  # carried over into the versioned state
    assert view.metadata[A.METADATA_KEY] == ["PEB64", "OLD_TYPE"]  # left as it was


@pytest.mark.parametrize("stored", [
    "{not json", "[1, 2]", json.dumps("text"), b"\xff\xfe",
    json.dumps({"format": "nt-types-state", "version": 0, "defined_types": ["PEB64"]}),
    json.dumps({"format": "other", "version": 1, "defined_types": ["PEB64"]}),
    json.dumps({"format": "nt-types-state", "version": True, "defined_types": ["PEB64"]}),
    json.dumps({"format": "nt-types-state", "version": 1, "defined_types": "PEB64"}),
    json.dumps({"format": "nt-types-state", "version": 1, "defined_types": [1]}),
    {"format": "nt-types-state"}, 7, "[" * 100000,
])
def test_corrupt_or_unknown_state_counts_as_empty(stored):
    view = _view()
    view.types["PEB64"] = bn.Type("struct PEB64", width=0x10)
    view.metadata[A.STATE_KEY] = stored
    assert A._defined_by_us(view) == set()
    summary = A.import_types(view, ["PEB64"])  # no exception: the foreign PEB64 is kept
    assert "PEB64" in summary.kept and "PEB64" not in summary.defined
    assert any("ignoring" in t for t in _logged("debug"))
    assert "PEB64" not in json.loads(view.metadata[A.STATE_KEY])["defined_types"]  # rewritten as version 1


def test_state_of_a_newer_version_is_ignored_and_never_overwritten():
    view = _view()
    view.types["PEB64"] = bn.Type("struct PEB64", width=0x10)
    newer = json.dumps({"format": "nt-types-state", "version": 99, "defined_types": ["PEB64"], "more": {"x": 1}})
    view.metadata[A.STATE_KEY] = newer
    assert A._defined_by_us(view) == set()  # its meaning is unknown here: nothing counts as ours
    summary = A.import_types(view, ["PEB64", "TEB64"])  # no exception: the foreign PEB64 is kept
    assert "PEB64" in summary.kept and "TEB64" in summary.defined
    assert any("version 99" in t for t in _logged("debug"))
    assert view.metadata[A.STATE_KEY] == newer  # left for the newer version, byte for byte


def test_import_falls_back_to_less_specific_syntax():
    bn.STATE["reject"] = {"isolated": ["__offset", "__ptr64"], "view": ["__offset", "__ptr64"]}
    summary = A.import_types(_view(), ["PEB64"])
    assert summary.style in ("compat", "portable")
    assert any("fallback" in w for w in summary.warnings)
    bn.STATE["reject"] = {"isolated": ["struct"], "view": ["struct"]}
    with pytest.raises(A.TypeImportError):
        A.import_types(_view(), ["PEB64"])


def test_bitness_setting_both_and_kernel_import():
    P._register_settings()
    bn.Settings().set_string("nt_types.bitness", "both")
    view = _view()
    task = P.import_native_types(view)
    assert {"PEB32", "PEB64", "TEB32", "TEB64"} <= set(task.summary.defined)
    bn.Settings().set_string("nt_types.imageMode", "kernel")
    kernel = P.import_native_types(_view())
    assert {"KPCR32", "KPCR64", "KPRCB64"} <= set(kernel.summary.defined)


def test_task_failure_is_shown_to_the_user():
    bn.STATE["ui"] = True
    bn.STATE["reject"] = {"isolated": ["struct"], "view": ["struct"]}
    task = P.import_native_types(_view())
    assert task.summary is None
    assert bn.MAIN_THREAD and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert "Define Native Types failed" in bn.MESSAGES[-1][1] and "See the log" in bn.MESSAGES[-1][1]


# --------------------------------------------------------------------------- prototypes


def test_apply_ntdll_prototypes_to_functions_and_imports():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="NtClose", user_name=True)
    kept = view.add_fake_function(0x1010, [(0x1010, b"\xc3")], name="ZwQueryInformationProcess", user_name=True)
    kept.has_user_type = True
    other = view.add_fake_function(0x1020, [(0x1020, b"\xc3")], name="main", user_name=True)
    view.add_fake_function(0x1030, [(0x1030, b"\xc3")], name="EtwEventWrite", user_name=True)
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1080, "__imp_NtAllocateVirtualMemory"))
    task = _command("Apply ntdll Prototypes")(view)
    summary = task.summary
    assert (summary.functions, summary.imports, summary.kept, summary.errors) == (2, 1, 1, 0)
    assert "NtClose" in func.user_type.text and other.user_type is None
    pointer = view.data_vars[0x1080].type
    assert pointer.type_class == bn.TypeClass.PointerTypeClass and "NtAllocateVirtualMemory" in pointer.target.text
    assert "MEM_ALLOCATION_TYPE AllocationType" in pointer.target.text  # flag parameters use the enumerations
    assert {"NTSTATUS", "HANDLE"} <= set(summary.support_types)
    report = _report_text("NT Types: prototypes")
    assert "0x1000 function NtClose: NTSTATUS NtClose(HANDLE Handle)" in report  # the applied prototype
    assert "kept (it has a user type; set nt_types.overwritePrototypes" in report
    assert "Already up to date" in report and view.undo_groups == 1  # one undo step for everything
    again = P.apply_ntdll_prototypes(view).summary
    assert (again.functions, again.up_to_date, again.kept) == (0, 3, 1)  # re-runs are not "kept"


def test_prototypes_skip_other_bitness_and_mismatched_ret():
    view = _view("x86")
    unwind = view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="RtlVirtualUnwind", user_name=True)
    close = view.add_fake_function(0x1010, [(0x1010, b"\xc3")], name="NtClose", user_name=True)
    close.stack_adjustment = bn.OffsetWithConfidence(8)  # ret 8: not NtClose (ret 4)
    good = view.add_fake_function(0x1020, [(0x1020, b"\xc3")], name="RtlInitUnicodeString", user_name=True)
    good.stack_adjustment = bn.OffsetWithConfidence(8)
    summary = P.apply_ntdll_prototypes(view).summary
    assert unwind.user_type is None and close.user_type is None and good.user_type is not None
    assert summary.skipped == 2
    report = _report_text("NT Types: prototypes")
    assert "exists only in the 64-bit ntdll.dll" in report and "returns with ret 0x8" in report


def test_nothing_found_explains_why():
    P.apply_ntdll_prototypes(_view())
    assert "No function or import with the name of a bundled ntdll export" in _report_text("NT Types: prototypes")


def test_prototype_task_can_be_cancelled():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="NtClose", user_name=True)
    stub = view.add_fake_function(0x1010, [(0x1010, bytes.fromhex("4c8bd1b80f0000000f05c3"))])
    task = P.PrototypeTask(view)
    assert task.can_cancel
    task.cancelled = True
    task.start()
    assert func.user_type is None and stub.comments == {} and view.types == {} and view.mutations == []
    assert task.summary.functions == 0 and task.summary.support_types == [] and task.resolved.stubs == 0
    report = _report_text("NT Types: prototypes")
    assert report.startswith("# NT Types: prototypes in sample.bin (cancelled)") and "Cancelled after" in report
    assert "No function or import with the name" not in report  # nothing was looked for, so nothing is explained
    P.apply_ntdll_prototypes(view)  # not cancelled: the same view is typed as usual
    assert "NtClose" in func.user_type.text and stub.comments
    assert not _report_text("NT Types: prototypes").startswith("# NT Types: prototypes in sample.bin (cancelled)")


def test_prototype_passes_stop_when_cancelled():
    view = _view()
    view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="NtClose", user_name=True)
    view.add_fake_function(0x1010, [(0x1010, b"\xc3")], name="NtOpenProcess", user_name=True)
    assert len(A.collect_prototype_targets(view, cancelled=iter([False, True]).__next__)) == 1
    targets = A.collect_prototype_targets(view)
    summary = A.apply_prototypes(view, targets, 64, cancelled=iter([False, False, True]).__next__)
    assert summary.cancelled and summary.functions == 1  # the support types, then the first target
    resolved = A.type_resolved_pointers(view, view.functions, 64, cancelled=lambda: True)
    assert resolved.cancelled and resolved.stubs == 0


def test_import_task_can_be_cancelled(monkeypatch):
    view = _view()
    task = P.ImportTask(view)
    assert task.can_cancel
    task.cancelled = True
    task.start()
    assert task.summary is None and view.types == {} and not bn.REPORTS
    assert any("cancelled before any type was defined" in t for t in _logged("info"))
    later = _view()
    task = P.ImportTask(later)
    original = A.import_types

    def import_then_cancel(*args, **kwargs):
        result = original(*args, **kwargs)
        task.cancelled = True  # the user cancels while the types are being defined
        return result

    monkeypatch.setattr(A, "import_types", import_then_cancel)
    monkeypatch.setattr(A, "define_aliases", lambda *args: pytest.fail("aliases defined after a cancel"))
    task.start()
    assert task.summary.defined and task.summary.aliases == [] and "PEB64" in later.types
    assert not [r for r in bn.REPORTS if r[1] == "NT Types: types"]
    assert any("cancelled after the structures were defined" in t for t in _logged("info"))


def test_smaller_platform_types_are_replaced():
    platform = bn.Platform(bn.Architecture("x86_64"), types={
        "PROCESSINFOCLASS": SimpleNamespace(members=[1, 2, 3], width=4),
        "HANDLE": bn.Type("void*", width=8)})
    view = _view(platform=platform)
    view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="NtQueryInformationProcess", user_name=True)
    summary = P.apply_ntdll_prototypes(view).summary
    assert "PROCESSINFOCLASS" in summary.support_types and "HANDLE" not in summary.support_types
    assert any("PROCESSINFOCLASS" in r and "3 members" in r for r in summary.replaced_platform_types)


def test_getprocaddress_results_are_typed():
    view = _view()
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1090, "GetProcAddress"))
    view._write(0x1050, b"NtQueryInformationProcess\x00")
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="resolve", user_name=True)
    out = bn.Variable("rax_1")
    call = SimpleNamespace(operation=SimpleNamespace(name="MLIL_CALL"), address=0x1000,
                           dest=SimpleNamespace(operation=SimpleNamespace(name="MLIL_IMPORT"), constant=0x1090),
                           params=[SimpleNamespace(constant=0), SimpleNamespace(constant=0x1050)], output=[out])
    store = SimpleNamespace(operation=SimpleNamespace(name="MLIL_STORE"), address=0x1004,
                            dest=SimpleNamespace(constant=0x10C0), src=SimpleNamespace(src=out))
    func.mlil = SimpleNamespace(instructions=[call, store])
    resolved = P.apply_ntdll_prototypes(view).resolved
    assert (resolved.calls, resolved.typed, resolved.globals) == (1, 1, 1)
    assert "NtQueryInformationProcess" in func.user_vars["rax_1"][0].target.text
    assert view.data_vars[0x10C0].name == "pNtQueryInformationProcess"


def test_ldrgetprocedureaddress_with_an_ansi_string_name():
    view = _view()
    resolver = view.add_fake_function(0x1080, [(0x1080, b"\xc3")], name="LdrGetProcedureAddress", user_name=True)
    view._write(0x1060, b"NtClose\x00")
    view._write(0x1040, struct.pack("<HHIQ", 7, 8, 0, 0x1060))  # ANSI_STRING
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="caller", user_name=True)
    call = SimpleNamespace(operation=SimpleNamespace(name="MLIL_CALL"), address=0x1000,
                           dest=SimpleNamespace(operation=SimpleNamespace(name="MLIL_CONST_PTR"),
                                                constant=resolver.start),
                           params=[SimpleNamespace(constant=0), SimpleNamespace(constant=0x1040)], output=[])
    func.mlil = SimpleNamespace(instructions=[call, SimpleNamespace(operation=SimpleNamespace(name="MLIL_RET"))])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert resolved.calls == 1 and resolved.typed == 0  # the result goes through a pointer argument


def test_direct_syscall_stubs_are_commented_and_tagged():
    P._register_settings()
    view = _view()
    stub = view.add_fake_function(0x1000, [(0x1000, bytes.fromhex("4c8bd1b80f000000")), (0x1008, b"\x0f\x05"),
                                           (0x100a, b"\xc3")])
    resolved = P.apply_ntdll_prototypes(view).resolved
    assert resolved.stubs == 1 and "direct system call 0xf via syscall" in stub.comments[0x1000]
    assert "set nt_types.syscallTable" in stub.comments[0x1000]
    assert stub.tag_map[0x1000][0].type.name == A.SYSCALL_TAG
    bn.Settings().set_string("nt_types.syscallTable", "24h2")
    P.apply_ntdll_prototypes(view)
    assert "NtClose in Windows 11 24H2 numbering" in stub.comments[0x1000]
    assert stub.comments[0x1000].count("[nt-types]") == 1 and len(stub.tag_map[0x1000]) == 1


def test_apply_prototype_at_address_renames_only_default_names():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")])
    bn.queue_response("get_text_line_input", "NtClose")
    task = _command("Apply Prototype at Address...")(view, 0x1000)
    assert isinstance(task, P.CommandTask) and task.can_cancel  # the typing runs off the UI thread
    text = task.result
    assert "NtClose" in text and func.name == "NtClose" and func.has_user_type and "renamed from sub_1000" in text
    exported = view.add_fake_function(0x1010, [(0x1010, b"\xc3")], name="MyCreateFile")  # auto (export) symbol
    bn.queue_response("get_text_line_input", "NtCreateFile")
    text = P.apply_prototype_at_address(view, 0x1010).result
    assert exported.name == "MyCreateFile" and "kept the name MyCreateFile" in text
    bn.queue_response("get_text_line_input", "ZwClose")
    text = P.apply_prototype_at_address(view, 0x1040).result
    assert "data variable ZwClose" in text and view.data_vars[0x1040].name == "ZwClose"
    assert A.is_default_name("sub_401000") and A.is_default_name("j_sub_1a") and A.is_default_name("")
    assert not A.is_default_name("sub_main") and not A.is_default_name("NtClose")


def test_apply_prototype_at_a_call_types_the_callee_or_the_slot():
    view = _view()
    callee = view.add_fake_function(0x1080, [(0x1080, b"\xc3")])
    caller = view.add_fake_function(0x1000, [(0x1000, b"\x90"), (0x1001, b"\xe8\x00\x00\x00\x00"),
                                             (0x1006, b"\xff\x15\x00\x00\x00\x00"), (0x100c, b"\xc3")])
    caller.llil[0x1001] = SimpleNamespace(operation=SimpleNamespace(name="LLIL_CALL"),
                                          dest=SimpleNamespace(operation=SimpleNamespace(name="LLIL_CONST_PTR"),
                                                               constant=0x1080))
    caller.llil[0x1006] = SimpleNamespace(
        operation=SimpleNamespace(name="LLIL_CALL"),
        dest=SimpleNamespace(operation=SimpleNamespace(name="LLIL_LOAD"), src=SimpleNamespace(constant=0x10C8)))
    bn.queue_response("get_text_line_input", "NtClose")
    text = P.apply_prototype_at_address(view, 0x1001).result
    assert callee.has_user_type and callee.name == "NtClose" and "callee of the instruction at 0x1001" in text
    bn.queue_response("get_text_line_input", "NtOpenProcess")
    text = P.apply_prototype_at_address(view, 0x1006).result
    assert view.data_vars[0x10C8].name == "NtOpenProcess" and "calls through" in text  # no name yet: named
    bn.STATE["ui"] = True
    bn.queue_response("get_text_line_input", "NtClose")
    assert _command("Apply Prototype at Address...")(view, 0x100c).result is None  # a plain instruction: refused
    assert "the cursor is inside sub_1000" in bn.MESSAGES[-1][1] and 0x100c not in view.data_vars


def test_apply_prototype_name_entry():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")], name="NtClose", user_name=True)
    bn.queue_response("get_text_line_input", "")  # empty OK: the current name's prototype
    assert "NtClose" in P.apply_prototype_at_address(view, 0x1000).result and func.has_user_type
    bn.queue_response("get_text_line_input", "NtOpenProces")  # a typo: offer close matches
    bn.queue_response("get_choice_input", 0)
    view.add_fake_function(0x1010, [(0x1010, b"\xc3")])
    assert "NtOpenProcess" in P.apply_prototype_at_address(view, 0x1010).result
    prompt = [args for name, args in bn.PROMPTS if name == "get_choice_input"][-1]
    assert "Did you mean" in prompt[0] and prompt[2][0] == "NtOpenProcess"
    bn.queue_response("get_text_line_input", "  ")  # empty and no current name: pick from the list
    bn.queue_response("get_choice_input", None)
    assert P.apply_prototype_at_address(view, 0x1020) is None
    listed = [args for name, args in bn.PROMPTS if name == "get_choice_input"][-1][2]
    assert listed == [n for n in prototypes.canonical_names() if prototypes.exported_in(n, 64)]
    assert "RtlVirtualUnwind" in listed  # x64: the x64-only exports are offered


@pytest.mark.parametrize("typed", ["ntdll!NtClose", "__imp_NtClose"])
def test_decorated_names_are_reduced_to_the_export(typed):
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")])
    bn.queue_response("get_text_line_input", typed)
    text = P.apply_prototype_at_address(view, 0x1000).result
    assert func.name == "NtClose" and "renamed from sub_1000" in text and "NtClose" in func.user_type.text
    bn.queue_response("get_text_line_input", typed)
    P.apply_prototype_at_address(view, 0x1040)  # a data pointer is named after the export too
    assert view.data_vars[0x1040].name == "NtClose"


def test_apply_prototype_unknown_name_is_reported():
    bn.STATE["ui"] = True
    bn.queue_response("get_text_line_input", "QQQQQQQQ")
    assert _command("Apply Prototype at Address...")(_view(), 0x1000) is None
    assert any("QQQQQQQQ" in t for t in _logged("error"))
    assert bn.MESSAGES and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert "'QQQQQQQQ'" not in bn.MESSAGES[-1][1] and "List Bundled Prototypes" in bn.MESSAGES[-1][1]


def test_list_bundled_prototypes():
    markdown = _command("List Bundled Prototypes")(_view("x86"))
    assert "| NtClose | `NTSTATUS __stdcall NtClose(HANDLE Handle)` |" in markdown
    assert "RtlVirtualUnwind" not in markdown  # x64 only
    assert f"{len(prototypes.PROTOTYPES)} exports" in markdown


# --------------------------------------------------------------------------- FS/GS accesses


@pytest.mark.parametrize("arch, code, type_name", [("x86_64", PEB64_LOAD, "PEB64"), ("x86", PEB32_LOAD, "PEB32")])
def test_annotate_accesses(arch, code, type_name):
    view = _view(arch)
    func = view.add_fake_function(0x1000, [(0x1000, code), (0x1000 + len(code), b"\xc3")])
    func.written[0x1000] = [bn.Variable("var_peb")]
    func.comments[0x1000] = "mine"
    task = _command("Annotate PEB/TEB Accesses")(view)
    summary = task.summary
    assert (summary.functions, summary.found, summary.pointers, summary.typed) == (1, 1, 1, 1)
    assert func.comments[0x1000].startswith("mine") and "read TEB" in func.comments[0x1000]
    assert f"-> {type_name}*" in func.comments[0x1000]
    assert f"struct {type_name}*" in func.user_vars["var_peb"][0].text
    assert func.tag_map[0x1000][0].type.name == A.ACCESS_TAG and summary.tagged == 1
    again = P.annotate_function(view, func)
    assert (again.summary.typed, again.summary.kept, again.summary.up_to_date) == (0, 0, 1)
    assert func.comments[0x1000].count("ProcessEnvironmentBlock") == 1 and len(func.tag_map[0x1000]) == 1
    assert any("FS/GS accesses:\n" in t for t in _logged("info"))  # the full list is logged


def test_user_typed_variables_are_kept_unless_the_setting_says_otherwise():
    P._register_settings()
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, PEB64_LOAD)])
    var = bn.Variable("mine")
    func.written[0x1000] = [var]
    func.user_vars["mine"] = (bn.Type("int"), "mine")
    task = P.annotate_view(view)
    assert task.summary.kept == 1 and func.user_vars["mine"][0].text == "int"
    assert "set nt_types.overwriteVariables" in _report_text("NT Types: FS/GS accesses")
    bn.Settings().set_bool("nt_types.overwritePrototypes", True)  # the prototype setting does not retype variables
    assert P.annotate_view(view).summary.kept == 1
    bn.Settings().set_bool("nt_types.overwriteVariables", True)
    assert P.annotate_view(view).summary.typed == 1 and "PEB64" in func.user_vars["mine"][0].text


def test_annotate_teb_field_without_variable_typing():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, LAST_ERROR64)])
    summary = A.annotate_accesses(view, [func], type_variables=False)
    assert (summary.found, summary.pointers, summary.typed) == (1, 0, 0)
    assert "read TEB64.LastErrorValue (mov gs:[0x68])" in func.comments[0x1000] and func.tag_map == {}


def test_annotate_cancel():
    view = _view()
    funcs = [view.add_fake_function(0x1000 + 0x10 * i, [(0x1000 + 0x10 * i, LAST_ERROR64)]) for i in range(3)]
    summary = A.annotate_accesses(view, funcs, cancelled=lambda: True)
    assert summary.functions == 0 and summary.cancelled and summary.total == 3
    task = P.AccessTask(view, funcs, "test")
    task.cancelled = True
    task.start()
    report = _report_text("NT Types: FS/GS accesses")
    assert report.startswith("# NT Types: test (cancelled)") and "Cancelled after 0 of 3 functions" in report


def test_non_x86_functions_are_counted_and_explained():
    view = _view()
    view.add_fake_function(0x1000, [(0x1000, LAST_ERROR64)])
    view.add_fake_function(0x1010, [(0x1010, b"\x00" * 4)], arch=bn.Architecture("aarch64"))
    summary = P.annotate_view(view).summary
    assert summary.skipped_other_arch == 1 and summary.functions == 1
    assert "1 functions are not x86/x64 code" in _report_text("NT Types: FS/GS accesses")


def test_blocks_without_segment_prefixes_are_not_decoded(monkeypatch):
    view = _view()
    plain = view.add_fake_function(0x1000, [(0x1000, b"\x90"), (0x1001, b"\xc3")])
    decoded = []
    monkeypatch.setattr(A, "decode_segment_access", lambda code, arch: decoded.append(code))
    assert A.find_accesses(view, plain, 64) == [] and decoded == []
    mixed = view.add_fake_function(0x1010, [(0x1010, b"\x90"), (0x1011, LAST_ERROR64)])
    A.find_accesses(view, mixed, 64)
    assert decoded == [LAST_ERROR64]  # only the instruction with the prefix


def test_access_scan_without_basic_blocks_and_with_data_flow():
    view = _view("x86")
    func = view.add_fake_function(0x1000, [(0x1000, bytes.fromhex("648b048d100e0000"))])  # fs:[ecx*4+0E10h]
    func.use_basic_blocks = False
    found = A.find_accesses(view, func, 32, A.SegmentFields(("TEB32", "TEB64")))
    assert found[0][1].field == "TlsSlots[ecx]"
    func.register_values[(0x1000, "ecx")] = 2
    found = A.find_accesses(view, func, 32, A.SegmentFields(("TEB32", "TEB64")))
    assert found[0][1].field == "TlsSlots[2]"
    view.instruction_lengths[0x1000] = 0
    assert A.find_accesses(view, func, 32) == []


def test_kernel_image_annotates_the_kpcr():
    built = synth.build_pe(64, subsystem=1, imports=[("ntoskrnl.exe", ["IoCreateDevice"])])
    view = bn.BinaryView(built.file, start=0, view_type="PE")
    func = view.add_fake_function(0x100000, [(0x100000, THREAD64_LOAD)])
    func.written[0x100000] = [bn.Variable("thread")]
    task = P.annotate_view(view)
    assert task.summary.mode == "kernel" and task.summary.found == 1
    assert "read KPCR64.Prcb.CurrentThread -> _KTHREAD*" in func.comments[0x100000]
    assert "struct _KTHREAD*" in func.user_vars["thread"][0].text
    assert "KPCR64" in view.types and "FS/GS point at the KPCR" in _report_text("NT Types: FS/GS accesses")


def test_efi_and_none_mode_explain_why_nothing_is_annotated():
    built = synth.build_pe(64, subsystem=10)
    view = bn.BinaryView(built.file, start=0, view_type="PE")
    func = view.add_fake_function(0x100000, [(0x100000, PEB64_LOAD)])
    bn.STATE["ui"] = True
    task = P.annotate_view(view)
    assert task.summary is None and func.comments == {}
    assert "EFI or boot application" in bn.MESSAGES[-1][1] and "Image mode" in bn.MESSAGES[-1][1] and bn.MAIN_THREAD
    assert len(bn.MESSAGES) == 1 and bn.REPORTS == []  # one dialog for a one-line result, not two
    assert any("EFI or boot application" in t for t in _logged("warn"))
    P._register_settings()
    bn.Settings().set_string("nt_types.imageMode", "none")
    bn.MESSAGES.clear()
    assert P.annotate_view(_view()).summary is None and len(bn.MESSAGES) == 1 and bn.REPORTS == []
    bn.STATE["ui"] = False  # headless: the log has it, nothing pops up
    bn.MESSAGES.clear()
    P.annotate_view(_view())
    assert bn.MESSAGES == [] and bn.REPORTS == []


def test_image_kind_of_raw_and_mapped_dumps():
    driver = synth.build_pe(64, subsystem=1, imports=[("ntoskrnl.exe", ["IoCreateDevice"])])
    assert A.image_kind(bn.BinaryView(driver.image, start=0x140000000, view_type="Mapped")) == "kernel"
    assert A.image_kind(bn.BinaryView(driver.file, start=0, view_type="Raw")) == "kernel"
    user = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose"])])
    assert A.image_kind(bn.BinaryView(user.file, start=0, view_type="Raw")) == "user"
    assert A.image_kind(_view()) == "user"  # no MZ
    assert A.image_kind(bn.BinaryView(b"MZ" + bytes(0x40), start=0, view_type="Raw")) == "user"  # broken headers
    assert A.image_is_kernel(bn.BinaryView(driver.file, start=0, view_type="PE"))


def test_remove_annotations():
    view = _view()
    func = view.add_fake_function(0x1000, [(0x1000, LAST_ERROR64), (0x1008, PEB64_LOAD)])
    func.comments[0x1000] = "keep me"
    A.annotate_accesses(view, [func], tags=True)
    assert len(func.tag_map) == 2
    task = _command("Remove PEB/TEB Annotations")(view)
    assert isinstance(task, P.RemovalTask) and task.can_cancel  # the whole-view pass runs as a cancellable task
    summary = task.summary
    assert (summary.functions, summary.comments, summary.tags) == (1, 2, 2)
    assert summary.scanned == 1 and not summary.cancelled
    assert func.comments[0x1000] == "keep me" and func.comments[0x1008] == "" and func.tag_map == {}
    assert P.remove_function_annotations(view, func).comments == 0


def test_remove_annotations_cancel():
    view = _view()
    funcs = [view.add_fake_function(0x1000 + 0x10 * i, [(0x1000 + 0x10 * i, LAST_ERROR64)]) for i in range(3)]
    A.annotate_accesses(view, funcs, tags=True)
    before = {f.start: dict(f.comments) for f in funcs}
    bn.STATE["ui"] = True
    task = P.RemovalTask(view)
    task.cancelled = True
    task.start()
    assert task.summary.cancelled and task.summary.scanned == 0 and task.summary.comments == 0
    assert {f.start: dict(f.comments) for f in funcs} == before and all(f.tag_map for f in funcs)
    assert "Cancelled after 0 of 3 functions" in bn.MESSAGES[-1][1] and bn.MAIN_THREAD
    stopped = A.remove_annotations(view, funcs, cancelled=iter([False, True]).__next__)
    assert stopped.cancelled and stopped.scanned == 1 and stopped.functions == 1  # the first function only
    assert "[nt-types]" not in funcs[0].comments[funcs[0].start] and "[nt-types]" in funcs[1].comments[funcs[1].start]


# --------------------------------------------------------------------------- KUSER_SHARED_DATA / PE headers / layout


@pytest.mark.parametrize("mode, address", [("user", headers.SHARED_DATA_USER_ADDRESS),
                                           ("kernel", headers.SHARED_DATA_KERNEL_ADDRESS[64])])
def test_define_shared_data(mode, address):
    _registered()
    bn.Settings().set_string("nt_types.imageMode", mode)
    bn.STATE["ui"] = True
    view = _view()
    task = _command("Define KUSER_SHARED_DATA")(view)
    assert isinstance(task, P.CommandTask) and task.can_cancel  # the type import runs off the UI thread
    assert task.result == address
    assert view.get_segment_at(address) is not None
    assert view.data_vars[address].name == A.SHARED_DATA_NAME
    assert "KUSER_SHARED_DATA" in view.data_vars[address].type.text
    assert "zero-filled placeholder" in bn.MESSAGES[-1][1] and "zero-filled" in view.comments[address]
    assert view.file.navigations[-1][1] == address
    P.define_shared_data_command(view)
    assert "existing segment there was reused" in bn.MESSAGES[-1][1] and "redefined" in bn.MESSAGES[-1][1]


def test_shared_data_and_prototype_commands_report_from_their_task(monkeypatch):
    """The typing runs in a CommandTask: its message, navigation and errors go through the UI thread."""
    bn.STATE["ui"] = True
    view = _view()
    task = P.define_shared_data_command(view)
    assert task.started and task.result == headers.SHARED_DATA_USER_ADDRESS
    assert len(bn.MAIN_THREAD) == 2  # the message and the navigation
    func = view.add_fake_function(0x1000, [(0x1000, b"\xc3")])
    bn.queue_response("get_text_line_input", "NtClose")
    before = len(bn.MAIN_THREAD)
    task = P.apply_prototype_at_address(view, 0x1000)
    assert func.has_user_type and "NtClose" in task.result and len(bn.MAIN_THREAD) == before + 1

    def broken(*_args, **_kwargs):
        raise RuntimeError("cannot define it")
    monkeypatch.setattr(A, "define_shared_data", broken)
    failed = P.define_shared_data_command(_view())
    assert failed.result is None and bn.MESSAGES[-1][1] == "cannot define it"
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert any("Define KUSER_SHARED_DATA failed: cannot define it" in t for t in _logged("error"))


@pytest.mark.parametrize("bits", [32, 64])
def test_apply_pe_headers_on_mapped_image(bits):
    built = synth.build_pe(bits, exports={"dll": "x.dll", "base": 1, "functions": [("f", 0)]},
                           imports=[("ntdll.dll", ["NtClose"])])
    view = bn.BinaryView(built.image, start=0x400000, view_type="PE", arch="x86" if bits == 32 else "x86_64")
    task = _command("Apply PE Header Types at Address...")(view, 0x400000)
    assert isinstance(task, P.PeHeaderTask) and task.can_cancel  # parse and placements run off the UI thread
    summary = task.summary
    assert not summary.cancelled
    labels = [entry.split(" ", 1)[1] for entry in summary.defined]
    assert labels[:2] == ["IMAGE_DOS_HEADER", f"IMAGE_NT_HEADERS{bits}"]
    assert "IMAGE_EXPORT_DIRECTORY" in labels and "IMAGE_IMPORT_DESCRIPTOR[2]" in labels
    assert "export name f" in labels and any(l.startswith("import address table of ntdll.dll") for l in labels)
    assert 0x400000 in view.data_vars and 0x400000 + built.nt_offset in view.data_vars
    iat = next(s for s in view.user_symbols.values() if s.type == bn.SymbolType.ImportAddressSymbol)
    assert iat.name == "NtClose" and iat.full_name == "ntdll!NtClose"
    assert any(s.name == "f" and s.type == bn.SymbolType.FunctionSymbol for s in view.user_symbols.values())
    report = _report_text("NT Types: PE headers")
    assert "Symbols defined" in report and "Apply ntdll Prototypes" in report
    # the new import symbols make the prototype pass work on the dump
    view.symbols.extend(view.user_symbols.values())
    assert P.apply_ntdll_prototypes(view).summary.imports == 1


def test_apply_pe_headers_types_every_directory():
    code_rva = synth.build_pe(64, sections=[synth.SectionSpec(".text", b"\xc3" * 0x20)]).rvas[".text"]

    def directories(put, base):
        tls = struct.pack("<QQQQII", base + code_rva, base + code_rva, base + code_rva, 0, 0, 0)
        config = bytearray(0x94)
        struct.pack_into("<I", config, 0, 0x94)
        rsds = struct.pack("<I", 0x53445352) + bytes(16) + struct.pack("<I", 1) + b"x.pdb\x00"
        rsds_rva = put(rsds)
        debug = struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(rsds), rsds_rva, 0)
        relocs = struct.pack("<IIHH", code_rva, 12, 0xA000, 0)
        return {9: (put(tls, 8), len(tls)), 10: (put(bytes(config), 8), 0x94), 6: (put(debug), len(debug)),
                5: (put(relocs), len(relocs)), 3: (put(struct.pack("<III", code_rva, code_rva + 1, 0)), 12)}
    built = synth.build_pe(64, sections=[synth.SectionSpec(".text", b"\xc3" * 0x20)], directories=directories,
                           certificate=struct.pack("<IHH", 8, 0x200, 2))
    view = bn.BinaryView(built.file, start=0, view_type="Raw")
    bn.queue_response("get_choice_input", 1)  # a file
    summary = P.apply_pe_headers_command(view, 0).summary
    labels = " ".join(summary.defined)
    for part in ("IMAGE_TLS_DIRECTORY64", "IMAGE_LOAD_CONFIG_DIRECTORY64_94 (Size 0x94)", "IMAGE_DEBUG_DIRECTORY[1]",
                 "CodeView RSDS record", "PDB path x.pdb", "IMAGE_BASE_RELOCATION page",
                 "IMAGE_RUNTIME_FUNCTION_ENTRY[1]", "WIN_CERTIFICATE"):
        assert part in labels, part
    assert "IMAGE_LOAD_CONFIG_DIRECTORY64_94" in view.types and summary.pdb.startswith("x.pdb")


def test_apply_pe_headers_reads_far_headers_and_survives_gaps():
    far = synth.build_pe(64, nt_offset=0x20000, imports=[("ntdll.dll", ["NtClose"])])
    view = bn.BinaryView(far.image, start=0x10000000, view_type="Mapped")
    bn.queue_response("get_choice_input", 0)
    summary = P.apply_pe_headers_command(view, 0x10000000).summary
    assert summary is not None and f"{0x10000000 + 0x20000:#x} IMAGE_NT_HEADERS64" in summary.defined

    class Gapped(bn.BinaryView):
        def read(self, addr, length):
            data = super().read(addr, length)
            gap = self.start + 0x20000 + 0x1000
            if addr <= gap < addr + length:
                data = data[:gap - addr]
            return data if not (gap <= addr < gap + 0x1000) else b""

    built = synth.build_pe(64, sections=[synth.SectionSpec(".text", b"\xc3" * 0x10),
                                         synth.SectionSpec(".gap", b"G" * 0x2000)],
                           imports=[("ntdll.dll", ["NtClose"])])
    gapped = Gapped(built.image, start=0x20000000, view_type="Mapped")
    summary = A.apply_pe_headers(gapped, 0x20000000, mapped=True)
    assert any("IMAGE_IMPORT_DESCRIPTOR" in d for d in summary.defined)  # .rdata after the gap is still typed


def _pe_summary(built, monkeypatch=None, *, views=None, **caps):
    for name, value in caps.items():
        monkeypatch.setattr(pe, name, value)
    view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    if views is not None:
        views.append(view)
    return A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)


def test_apply_pe_headers_warns_about_capped_walks_and_types_no_fake_terminator(monkeypatch):
    built = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose", "RtlFreeHeap"])])
    full = _pe_summary(built)
    assert any("import lookup table of ntdll.dll [3]" in d for d in full.defined) and not full.warnings
    capped = _pe_summary(built, monkeypatch, MAX_THUNKS=1)
    assert "imports of ntdll.dll: at least 1 entries; only the first 1 are typed" in capped.warnings
    assert any("import lookup table of ntdll.dll [1]" in d for d in capped.defined)  # no terminator slot
    assert any("import address table of ntdll.dll [1]" in d for d in capped.defined)


def test_apply_pe_headers_warns_about_capped_directories(monkeypatch):
    code_rva = synth.build_pe(64, sections=[synth.SectionSpec(".text", b"\xc3" * 0x20)]).rvas[".text"]

    def directories(put, base):
        callbacks = put(struct.pack("<QQQ", base + code_rva, base + code_rva + 1, 0), 8)
        tls = struct.pack("<QQQQII", base + code_rva, base + code_rva, base + code_rva, base + callbacks, 0, 0)
        debug = struct.pack("<IIHHIIII", 0, 0, 0, 0, 13, 0, 0, 0) * 2
        relocs = struct.pack("<IIHH", code_rva, 12, 0xA000, 0) * 2
        names = [put(name + b"\x00", 1) for name in (b"one.dll", b"two.dll")]
        delay = b"".join(struct.pack("<IIIIIIII", 1, name, 0, 0, 0, 0, 0, 0) for name in names) + bytes(32)
        return {9: (put(tls, 8), len(tls)), 6: (put(debug), len(debug)), 5: (put(relocs), len(relocs)),
                13: (put(delay), len(delay))}
    built = synth.build_pe(64, sections=[synth.SectionSpec(".text", b"\xc3" * 0x20)], directories=directories)
    full = _pe_summary(built)
    assert not full.warnings and any("IMAGE_DELAYLOAD_DESCRIPTOR[3]" in d for d in full.defined)
    views = []
    capped = _pe_summary(built, monkeypatch, views=views, MAX_TLS_CALLBACKS=1, MAX_DEBUG_ENTRIES=1,
                         MAX_RELOCATION_BLOCKS=1)
    for warning in ("TLS directory: at least 1 callbacks; only the first 1 are typed",
                    "debug directory: at least 1 entries; only the first 1 are typed",
                    "base relocations: at least 1 blocks; only the first 1 are typed"):
        assert warning in capped.warnings, warning
    labels = " ".join(capped.defined)
    assert "TLS callbacks [1]" in labels and "IMAGE_DEBUG_DIRECTORY[1]" in labels
    callbacks = int(next(d for d in capped.defined if d.endswith("TLS callbacks [1]")).split()[0], 16)
    assert "[1]" in views[0].data_vars[callbacks].type.text  # one callback, no terminator slot after it
    delayed = _pe_summary(built, monkeypatch, MAX_IMPORT_DESCRIPTORS=1)
    assert "delay-load directory: at least 1 descriptors; only the first 1 are typed" in delayed.warnings
    assert any("IMAGE_DELAYLOAD_DESCRIPTOR[1]" in d for d in delayed.defined)


def test_apply_pe_headers_warns_about_unreadable_exception_entries(monkeypatch):
    built = synth.build_pe(64)
    monkeypatch.setattr(pe, "parse_exceptions", lambda *a, **k: pe.ExceptionTable(0x200, 2, False, 5))
    summary = _pe_summary(built)
    assert ("exception directory: declares 5 entries; only the first 2 are typed (the rest are not readable)"
            in summary.warnings)
    monkeypatch.setattr(pe, "parse_exceptions", lambda *a, **k: pe.ExceptionTable(0x200, 2, True, 9))
    assert "exception directory: declares 9 entries; only the first 2 are typed" in _pe_summary(built).warnings


def test_apply_pe_headers_types_every_export_name_and_counts_skipped_ones():
    built = synth.build_pe(64, exports={"dll": "alias.dll", "base": 1,
                                        "functions": [("Alpha", 0x10), ("Beta", 0x10), ("Gamma", 0x20)]})
    headers_ = pe.parse_headers(built.image)
    directory = pe.parse_exports(built.image, headers_, mapped=True)
    image = bytearray(built.image)
    struct.pack_into("<H", image, directory.ordinal_table + 2, 0)  # Beta names Alpha's ordinal too
    struct.pack_into("<H", image, directory.ordinal_table + 4, 0x40)  # Gamma's index is out of range
    view = bn.BinaryView(bytes(image), start=0x400000, view_type="Mapped")
    summary = A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)
    labels = " ".join(summary.defined)
    assert "export name Alpha" in labels and "export name Beta" in labels and "export name Gamma" not in labels
    assert any(w.startswith("export directory: at least 1 names not typed") for w in summary.warnings)


def test_apply_pe_headers_warns_about_dropped_resource_entries(monkeypatch):
    built = synth.build_pe(64)
    monkeypatch.setattr(pe, "parse_resources", lambda *a, **k: pe.ResourceTree(0x200, ((0x200, 0),), (), (), 7))
    summary = _pe_summary(built)
    assert any(w.startswith("resource directory: at least 7 entries not typed") for w in summary.warnings)


def test_apply_pe_headers_asks_for_layout_and_rejects_garbage():
    built = synth.build_pe(64)
    view = bn.BinaryView(b"\x00" * 0x40 + built.file, start=0, view_type="Raw")
    bn.queue_response("get_choice_input", 1)
    summary = P.apply_pe_headers_command(view, 0x40).summary
    assert summary is not None and summary.mapped is False
    bn.queue_response("get_choice_input", None)
    assert P.apply_pe_headers_command(view, 0x40) is None  # the layout question was cancelled: no task
    bn.STATE["ui"] = True
    bn.queue_response("get_choice_input", 0)
    assert P.apply_pe_headers_command(view, 0x0).summary is None
    assert any("no valid PE headers" in t for t in _logged("error"))
    assert "No valid PE headers at 0x0" in bn.MESSAGES[-1][1] and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert bn.MAIN_THREAD  # the message box is opened on the UI thread


def test_apply_pe_headers_reports_unreadable_directories():
    built = synth.build_pe(64, directories=lambda put, base: {6: (0x7FFFFFF0, 28)})
    view = bn.BinaryView(built.file, start=0, view_type="Raw")
    summary = A.apply_pe_headers(view, 0, mapped=False, symbols=False)
    assert any(w.startswith("debug directory not typed") for w in summary.warnings)
    assert summary.symbols == []


def test_pe_header_task_cancel_and_one_parse_per_type_text():
    built = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose", "NtOpenProcess", "NtReadFile"])])
    view = bn.BinaryView(built.image, start=0x400000, view_type="PE")
    task = P.PeHeaderTask(view, 0x400000, True)
    assert task.can_cancel
    task.cancelled = True
    task.start()
    assert task.summary.cancelled and task.summary.defined == [] and task.summary.symbols == []
    assert view.data_vars == {} and view.user_symbols == {}  # nothing placed after the cancel point
    report = _report_text("NT Types: PE headers")
    assert report.startswith("# NT Types: PE64 headers at 0x400000 (cancelled)") and "Cancelled:" in report
    bn.PARSES.clear()
    summary = A.apply_pe_headers(view, 0x400000, mapped=True)
    assert not summary.cancelled and not [w for w in summary.warnings if "not typed" in w]
    texts = [text for kind, text in bn.PARSES if kind == "string"]
    assert len(texts) == len(set(texts))  # each declarator text is parsed once ...
    assert sum(" hint of " in entry for entry in summary.defined) == 3  # ... although the three hints share one
    assert len(summary.defined) > len(texts)
    stopped = A.apply_pe_headers(view, 0x400000, mapped=True, cancelled=iter([False, True]).__next__)
    assert stopped.cancelled and stopped.defined and stopped.symbols == []  # the placements ran, the symbols not


def _resource_chain(name_length=2000, data_entries=50):
    """Eight single-entry directories under the root, then ``data_entries`` data entries; every key is one long name."""
    depth = pe.MAX_RESOURCE_DEPTH
    last = 24 * depth  # D0 .. D7 are 24 bytes each
    data_at = last + 16 + 8 * data_entries
    string_at = data_at + 16 * data_entries
    blob = bytearray()
    for level in range(depth):
        blob += struct.pack("<IIHHHH", 0, 0, 4, 0, 1, 0)
        blob += struct.pack("<II", 0x80000000 | string_at, 0x80000000 | (24 * (level + 1)))
    blob += struct.pack("<IIHHHH", 0, 0, 4, 0, data_entries, 0)
    blob += b"".join(struct.pack("<II", 0x80000000 | string_at, data_at + 16 * i) for i in range(data_entries))
    blob += b"".join(struct.pack("<IIII", 0x1000, 0x10, 0, 0) for _ in range(data_entries))
    blob += struct.pack("<H", name_length) + ("R" * name_length).encode("utf-16-le")
    return bytes(blob)


def test_labels_of_long_names_stay_short():
    blob = _resource_chain()
    built = synth.build_pe(64, directories=lambda put, base: {pe.DIRECTORY_RESOURCE: (put(blob), len(blob))})
    view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    summary = A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)
    entries = [d for d in summary.defined if " IMAGE_RESOURCE_DATA_ENTRY " in d]
    assert len(entries) == 50 and all(entry.count("/") == pe.MAX_RESOURCE_DEPTH for entry in entries)
    assert all(len(entry) < 1024 for entry in summary.defined)  # 9 names of 2000 characters each, cut
    assert "…" in entries[0] and sum("resource name R" in d for d in summary.defined) == 2  # decoded once
    assert A._short("x" * 64) == "x" * 64 and A._short("x" * 65) == "x" * 63 + "…" and A._short(None) == "None"


def test_bound_forwarders_are_one_array_per_descriptor():
    names = b"bound.dll\x00one.dll\x00two.dll\x00"

    def bound(put, base):
        blob = struct.pack("<IHHIHHIHH", 0x1111, 32, 2, 0x2222, 42, 0, 0x3333, 50, 0) + bytes(8) + names
        return {pe.DIRECTORY_BOUND_IMPORT: (put(blob), len(blob))}
    built = synth.build_pe(64, directories=bound)
    view = bn.BinaryView(built.image, start=0x400000, view_type="Mapped")
    summary = A.apply_pe_headers(view, 0x400000, mapped=True, symbols=False)
    forwarders = [d for d in summary.defined if "bound forwarder" in d]
    assert len(forwarders) == 1 and forwarders[0].endswith("bound forwarders of bound.dll [2]")
    where = int(forwarders[0].split()[0], 16)
    assert "IMAGE_BOUND_FORWARDER_REF" in view.data_vars[where].type.text and "[2]" in view.data_vars[where].type.text
    hostile = synth.build_pe(64, directories=lambda put, base: {
        pe.DIRECTORY_BOUND_IMPORT: (put(struct.pack("<IHH", 1, 0, 0xFFFF)), 8)})
    lone = A.apply_pe_headers(bn.BinaryView(hostile.image, start=0, view_type="Mapped"), 0, mapped=True,
                              symbols=False)
    assert any("bound import" in d for d in lone.defined) and not any("forwarder" in d for d in lone.defined)


def _load_config_pe(count, table_size):
    def directories(put, base):
        table = put(bytes(table_size), 4)
        config = bytearray(0x94)
        struct.pack_into("<I", config, 0, 0x94)
        struct.pack_into("<QQ", config, 0x80, base + table, count)  # GuardCFFunctionTable, GuardCFFunctionCount
        return {pe.DIRECTORY_LOAD_CONFIG: (put(bytes(config), 8), 0x94)}
    return synth.build_pe(64, directories=directories)


@pytest.mark.parametrize("mapped", [False, True])
def test_load_config_tables_must_lie_in_the_input(mapped):
    hostile = _load_config_pe(0x100000, 8)
    view = bn.BinaryView(hostile.image if mapped else hostile.file, start=0, view_type="Raw")
    summary = A.apply_pe_headers(view, 0, mapped=mapped, symbols=False)
    assert not any("CFG function table" in d for d in summary.defined)
    where = "image" if mapped else "file"
    assert f"CFG function table not typed: its 1048576 entries are not all in the {where}" in summary.warnings
    good = _load_config_pe(2, 8)
    view = bn.BinaryView(good.image if mapped else good.file, start=0, view_type="Raw")
    summary = A.apply_pe_headers(view, 0, mapped=mapped, symbols=False)
    assert any(d.endswith("CFG function table [2]") for d in summary.defined)
    assert not any("CFG function table not typed" in w for w in summary.warnings)


def test_image_kind_reads_only_the_dll_names(monkeypatch):
    hostile = synth.build_shared_thunk_pe(64)  # 4096 descriptors sharing one 16384-entry lookup table
    view = bn.BinaryView(hostile.file, start=0, view_type="PE")
    walked = []
    monkeypatch.setattr(A.pe, "_thunks", lambda *args: walked.append(args) or ())
    assert A.image_kind(view) == "user" and walked == []
    driver = synth.build_pe(64, subsystem=1, imports=[("ntoskrnl.exe", ["IoCreateDevice"])])
    assert A.image_kind(bn.BinaryView(driver.file, start=0, view_type="PE")) == "kernel" and walked == []


@pytest.mark.parametrize("view_type", ["ELF", "Mach-O"])
def test_elf_and_macho_views_have_no_teb(view_type):
    P._register_settings()
    view = bn.BinaryView(b"\x00" * 0x100, start=0x1000, view_type=view_type)
    func = view.add_fake_function(0x1000, [(0x1000, PEB64_LOAD)])
    assert A.image_kind(view) == "no_teb"
    assert P.annotate_view(view).summary is None and func.comments == {}
    assert any("an ELF or Mach-O image" in t for t in _logged("warn"))
    bn.Settings().set_string("nt_types.imageMode", "user")  # the explicit setting still decides
    assert P.annotate_view(view).summary.found == 1 and "ProcessEnvironmentBlock" in func.comments[0x1000]
    bn.Settings().set_string("nt_types.imageMode", "auto")
    raw = bn.BinaryView(b"\x00" * 0x100, start=0x1000, view_type="Raw")  # shellcode: no platform, still a TEB
    other = raw.add_fake_function(0x1000, [(0x1000, PEB64_LOAD)])
    assert P.annotate_view(raw).summary.found == 1 and "ProcessEnvironmentBlock" in other.comments[0x1000]


def test_show_type_layout():
    labels = [P._layout_label(n) for n in headers.layout_names()]
    assert "PEB64 (64-bit)" in labels and "KUSER_SHARED_DATA" in labels
    assert "KUSER_SHARED_DATA (32-bit)" not in labels  # bitness-independent structures appear once
    assert {"NT_TIB64 (64-bit)", "UNICODE_STRING64 (64-bit)", "CLIENT_ID32 (32-bit)", "KPCR64 (64-bit)"} <= set(labels)
    bn.queue_response("get_choice_input", labels.index("PEB64 (64-bit)"))
    markdown = _command("Show Type Layout...")(_view())
    assert "| 0x0020 | 0x8 | ProcessParameters |" in markdown
    assert bn.REPORTS[-1][1] == "NT Types: PEB64"
    bn.queue_response("get_choice_input", labels.index("GUID"))
    assert P.show_type_layout(_view()).startswith("# GUID\n")
    bn.queue_response("get_choice_input", None)
    assert P.show_type_layout(_view()) is None


def test_close_matches_and_navigation_helpers():
    assert A.close_matches("NtOpenProces", prototypes.canonical_names())[0] == "NtOpenProcess"
    assert "RtlInitUnicodeString" in A.close_matches("rtlinitunicode", prototypes.canonical_names())
    assert A.close_matches("qqqqqqqqqq", prototypes.canonical_names()) == []
    view = _view()
    assert A.navigate(view, 0x1000) is False  # headless: no navigation
    bn.STATE["ui"] = True
    assert A.navigate(view, 0x1000) is True and view.file.navigations == [("Linear:PE", 0x1000)]


def test_getprocaddress_call_sites_come_from_code_references():
    class Refs(bn.BinaryView):
        def get_code_refs(self, addr, length=None, max_items=None):
            return self.refs.get(addr, [])

    view = Refs(b"\x00" * 0x100, start=0x1000)
    view.symbols.append(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x1090, "__imp_GetProcAddress"))
    view._write(0x1050, b"RtlAdjustPrivilege\x00")
    func = view.add_fake_function(0x1000, [(0x1000, b"\x90" * 4)], name="resolve", user_name=True)
    out = bn.Variable("rax_1")
    store = SimpleNamespace(operation=SimpleNamespace(name="MLIL_STORE"), address=0x1004,
                            dest=SimpleNamespace(constant=0x10D0), src=SimpleNamespace(src=out))
    body = []
    call = SimpleNamespace(operation=SimpleNamespace(name="MLIL_CALL"), address=0x1000, function=body, instr_index=0,
                           dest=SimpleNamespace(operation=SimpleNamespace(name="MLIL_IMPORT"), constant=0x1090),
                           params=[SimpleNamespace(constant=0), SimpleNamespace(constant=0x1050)], output=[out])
    body.extend([call, store])
    func.llil[0x1000] = SimpleNamespace(mlil=call)
    func.mlil = SimpleNamespace(instructions=[])  # never scanned: the code references lead to the call
    other = view.add_fake_function(0x1020, [(0x1020, b"\xc3")], name="unrelated", user_name=True)
    view.refs = {0x1090: [SimpleNamespace(function=func, address=0x1000),
                          SimpleNamespace(function=other, address=0x1020), SimpleNamespace(function=None, address=0)]}
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert (resolved.calls, resolved.typed, resolved.globals) == (1, 1, 1)
    assert view.data_vars[0x10D0].name == "pRtlAdjustPrivilege"


def test_every_command_is_one_undo_step():
    view = _view()
    P.import_native_types(view)
    assert view.undo_groups == 1
    shared = _view()
    P.define_shared_data_command(shared)
    assert shared.undo_groups == 1
    built = synth.build_pe(64, imports=[("ntdll.dll", ["NtClose"])])
    pe_view = bn.BinaryView(built.image, start=0x400000, view_type="PE")
    P.apply_pe_headers_command(pe_view, 0x400000)
    assert pe_view.undo_groups == 1
    func = view.add_fake_function(0x1000, [(0x1000, PEB64_LOAD)])
    func.written[0x1000] = [bn.Variable("v")]
    before = view.undo_groups
    P.annotate_view(view)
    assert view.undo_groups == before + 1
    A._UNDO_DEPTH.clear()


def test_nested_undo_groups_survive_exceptions():
    view = _view()
    with pytest.raises(RuntimeError):
        with A.undo_group(view):
            with A.undo_group(view):
                raise RuntimeError("boom")
    assert A._UNDO_DEPTH == {} and view.undo_groups == 1
    with A.undo_group(view):
        pass
    assert view.undo_groups == 2


def test_concurrent_undo_groups_on_one_view_each_open_their_own_step():
    """Two tasks on one view object: the second must not see the first's depth, and no stale depth survives."""
    import threading

    view = _view()
    entered, release = threading.Event(), threading.Event()

    def first():
        with A.undo_group(view):
            entered.set()
            release.wait(10)

    worker = threading.Thread(target=first)
    worker.start()
    assert entered.wait(10)
    second = A.undo_group(view)
    second.__enter__()  # while the first task is still inside its group
    release.set()
    worker.join(10)
    second.__exit__(None, None, None)
    assert view.undo_groups == 2 and A._UNDO_DEPTH == {}  # both opened a step; nothing is left behind
    with A.undo_group(view):
        pass
    assert view.undo_groups == 3  # a later command is one undo step again


def test_support_types_fall_back_to_one_at_a_time():
    view = _view()
    bn.STATE["reject"] = {"view": ["typedef LONG NTSTATUS"]}  # stands for one definition the view rejects
    defined = A.ensure_support_types(view, ["NtClose"], 64)
    assert "HANDLE" in defined and "NTSTATUS" not in defined and "HANDLE" in view.types
    assert any("one at a time" in t for t in _logged("warn")) and any("NTSTATUS not defined" in t
                                                                      for t in _logged("warn"))


STUB64 = bytes.fromhex("4c8bd1b80f0000000f05c3")  # mov r10, rcx; mov eax, 0Fh; syscall; ret


def test_ntdlls_own_stubs_are_not_direct_system_calls():
    view = bn.BinaryView(b"\x00" * 0x100, start=0x1000, filename="C:\\Windows\\System32\\NTDLL.DLL")
    own = view.add_fake_function(0x1000, [(0x1000, STUB64)], name="NtClose", user_name=True)
    unnamed = view.add_fake_function(0x1010, [(0x1010, STUB64)])
    resolved = A.type_resolved_pointers(view, view.functions, 64)
    assert resolved.stubs == 0 and resolved.ntdll and own.comments == {} and unnamed.comments == {}
    assert A.view_is_ntdll(view)
    P.apply_ntdll_prototypes(view)
    assert "This is ntdll.dll" in _report_text("NT Types: prototypes")


def test_a_renamed_ntdll_is_recognised_by_its_export_directory():
    built = synth.build_pe(64, exports={"dll": "ntdll.dll", "base": 1, "functions": [("NtClose", 0)]})
    view = bn.BinaryView(built.file, start=0, view_type="Raw", filename="dump_0001.bin")
    assert A.view_is_ntdll(view)
    other = synth.build_pe(64, exports={"dll": "evil.dll", "base": 1, "functions": [("NtClose", 0)]})
    assert not A.view_is_ntdll(bn.BinaryView(other.file, start=0, view_type="Raw", filename="evil.dll"))
    assert not A.view_is_ntdll(bn.BinaryView(b"MZ" + bytes(0x40), start=0, view_type="Raw"))  # broken headers
    assert not A.view_is_ntdll(_view())  # no PE at all


def test_named_direct_syscall_stubs_outside_ntdll_are_flagged():
    """SysWhispers/Hell's Gate builds with symbols name their stubs after the Nt* service."""
    view = _view()
    stub = view.add_fake_function(0x1000, [(0x1000, STUB64)], name="NtAllocateVirtualMemory", user_name=True)
    resolved = A.type_resolved_pointers(view, view.functions, 64, syscall_table="24h2")
    assert resolved.stubs == 1 and not resolved.ntdll
    assert "direct system call 0xf via syscall (NtClose in Windows 11 24H2 numbering)" in stub.comments[0x1000]
