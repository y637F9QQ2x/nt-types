import re

import pytest

from nt_types.core import headers as H
from nt_types.core import prototypes as P
from nt_types.core.cparser import BUILTIN_TYPES, FunctionDecl, parse_declarations, parse_prototype
from nt_types.core.layout import TypeTable

NAMES = sorted(P.PROTOTYPES)


#: Export families with prototypes (``vDbg`` = the va_list variants of the Dbg printers).
FAMILIES = ("Nt", "Ldr", "Rtl", "Dbg", "vDbg", "Etw", "Tp", "Csr", "Ki", "Alpc", "Pss", "Pfx", "Api")
NAME_PATTERN = re.compile(r"(" + "|".join(FAMILIES) + r")[A-Za-z0-9_]+")


def test_coverage():
    prefixes = dict.fromkeys(FAMILIES, 0)
    for name in NAMES:
        prefixes[max((p for p in FAMILIES if name.startswith(p)), key=len)] += 1
    assert len(NAMES) >= 1400 and prefixes["Nt"] >= 450 and prefixes["Rtl"] >= 700 and prefixes["Ldr"] >= 60
    assert prefixes["Etw"] >= 15 and prefixes["Tp"] >= 40 and prefixes["Csr"] >= 10 and prefixes["Ki"] >= 3
    assert len(P.ALIAS_MAP) >= 450
    assert len(P.canonical_names()) == len(P.PROTOTYPES) + len(P.ALIAS_MAP)
    for name in ("NtWaitForAlertByThreadId", "NtCreateKeyedEvent", "NtQueueApcThreadEx2", "NtContinueEx",
                 "NtCreateToken", "NtAlpcAcceptConnectPort", "NtUpdateWnfStateData", "NtCreateTimer2",
                 "NtGetWriteWatch", "EtwEventWrite", "EtwEventRegister", "TpAllocWork", "TpPostWork",
                 "CsrClientCallServer", "KiUserExceptionDispatcher", "LdrInitializeThunk", "DbgUiWaitStateChange",
                 "RtlInitializeCriticalSectionEx", "RtlRunOnceExecuteOnce", "RtlCaptureStackBackTrace",
                 "RtlQueryRegistryValues", "RtlCopySid", "RtlAddAccessAllowedAce", "RtlAcquirePebLock",
                 "RtlUserThreadStart", "RtlTimeToTimeFields", "RtlUnwindEx"):
        assert name in P.PROTOTYPES, name


@pytest.mark.parametrize("name", NAMES)
def test_prototype_syntax(name):
    text = P.PROTOTYPES[name]
    decl = parse_prototype(text)
    assert isinstance(decl, FunctionDecl) and decl.name == name and decl.convention is None
    assert NAME_PATTERN.fullmatch(name)
    assert all(p.name for p in decl.params), "every parameter is named"
    assert len({p.name for p in decl.params}) == len(decl.params)
    assert not any(re.fullmatch(r"[A-Z][A-Z0-9_]+", p.name) for p in decl.params)  # names are never type-like
    assert not text.rstrip().endswith(";") and "\n" not in text
    for type_name in P.type_names(decl):
        assert type_name in P.SUPPORT_TYPES or type_name in BUILTIN_TYPES, type_name
    if decl.variadic:  # variadic functions are always __cdecl
        assert P.convention(name, 32) == "__cdecl" and P.stack_bytes(name) is None


@pytest.mark.parametrize("bits", [32, 64])
def test_every_prototype_compiles_against_the_support_types(bits):
    """Render all prototypes with their support header and bundled structures; every name must resolve."""
    support = P.support_closure(sorted({t for n in NAMES for t in P.type_names(P.parse(n))}))
    text = H.bundle(P.header_types_for(support, bits)) + P.support_header(support, bits)
    text += "\n".join(P.render_prototype(n, bits).replace(" __noreturn", "") + ";" for n in NAMES)
    table = TypeTable(parse_declarations(text))  # validates every referenced type name
    for name in NAMES:
        assert table.function(name) is not None


def test_aliases():
    for alias, target in P.ALIAS_MAP.items():
        assert alias.startswith("Zw") and target == "Nt" + alias[2:] and target in P.PROTOTYPES
    assert not any(name.startswith("Zw") for name in P.PROTOTYPES)
    assert P.ALIAS_MAP["ZwCreateFile"] == "NtCreateFile"
    assert P.ALIAS_MAP["ZwAllocateVirtualMemory"] == "NtAllocateVirtualMemory"
    assert "ZwGetTickCount" not in P.ALIAS_MAP  # NtGetTickCount is not a system call
    with pytest.raises(TypeError):
        P.ALIAS_MAP["ZwX"] = "NtX"


@pytest.mark.parametrize("symbol, expected", [
    ("NtCreateFile", "NtCreateFile"), ("ZwCreateFile", "NtCreateFile"), ("ZwClose", "NtClose"),
    ("RtlInitUnicodeString", "RtlInitUnicodeString"), ("LdrLoadDll", "LdrLoadDll"), ("DbgPrint", "DbgPrint"),
    ("__imp_NtClose", "NtClose"), ("__imp__NtClose@4", "NtClose"), ("_NtClose@4", "NtClose"),
    ("NtClose@4", "NtClose"), ("_ZwClose@4", "NtClose"), ("j_NtClose", "NtClose"), ("ntdll!NtClose", "NtClose"),
    ("ntdll.dll!ZwQuerySystemInformation", "NtQuerySystemInformation"), ("__imp_RtlFreeHeap", "RtlFreeHeap"),
    ("_RtlDosPathNameToNtPathName_U@16", "RtlDosPathNameToNtPathName_U"), ("LdrFindResource_U", "LdrFindResource_U"),
    ("j_j_NtClose", "NtClose"), ("j___imp__ZwClose@4", "NtClose"),
])
def test_resolve(symbol, expected):
    assert P.resolve(symbol) == expected


@pytest.mark.parametrize("symbol", ["", None, 42, "NtFoo", "ZwGetTickCount", "x" * 300, "Nt Close", "ntclose",
                                    "@4", "_", "__imp_", "NtClose@12345", "NtClose@", "!NtFoo",
                                    "j_j_j_j_j_NtClose"])
def test_resolve_rejects(symbol):
    assert P.resolve(symbol) is None


@pytest.mark.parametrize("symbol, expected", [
    ("__imp_NtClose", "NtClose"), ("_NtClose@4", "NtClose"), ("ntdll!_RtlInitString@8", "RtlInitString"),
    ("plain", "plain"), ("@@", None), ("", None), (None, None), ("a" * 257, None), ("9abc", None),
])
def test_normalize_symbol(symbol, expected):
    assert P.normalize_symbol(symbol) == expected


def test_render_prototype():
    assert P.render_prototype("NtClose", 64) == "NTSTATUS NtClose(HANDLE Handle)"
    assert P.render_prototype("ZwClose", 32) == "NTSTATUS __stdcall NtClose(HANDLE Handle)"
    assert P.render_prototype("ZwClose", 32, function_name="ZwClose") == "NTSTATUS __stdcall ZwClose(HANDLE Handle)"
    assert P.render_prototype("DbgPrint", 32) == "ULONG __cdecl DbgPrint(PCSTR Format, ...)"
    assert P.render_prototype("DbgPrint", 64) == "ULONG DbgPrint(PCSTR Format, ...)"
    assert P.render_prototype("RtlSetProcessIsCritical", 32).startswith("NTSTATUS __cdecl ")
    assert P.render_prototype("RtlExitUserProcess", 64) == "VOID RtlExitUserProcess(NTSTATUS ExitStatus) __noreturn"
    assert P.render_prototype("NtTestAlert", 32) == "NTSTATUS __stdcall NtTestAlert(void)"
    assert P.render_prototype("RtlCompareMemory", 64) == \
        "SIZE_T RtlCompareMemory(const VOID* Source1, const VOID* Source2, SIZE_T Length)"
    with pytest.raises(KeyError):
        P.render_prototype("NtFoo", 64)
    with pytest.raises(ValueError):
        P.render_prototype("NtClose", 16)


def test_conventions():
    assert P.convention("NtClose", 64) is None
    assert P.convention("NtClose", 32) == "__stdcall"
    assert P.convention("DbgPrintEx", 32) == "__cdecl"
    assert all(P.convention(n, 32) == "__cdecl" for n in P.CDECL)
    with pytest.raises(KeyError):
        P.convention("Nope", 32)
    with pytest.raises(ValueError):
        P.convention("NtClose", 16)
    assert P.NORETURN <= set(P.PROTOTYPES) and P.CDECL <= set(P.PROTOTYPES) and set(P.ARCH_ONLY) <= set(P.PROTOTYPES)


@pytest.mark.parametrize("name, size", [
    # x86 argument bytes measured from the ``ret N`` of Windows 11 24H2 SysWOW64\ntdll.dll (10.0.26100.9818)
    ("NtClose", 4), ("NtCreateFile", 44), ("NtAllocateVirtualMemory", 24), ("NtMapViewOfSection", 40),
    ("NtCreateNamedPipeFile", 56), ("NtCreateUserProcess", 44), ("NtTestAlert", 0), ("NtQuerySystemTime", 4),
    ("RtlInitUnicodeString", 8), ("RtlCompareMemory", 12), ("RtlAllocateAndInitializeSid", 44),
    ("RtlImageNtHeaderEx", 20), ("LdrLoadDll", 16), ("LdrGetProcedureAddressForCaller", 24),
    ("ZwQueryInformationProcess", 20),
])
def test_stack_bytes_known_answers(name, size):
    assert P.stack_bytes(name) == size


def test_stack_bytes_edge_cases():
    assert P.stack_bytes("DbgPrint") is None
    with pytest.raises(KeyError):
        P.stack_bytes("NtFoo")


def test_support_types():
    order = P.support_closure(["PIO_STATUS_BLOCK", "PHANDLE"])
    assert order.index("NTSTATUS") < order.index("IO_STATUS_BLOCK") < order.index("PIO_STATUS_BLOCK")
    assert order.index("HANDLE") < order.index("PHANDLE")
    assert P.support_closure(["HANDLE", "HANDLE"]) == ("HANDLE",)
    with pytest.raises(KeyError):
        P.support_closure(["NOPE"])
    assert P.header_types_for(["UNICODE_STRING", "PPEB", "LARGE_INTEGER", "PVOID"], 32) == (
        "UNICODE_STRING32", "PEB32", "LARGE_INTEGER")
    assert P.header_types_for(["PUNICODE_STRING"], 64) == ()
    text = P.support_header(["LARGE_INTEGER", "ULONG", "UNICODE_STRING"], 64)
    assert text == "typedef uint32_t ULONG;\ntypedef struct UNICODE_STRING64 UNICODE_STRING;\n"
    with pytest.raises(ValueError):
        P.support_header(["ULONG"], 16)
    with pytest.raises(TypeError):
        P.SUPPORT_TYPES["X"] = None


@pytest.mark.parametrize("bits, sizes", [
    (32, {"OBJECT_ATTRIBUTES": 0x18, "IO_STATUS_BLOCK": 0x08, "UNICODE_STRING": 0x08, "CLIENT_ID": 0x08,
          "LARGE_INTEGER": 0x08, "STRING": 0x08}),
    (64, {"OBJECT_ATTRIBUTES": 0x30, "IO_STATUS_BLOCK": 0x10, "UNICODE_STRING": 0x10, "CLIENT_ID": 0x10,
          "LARGE_INTEGER": 0x08, "STRING": 0x10}),
])
def test_support_structure_sizes(bits, sizes):
    support = P.support_closure(list(sizes) + ["SIZE_T", "PVOID", "HANDLE"])
    table = TypeTable.from_text(H.bundle(P.header_types_for(support, bits)) + P.support_header(support, bits))
    for name, size in sizes.items():
        assert table.layout(name, bits).size == size, name
    assert table.sizeof(parse_prototype("void f(SIZE_T a)").params[0].type, bits) == bits // 8


def test_support_type_dependencies_are_complete():
    for name, support in P.SUPPORT_TYPES.items():
        text = P.support_text(name, 64)
        if not text:
            assert support.headers, name
            continue
        decl = parse_declarations(H.bundle([h.replace("{BITS}", "64") for h in support.headers]) +
                                  P.support_header(P.support_closure(support.deps), 64) + text)[-1]
        assert decl.name == name
