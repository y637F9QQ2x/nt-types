"""Check member offsets of the bundled structures against known Windows values.

``KNOWN_OFFSETS`` and ``KNOWN_SIZES`` record values from the public symbols
of Windows 11 24H2 (10.0.26100: ``ntkrnlmp.pdb`` for the PEB, TEB, loader,
process-parameter and shared-data structures and their 32-bit WoW64 twins)
and from the Windows SDK's ``winnt.h`` for the ``IMAGE_*`` structures.  Most of
the PEB/TEB/loader offsets have been stable since Windows 10.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Dict, List, Mapping, Optional

from .headers import DEFINITIONS, HEADER_NAMES, bundle, type_name
from .layout import TypeTable

__all__ = [
    "KNOWN_OFFSETS",
    "KNOWN_SIZES",
    "build_table",
    "resolve_struct",
    "verify_known",
    "verify_offsets",
    "verify_size",
]


def _ro(values: Dict[str, int]) -> Mapping[str, int]:
    return MappingProxyType(dict(values))


KNOWN_OFFSETS: Mapping[str, Mapping[str, int]] = MappingProxyType({
    "PEB32": _ro({
        "InheritedAddressSpace": 0x00, "ReadImageFileExecOptions": 0x01, "BeingDebugged": 0x02, "BitField": 0x03,
        "Mutant": 0x04, "ImageBaseAddress": 0x08, "Ldr": 0x0C, "ProcessParameters": 0x10, "SubSystemData": 0x14,
        "ProcessHeap": 0x18, "FastPebLock": 0x1C, "CrossProcessFlags": 0x28, "KernelCallbackTable": 0x2C,
        "ApiSetMap": 0x38, "TlsBitmap": 0x40, "ReadOnlySharedMemoryBase": 0x4C, "AnsiCodePageData": 0x58,
        "NumberOfProcessors": 0x64, "NtGlobalFlag": 0x68, "CriticalSectionTimeout": 0x70,
        "HeapSegmentReserve": 0x78, "NumberOfHeaps": 0x88, "ProcessHeaps": 0x90, "LoaderLock": 0xA0,
        "OSMajorVersion": 0xA4, "OSMinorVersion": 0xA8, "OSBuildNumber": 0xAC, "OSPlatformId": 0xB0,
        "ImageSubsystem": 0xB4, "ImageSubsystemMajorVersion": 0xB8, "GdiHandleBuffer": 0xC4,
        "PostProcessInitRoutine": 0x14C, "TlsExpansionBitmap": 0x150, "SessionId": 0x1D4,
        "AppCompatFlags": 0x1D8, "pShimData": 0x1E8, "CSDVersion": 0x1F0, "ActivationContextData": 0x1F8,
        "MinimumStackCommit": 0x208, "WerRegistrationData": 0x230, "TracingFlags": 0x240,
        "CsrServerReadOnlySharedMemoryBase": 0x248, "TppWorkerpList": 0x254, "WaitOnAddressHashTable": 0x25C,
        "TelemetryCoverageHeader": 0x45C, "CloudFileFlags": 0x460, "LeapSecondData": 0x470,
        "NtGlobalFlag2": 0x478, "ExtendedFeatureDisableMask": 0x480,
    }),
    "PEB64": _ro({
        "InheritedAddressSpace": 0x00, "ReadImageFileExecOptions": 0x01, "BeingDebugged": 0x02, "BitField": 0x03,
        "Mutant": 0x08, "ImageBaseAddress": 0x10, "Ldr": 0x18, "ProcessParameters": 0x20, "SubSystemData": 0x28,
        "ProcessHeap": 0x30, "FastPebLock": 0x38, "CrossProcessFlags": 0x50, "KernelCallbackTable": 0x58,
        "ApiSetMap": 0x68, "TlsBitmap": 0x78, "ReadOnlySharedMemoryBase": 0x88, "AnsiCodePageData": 0xA0,
        "NumberOfProcessors": 0xB8, "NtGlobalFlag": 0xBC, "CriticalSectionTimeout": 0xC0,
        "HeapSegmentReserve": 0xC8, "NumberOfHeaps": 0xE8, "ProcessHeaps": 0xF0, "LoaderLock": 0x110,
        "OSMajorVersion": 0x118, "OSMinorVersion": 0x11C, "OSBuildNumber": 0x120, "OSPlatformId": 0x124,
        "ImageSubsystem": 0x128, "ImageSubsystemMajorVersion": 0x12C, "GdiHandleBuffer": 0x140,
        "PostProcessInitRoutine": 0x230, "TlsExpansionBitmap": 0x238, "SessionId": 0x2C0,
        "AppCompatFlags": 0x2C8, "pShimData": 0x2D8, "CSDVersion": 0x2E8, "ActivationContextData": 0x2F8,
        "MinimumStackCommit": 0x318, "WerRegistrationData": 0x358, "TracingFlags": 0x378,
        "CsrServerReadOnlySharedMemoryBase": 0x380, "TppWorkerpList": 0x390, "WaitOnAddressHashTable": 0x3A0,
        "TelemetryCoverageHeader": 0x7A0, "CloudFileFlags": 0x7A8, "LeapSecondData": 0x7B8,
        "NtGlobalFlag2": 0x7C4, "ExtendedFeatureDisableMask": 0x7C8,
    }),
    "TEB32": _ro({
        "NtTib.ExceptionList": 0x00, "NtTib.StackBase": 0x04, "NtTib.StackLimit": 0x08, "NtTib.SubSystemTib": 0x0C,
        "NtTib.FiberData": 0x10, "NtTib.ArbitraryUserPointer": 0x14, "NtTib.Self": 0x18,
        "EnvironmentPointer": 0x1C, "ClientId.UniqueProcess": 0x20, "ClientId.UniqueThread": 0x24,
        "ActiveRpcHandle": 0x28, "ThreadLocalStoragePointer": 0x2C, "ProcessEnvironmentBlock": 0x30,
        "LastErrorValue": 0x34, "CountOfOwnedCriticalSections": 0x38, "Win32ThreadInfo": 0x40,
        "WOW32Reserved": 0xC0, "CurrentLocale": 0xC4, "ExceptionCode": 0x1A4,
        "ActivationContextStackPointer": 0x1A8, "GdiTebBatch": 0x1D4, "RealClientId": 0x6B4,
        "LastStatusValue": 0xBF4, "StaticUnicodeString": 0xBF8, "StaticUnicodeBuffer": 0xC00,
        "DeallocationStack": 0xE0C, "TlsSlots": 0xE10, "TlsLinks": 0xF10, "HardErrorMode": 0xF28,
        "ActivityId": 0xF50, "EtwTraceData": 0xF68, "GdiBatchCount": 0xF70, "IdealProcessorValue": 0xF74,
        "GuaranteedStackBytes": 0xF78, "TlsExpansionSlots": 0xF94, "NlsCache": 0xFA0, "FlsData": 0xFB4,
        "SameTebFlags": 0xFCA, "WowTebOffset": 0xFDC,
    }),
    "TEB64": _ro({
        "NtTib.ExceptionList": 0x00, "NtTib.StackBase": 0x08, "NtTib.StackLimit": 0x10, "NtTib.SubSystemTib": 0x18,
        "NtTib.FiberData": 0x20, "NtTib.ArbitraryUserPointer": 0x28, "NtTib.Self": 0x30,
        "EnvironmentPointer": 0x38, "ClientId.UniqueProcess": 0x40, "ClientId.UniqueThread": 0x48,
        "ActiveRpcHandle": 0x50, "ThreadLocalStoragePointer": 0x58, "ProcessEnvironmentBlock": 0x60,
        "LastErrorValue": 0x68, "CountOfOwnedCriticalSections": 0x6C, "Win32ThreadInfo": 0x78,
        "WOW32Reserved": 0x100, "CurrentLocale": 0x108, "ExceptionCode": 0x2C0,
        "ActivationContextStackPointer": 0x2C8, "GdiTebBatch": 0x2F0, "RealClientId": 0x7D8,
        "LastStatusValue": 0x1250, "StaticUnicodeString": 0x1258, "StaticUnicodeBuffer": 0x1268,
        "DeallocationStack": 0x1478, "TlsSlots": 0x1480, "TlsLinks": 0x1680, "HardErrorMode": 0x16B0,
        "ActivityId": 0x1710, "EtwTraceData": 0x1730, "GdiBatchCount": 0x1740, "IdealProcessorValue": 0x1744,
        "GuaranteedStackBytes": 0x1748, "TlsExpansionSlots": 0x1780, "NlsCache": 0x17A0, "FlsData": 0x17C8,
        "SameTebFlags": 0x17EE, "WowTebOffset": 0x180C,
    }),
    "PEB_LDR_DATA32": _ro({
        "Length": 0x00, "Initialized": 0x04, "SsHandle": 0x08, "InLoadOrderModuleList": 0x0C,
        "InMemoryOrderModuleList": 0x14, "InInitializationOrderModuleList": 0x1C, "EntryInProgress": 0x24,
        "ShutdownInProgress": 0x28, "ShutdownThreadId": 0x2C,
    }),
    "PEB_LDR_DATA64": _ro({
        "Length": 0x00, "Initialized": 0x04, "SsHandle": 0x08, "InLoadOrderModuleList": 0x10,
        "InMemoryOrderModuleList": 0x20, "InInitializationOrderModuleList": 0x30, "EntryInProgress": 0x40,
        "ShutdownInProgress": 0x48, "ShutdownThreadId": 0x50,
    }),
    "LDR_DATA_TABLE_ENTRY32": _ro({
        "InLoadOrderLinks": 0x00, "InMemoryOrderLinks": 0x08, "InInitializationOrderLinks": 0x10, "DllBase": 0x18,
        "EntryPoint": 0x1C, "SizeOfImage": 0x20, "FullDllName": 0x24, "BaseDllName": 0x2C, "Flags": 0x34,
        "ObsoleteLoadCount": 0x38, "TlsIndex": 0x3A, "HashLinks": 0x3C, "TimeDateStamp": 0x44,
        "EntryPointActivationContext": 0x48, "DdagNode": 0x50, "NodeModuleLink": 0x54, "ParentDllBase": 0x60,
        "BaseAddressIndexNode": 0x68, "MappingInfoIndexNode": 0x74, "OriginalBase": 0x80, "LoadTime": 0x88,
        "BaseNameHashValue": 0x90, "LoadReason": 0x94, "ReferenceCount": 0x9C,
    }),
    "LDR_DATA_TABLE_ENTRY64": _ro({
        "InLoadOrderLinks": 0x00, "InMemoryOrderLinks": 0x10, "InInitializationOrderLinks": 0x20, "DllBase": 0x30,
        "EntryPoint": 0x38, "SizeOfImage": 0x40, "FullDllName": 0x48, "BaseDllName": 0x58, "Flags": 0x68,
        "ObsoleteLoadCount": 0x6C, "TlsIndex": 0x6E, "HashLinks": 0x70, "TimeDateStamp": 0x80,
        "EntryPointActivationContext": 0x88, "DdagNode": 0x98, "NodeModuleLink": 0xA0, "ParentDllBase": 0xB8,
        "BaseAddressIndexNode": 0xC8, "MappingInfoIndexNode": 0xE0, "OriginalBase": 0xF8, "LoadTime": 0x100,
        "BaseNameHashValue": 0x108, "LoadReason": 0x10C, "ReferenceCount": 0x114,
    }),
    "RTL_USER_PROCESS_PARAMETERS32": _ro({
        "MaximumLength": 0x00, "Length": 0x04, "Flags": 0x08, "ConsoleHandle": 0x10, "StandardInput": 0x18,
        "StandardOutput": 0x1C, "StandardError": 0x20, "CurrentDirectory": 0x24, "DllPath": 0x30,
        "ImagePathName": 0x38, "CommandLine": 0x40, "Environment": 0x48, "WindowTitle": 0x70,
        "DesktopInfo": 0x78, "ShellInfo": 0x80, "RuntimeData": 0x88, "CurrentDirectores": 0x90,
    }),
    "RTL_USER_PROCESS_PARAMETERS64": _ro({
        "MaximumLength": 0x00, "Length": 0x04, "Flags": 0x08, "ConsoleHandle": 0x10, "StandardInput": 0x20,
        "StandardOutput": 0x28, "StandardError": 0x30, "CurrentDirectory": 0x38, "DllPath": 0x50,
        "ImagePathName": 0x60, "CommandLine": 0x70, "Environment": 0x80, "WindowTitle": 0xB0,
        "DesktopInfo": 0xC0, "ShellInfo": 0xD0, "RuntimeData": 0xE0, "CurrentDirectores": 0xF0,
        "EnvironmentSize": 0x3F0,
    }),
    "KUSER_SHARED_DATA": _ro({
        "TickCountLowDeprecated": 0x000, "TickCountMultiplier": 0x004, "InterruptTime": 0x008, "SystemTime": 0x014,
        "TimeZoneBias": 0x020, "ImageNumberLow": 0x02C, "ImageNumberHigh": 0x02E, "NtSystemRoot": 0x030,
        "MaxStackTraceDepth": 0x238, "CryptoExponent": 0x23C, "TimeZoneId": 0x240, "NtBuildNumber": 0x260,
        "NtProductType": 0x264, "ProductTypeIsValid": 0x268, "NativeProcessorArchitecture": 0x26A,
        "NtMajorVersion": 0x26C, "NtMinorVersion": 0x270, "ProcessorFeatures": 0x274, "TimeSlip": 0x2BC,
        "SystemExpirationDate": 0x2C8, "SuiteMask": 0x2D0, "KdDebuggerEnabled": 0x2D4, "MitigationPolicies": 0x2D5,
        "ActiveConsoleId": 0x2D8, "NumberOfPhysicalPages": 0x2E8, "SafeBootMode": 0x2EC,
        "SharedDataFlags": 0x2F0, "TestRetInstruction": 0x2F8, "QpcFrequency": 0x300, "SystemCall": 0x308,
        "TickCount": 0x320, "TickCountQuad": 0x320, "Cookie": 0x330, "ConsoleSessionForegroundProcessId": 0x338,
        "ImageFileExecutionOptions": 0x3A0, "ActiveProcessorCount": 0x3C0, "ActiveGroupCount": 0x3C4,
        "XState": 0x3D8,
    }),
    "IMAGE_DOS_HEADER": _ro({"e_magic": 0x00, "e_cblp": 0x02, "e_lfarlc": 0x18, "e_res2": 0x28, "e_lfanew": 0x3C}),
    "IMAGE_FILE_HEADER": _ro({
        "Machine": 0x00, "NumberOfSections": 0x02, "TimeDateStamp": 0x04, "PointerToSymbolTable": 0x08,
        "NumberOfSymbols": 0x0C, "SizeOfOptionalHeader": 0x10, "Characteristics": 0x12,
    }),
    "IMAGE_NT_HEADERS32": _ro({
        "Signature": 0x00, "FileHeader": 0x04, "FileHeader.NumberOfSections": 0x06, "OptionalHeader": 0x18,
        "OptionalHeader.Magic": 0x18, "OptionalHeader.AddressOfEntryPoint": 0x28, "OptionalHeader.BaseOfData": 0x30,
        "OptionalHeader.ImageBase": 0x34, "OptionalHeader.SizeOfImage": 0x50, "OptionalHeader.Subsystem": 0x5C,
        "OptionalHeader.NumberOfRvaAndSizes": 0x74, "OptionalHeader.DataDirectory": 0x78,
    }),
    "IMAGE_NT_HEADERS64": _ro({
        "Signature": 0x00, "FileHeader": 0x04, "FileHeader.NumberOfSections": 0x06, "OptionalHeader": 0x18,
        "OptionalHeader.Magic": 0x18, "OptionalHeader.AddressOfEntryPoint": 0x28, "OptionalHeader.ImageBase": 0x30,
        "OptionalHeader.SizeOfImage": 0x50, "OptionalHeader.Subsystem": 0x5C,
        "OptionalHeader.NumberOfRvaAndSizes": 0x84, "OptionalHeader.DataDirectory": 0x88,
    }),
    "IMAGE_SECTION_HEADER": _ro({
        "Name": 0x00, "Misc": 0x08, "Misc.VirtualSize": 0x08, "VirtualAddress": 0x0C, "SizeOfRawData": 0x10,
        "PointerToRawData": 0x14, "PointerToRelocations": 0x18, "NumberOfRelocations": 0x20,
        "Characteristics": 0x24,
    }),
    "IMAGE_IMPORT_DESCRIPTOR": _ro({
        "Characteristics": 0x00, "OriginalFirstThunk": 0x00, "TimeDateStamp": 0x04, "ForwarderChain": 0x08,
        "Name": 0x0C, "FirstThunk": 0x10,
    }),
    "IMAGE_EXPORT_DIRECTORY": _ro({
        "Characteristics": 0x00, "TimeDateStamp": 0x04, "MajorVersion": 0x08, "MinorVersion": 0x0A, "Name": 0x0C,
        "Base": 0x10, "NumberOfFunctions": 0x14, "NumberOfNames": 0x18, "AddressOfFunctions": 0x1C,
        "AddressOfNames": 0x20, "AddressOfNameOrdinals": 0x24,
    }),
})

KNOWN_SIZES: Mapping[str, int] = MappingProxyType({
    "PEB32": 0x490, "PEB64": 0x7D8, "TEB32": 0x1038, "TEB64": 0x1878, "PEB_LDR_DATA32": 0x30,
    "PEB_LDR_DATA64": 0x58, "LDR_DATA_TABLE_ENTRY32": 0xB8, "LDR_DATA_TABLE_ENTRY64": 0x138,
    "RTL_USER_PROCESS_PARAMETERS32": 0x2C8, "RTL_USER_PROCESS_PARAMETERS64": 0x450, "KUSER_SHARED_DATA": 0xA80,
    "IMAGE_DOS_HEADER": 0x40, "IMAGE_FILE_HEADER": 0x14, "IMAGE_NT_HEADERS32": 0xF8, "IMAGE_NT_HEADERS64": 0x108,
    "IMAGE_OPTIONAL_HEADER32": 0xE0, "IMAGE_OPTIONAL_HEADER64": 0xF0, "IMAGE_SECTION_HEADER": 0x28,
    "IMAGE_IMPORT_DESCRIPTOR": 0x14, "IMAGE_EXPORT_DIRECTORY": 0x28, "UNICODE_STRING32": 0x08,
    "UNICODE_STRING64": 0x10, "LIST_ENTRY32": 0x08, "LIST_ENTRY64": 0x10, "NT_TIB32": 0x1C, "NT_TIB64": 0x38,
    "CLIENT_ID32": 0x08, "CLIENT_ID64": 0x10, "KSYSTEM_TIME": 0x0C, "XSTATE_CONFIGURATION": 0x348,
    "LARGE_INTEGER": 0x08, "GUID": 0x10,
})


def build_table() -> TypeTable:
    """Layout table of every bundled definition (parsing takes a few milliseconds; reuse the result)."""
    return TypeTable.from_text(bundle(DEFINITIONS))


def resolve_struct(struct_name: str, bitness: Optional[int] = None) -> tuple:
    """``(C type name, bitness)`` for a bundled type name (``"PEB64"``) or a header name plus bitness.

    Names ending in 32/64 imply their bitness; for the others ``bitness``
    defaults to 64 (their layout does not depend on it).
    """
    if not isinstance(struct_name, str):
        raise TypeError("struct_name must be a string")
    if struct_name in HEADER_NAMES and bitness is not None:
        struct_name = type_name(struct_name, bitness)
    if struct_name not in DEFINITIONS:
        raise KeyError(f"no bundled structure named {struct_name!r}")
    implied = 32 if struct_name.endswith("32") else 64 if struct_name.endswith("64") else None
    if implied is not None:
        if bitness is not None and bitness != implied:
            raise ValueError(f"{struct_name} is a {implied}-bit structure, not {bitness}-bit")
        return struct_name, implied
    if bitness is not None and bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    return struct_name, bitness or 64


def verify_offsets(struct_name: str, expected: Mapping[str, int], *, bitness: Optional[int] = None,
                   table: Optional[TypeTable] = None) -> List[str]:
    """Messages for every member of ``expected`` whose offset differs from the bundled layout.

    ``expected`` maps member paths (``"Ldr"``, ``"NtTib.Self"``, ``"TlsSlots[2]"``)
    to byte offsets.  An empty list means every offset matches.  Unknown
    structure names raise ``KeyError``; unknown members and malformed paths
    are reported as messages.
    """
    name, bits = resolve_struct(struct_name, bitness)
    table = table or build_table()
    problems: List[str] = []
    for path in sorted(expected, key=str):
        want = expected[path]
        if isinstance(want, bool) or not isinstance(want, int):
            problems.append(f"{name}.{path}: expected offset {want!r} is not an integer")
            continue
        try:
            found = table.resolve(name, str(path), bits)
        except ValueError as exc:  # ParseError for a malformed path
            problems.append(f"{name}.{path}: {exc}")
            continue
        if found is None:
            problems.append(f"{name}.{path}: no such member")
        elif found.offset != want:
            problems.append(f"{name}.{path}: expected offset {want:#x}, found {found.offset:#x}")
    return problems


def verify_size(struct_name: str, expected: int, *, bitness: Optional[int] = None,
                table: Optional[TypeTable] = None) -> List[str]:
    name, bits = resolve_struct(struct_name, bitness)
    size = (table or build_table()).layout(name, bits).size
    return [] if size == expected else [f"{name}: expected size {expected:#x}, found {size:#x}"]


def verify_known(table: Optional[TypeTable] = None) -> Dict[str, List[str]]:
    """Run every ``KNOWN_OFFSETS`` and ``KNOWN_SIZES`` check; each list is empty when all values match."""
    table = table or build_table()
    results: Dict[str, List[str]] = {}
    for name in sorted(set(KNOWN_OFFSETS) | set(KNOWN_SIZES)):
        problems: List[str] = []
        if name in KNOWN_OFFSETS:
            problems += verify_offsets(name, KNOWN_OFFSETS[name], table=table)
        if name in KNOWN_SIZES:
            problems += verify_size(name, KNOWN_SIZES[name], table=table)
        results[name] = problems
    return results
