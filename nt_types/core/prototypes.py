"""C prototypes of ntdll exports: Nt* system services and the Rtl*, Ldr*, Dbg*, Etw*, Tp*, Csr*, Ki*,
Alpc* and Pss* functions.

``PROTOTYPES`` maps an export name to its prototype in Windows SDK / phnt
spelling, without calling convention: a hand-curated core (this module) plus
the prototypes :mod:`ntdll_api` derives from phnt.  On x86 every function is
``__stdcall`` (``NTAPI``) except the names in ``CDECL`` and the variadic
printers (``__cdecl``) and the names in ``FASTCALL``.  ``ALIAS_MAP`` maps
every ``Zw*`` export to the ``Nt*`` service it shares an implementation with.

The test suite (tests/test_core_ntdll_exports.py) checks every name against
the export tables of the Windows 11 24H2 (10.0.26100.9818) x64 and x86
ntdll.dll, every x86 calling convention and argument size against the
decorated public symbols of wntdll.pdb and the measured ``ret N`` of each
export, and ``ARCH_ONLY`` against the two export tables.

``SUPPORT_TYPES`` defines every Windows type name the prototypes use, for
views whose platform does not provide them: plain typedefs, the bundled
header structures and enumerations (``UNICODE_STRING`` is
``UNICODE_STRING64`` in a 64-bit view, ``PCONTEXT`` points at ``CONTEXT32``
or ``CONTEXT64``), function-pointer typedefs for the callbacks, and opaque
forward-declared structures for the rest, so that a pointer to them binds to
the full definition when a type library or PDB symbols provide one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from . import ntdll_api as _api
from .cparser import BUILTIN_TYPES, FunctionDecl, parse_declarations, parse_prototype, render_function
from .errors import ParseError
from .layout import TypeTable

__all__ = [
    "ALIAS_MAP",
    "ARCH_ONLY",
    "CDECL",
    "NORETURN",
    "PROTOTYPES",
    "SUPPORT_TYPES",
    "SupportType",
    "canonical_names",
    "convention",
    "header_types_for",
    "normalize_symbol",
    "parse",
    "render_prototype",
    "resolve",
    "stack_bytes",
    "support_closure",
    "support_header",
    "type_names",
]

_P: Dict[str, str] = {}


def _add(prototype: str) -> None:
    name = prototype.split("(", 1)[0].split()[-1]
    _P[name] = prototype


# =========================================================================== processes, threads, jobs
_add("NTSTATUS NtCreateProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "HANDLE ParentProcess, BOOLEAN InheritObjectTable, HANDLE SectionHandle, HANDLE DebugPort, HANDLE TokenHandle)")
_add("NTSTATUS NtCreateProcessEx(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "HANDLE ParentProcess, ULONG Flags, HANDLE SectionHandle, HANDLE DebugPort, HANDLE TokenHandle, ULONG Reserved)")
_add("NTSTATUS NtCreateUserProcess(PHANDLE ProcessHandle, PHANDLE ThreadHandle, ACCESS_MASK ProcessDesiredAccess, "
     "ACCESS_MASK ThreadDesiredAccess, POBJECT_ATTRIBUTES ProcessObjectAttributes, "
     "POBJECT_ATTRIBUTES ThreadObjectAttributes, ULONG ProcessFlags, ULONG ThreadFlags, "
     "PRTL_USER_PROCESS_PARAMETERS ProcessParameters, PPS_CREATE_INFO CreateInfo, PPS_ATTRIBUTE_LIST AttributeList)")
_add("NTSTATUS NtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PCLIENT_ID ClientId)")
_add("NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)")
_add("NTSTATUS NtSuspendProcess(HANDLE ProcessHandle)")
_add("NTSTATUS NtResumeProcess(HANDLE ProcessHandle)")
_add("NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, "
     "PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtSetInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, "
     "PVOID ProcessInformation, ULONG ProcessInformationLength)")
_add("NTSTATUS NtGetNextProcess(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Flags, "
     "PHANDLE NewProcessHandle)")
_add("NTSTATUS NtGetNextThread(HANDLE ProcessHandle, HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, "
     "ULONG HandleAttributes, ULONG Flags, PHANDLE NewThreadHandle)")
_add("NTSTATUS NtCreateThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "HANDLE ProcessHandle, PCLIENT_ID ClientId, PCONTEXT ThreadContext, PINITIAL_TEB InitialTeb, "
     "BOOLEAN CreateSuspended)")
_add("NTSTATUS NtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "HANDLE ProcessHandle, PUSER_THREAD_START_ROUTINE StartRoutine, PVOID Argument, ULONG CreateFlags, "
     "SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PPS_ATTRIBUTE_LIST AttributeList)")
_add("NTSTATUS NtOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PCLIENT_ID ClientId)")
_add("NTSTATUS NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus)")
_add("NTSTATUS NtSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount)")
_add("NTSTATUS NtResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount)")
_add("NTSTATUS NtAlertThread(HANDLE ThreadHandle)")
_add("NTSTATUS NtAlertResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount)")
_add("NTSTATUS NtTestAlert(VOID)")
_add("NTSTATUS NtGetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext)")
_add("NTSTATUS NtSetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext)")
_add("NTSTATUS NtQueryInformationThread(HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass, "
     "PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtSetInformationThread(HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass, "
     "PVOID ThreadInformation, ULONG ThreadInformationLength)")
_add("NTSTATUS NtQueueApcThread(HANDLE ThreadHandle, PPS_APC_ROUTINE ApcRoutine, PVOID ApcArgument1, "
     "PVOID ApcArgument2, PVOID ApcArgument3)")
_add("NTSTATUS NtQueueApcThreadEx(HANDLE ThreadHandle, HANDLE ReserveHandle, PPS_APC_ROUTINE ApcRoutine, "
     "PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3)")
_add("NTSTATUS NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval)")
_add("NTSTATUS NtYieldExecution(VOID)")
_add("NTSTATUS NtContinue(PCONTEXT ContextRecord, BOOLEAN TestAlert)")
_add("NTSTATUS NtRaiseException(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT ContextRecord, BOOLEAN FirstChance)")
_add("NTSTATUS NtImpersonateThread(HANDLE ServerThreadHandle, HANDLE ClientThreadHandle, "
     "PSECURITY_QUALITY_OF_SERVICE SecurityQos)")
_add("NTSTATUS NtCreateJobObject(PHANDLE JobHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtAssignProcessToJobObject(HANDLE JobHandle, HANDLE ProcessHandle)")
_add("NTSTATUS NtTerminateJobObject(HANDLE JobHandle, NTSTATUS ExitStatus)")
_add("NTSTATUS NtQueryInformationJobObject(HANDLE JobHandle, JOBOBJECTINFOCLASS JobObjectInformationClass, "
     "PVOID JobObjectInformation, ULONG JobObjectInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtSetInformationJobObject(HANDLE JobHandle, JOBOBJECTINFOCLASS JobObjectInformationClass, "
     "PVOID JobObjectInformation, ULONG JobObjectInformationLength)")

# =========================================================================== virtual memory and sections
_add("NTSTATUS NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits, "
     "PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect)")
_add("NTSTATUS NtAllocateVirtualMemoryEx(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, "
     "ULONG AllocationType, ULONG PageProtection, PMEM_EXTENDED_PARAMETER ExtendedParameters, "
     "ULONG ExtendedParameterCount)")
_add("NTSTATUS NtFreeVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG FreeType)")
_add("NTSTATUS NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, "
     "PULONG OldProtect)")
_add("NTSTATUS NtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, "
     "MEMORY_INFORMATION_CLASS MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, "
     "PSIZE_T ReturnLength)")
_add("NTSTATUS NtReadVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T BufferSize, "
     "PSIZE_T NumberOfBytesRead)")
_add("NTSTATUS NtWriteVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T BufferSize, "
     "PSIZE_T NumberOfBytesWritten)")
_add("NTSTATUS NtFlushInstructionCache(HANDLE ProcessHandle, PVOID BaseAddress, SIZE_T Length)")
_add("NTSTATUS NtLockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG MapType)")
_add("NTSTATUS NtUnlockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, ULONG MapType)")
_add("NTSTATUS NtFlushVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize, "
     "PIO_STATUS_BLOCK IoStatus)")
_add("NTSTATUS NtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle)")
_add("NTSTATUS NtCreateSectionEx(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes, PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, "
     "ULONG AllocationAttributes, HANDLE FileHandle, PMEM_EXTENDED_PARAMETER ExtendedParameters, "
     "ULONG ExtendedParameterCount)")
_add("NTSTATUS NtOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits, "
     "SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, SECTION_INHERIT InheritDisposition, "
     "ULONG AllocationType, ULONG Win32Protect)")
_add("NTSTATUS NtMapViewOfSectionEx(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress, "
     "PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, ULONG AllocationType, ULONG PageProtection, "
     "PMEM_EXTENDED_PARAMETER ExtendedParameters, ULONG ExtendedParameterCount)")
_add("NTSTATUS NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress)")
_add("NTSTATUS NtUnmapViewOfSectionEx(HANDLE ProcessHandle, PVOID BaseAddress, ULONG Flags)")
_add("NTSTATUS NtExtendSection(HANDLE SectionHandle, PLARGE_INTEGER NewSectionSize)")
_add("NTSTATUS NtQuerySection(HANDLE SectionHandle, SECTION_INFORMATION_CLASS SectionInformationClass, "
     "PVOID SectionInformation, SIZE_T SectionInformationLength, PSIZE_T ReturnLength)")
_add("NTSTATUS NtAreMappedFilesTheSame(PVOID File1MappedAsAnImage, PVOID File2MappedAsFile)")

# =========================================================================== files, devices and I/O
_add("NTSTATUS NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, "
     "ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)")
_add("NTSTATUS NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions)")
_add("NTSTATUS NtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)")
_add("NTSTATUS NtWriteFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key)")
_add("NTSTATUS NtDeleteFile(POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, "
     "ULONG Length, FILE_INFORMATION_CLASS FileInformationClass)")
_add("NTSTATUS NtSetInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, "
     "ULONG Length, FILE_INFORMATION_CLASS FileInformationClass)")
_add("NTSTATUS NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, "
     "FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, "
     "BOOLEAN RestartScan)")
_add("NTSTATUS NtQueryDirectoryFileEx(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, "
     "FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName)")
_add("NTSTATUS NtQueryAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes, PFILE_BASIC_INFORMATION FileInformation)")
_add("NTSTATUS NtQueryFullAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes, "
     "PFILE_NETWORK_OPEN_INFORMATION FileInformation)")
_add("NTSTATUS NtQueryVolumeInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation, "
     "ULONG Length, FS_INFORMATION_CLASS FsInformationClass)")
_add("NTSTATUS NtSetVolumeInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation, "
     "ULONG Length, FS_INFORMATION_CLASS FsInformationClass)")
_add("NTSTATUS NtFlushBuffersFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock)")
_add("NTSTATUS NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, "
     "PVOID OutputBuffer, ULONG OutputBufferLength)")
_add("NTSTATUS NtFsControlFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, ULONG FsControlCode, PVOID InputBuffer, ULONG InputBufferLength, "
     "PVOID OutputBuffer, ULONG OutputBufferLength)")
_add("NTSTATUS NtLockFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER ByteOffset, PLARGE_INTEGER Length, ULONG Key, "
     "BOOLEAN FailImmediately, BOOLEAN ExclusiveLock)")
_add("NTSTATUS NtUnlockFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER ByteOffset, "
     "PLARGE_INTEGER Length, ULONG Key)")
_add("NTSTATUS NtCancelIoFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock)")
_add("NTSTATUS NtCancelIoFileEx(HANDLE FileHandle, PIO_STATUS_BLOCK IoRequestToCancel, PIO_STATUS_BLOCK IoStatusBlock)")
_add("NTSTATUS NtCreateNamedPipeFile(PHANDLE FileHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, "
     "ULONG NamedPipeType, ULONG ReadMode, ULONG CompletionMode, ULONG MaximumInstances, ULONG InboundQuota, "
     "ULONG OutboundQuota, PLARGE_INTEGER DefaultTimeout)")
_add("NTSTATUS NtCreateMailslotFile(PHANDLE FileHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PIO_STATUS_BLOCK IoStatusBlock, ULONG CreateOptions, ULONG MailslotQuota, ULONG MaximumMessageSize, "
     "PLARGE_INTEGER ReadTimeout)")
_add("NTSTATUS NtQueryEaFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, "
     "BOOLEAN ReturnSingleEntry, PVOID EaList, ULONG EaListLength, PULONG EaIndex, BOOLEAN RestartScan)")
_add("NTSTATUS NtSetEaFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length)")
_add("NTSTATUS NtNotifyChangeDirectoryFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, "
     "PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, ULONG CompletionFilter, "
     "BOOLEAN WatchTree)")
_add("NTSTATUS NtCreateIoCompletion(PHANDLE IoCompletionHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes, ULONG Count)")
_add("NTSTATUS NtSetIoCompletion(HANDLE IoCompletionHandle, PVOID KeyContext, PVOID ApcContext, NTSTATUS IoStatus, "
     "ULONG_PTR IoStatusInformation)")
_add("NTSTATUS NtRemoveIoCompletion(HANDLE IoCompletionHandle, PVOID* KeyContext, PVOID* ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER Timeout)")
_add("NTSTATUS NtRemoveIoCompletionEx(HANDLE IoCompletionHandle, "
     "PFILE_IO_COMPLETION_INFORMATION IoCompletionInformation, ULONG Count, PULONG NumEntriesRemoved, "
     "PLARGE_INTEGER Timeout, BOOLEAN Alertable)")
_add("NTSTATUS NtLoadDriver(PUNICODE_STRING DriverServiceName)")
_add("NTSTATUS NtUnloadDriver(PUNICODE_STRING DriverServiceName)")

# =========================================================================== objects, handles and waits
_add("NTSTATUS NtClose(HANDLE Handle)")
_add("NTSTATUS NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, "
     "PHANDLE TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options)")
_add("NTSTATUS NtQueryObject(HANDLE Handle, OBJECT_INFORMATION_CLASS ObjectInformationClass, PVOID ObjectInformation, "
     "ULONG ObjectInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtSetInformationObject(HANDLE Handle, OBJECT_INFORMATION_CLASS ObjectInformationClass, "
     "PVOID ObjectInformation, ULONG ObjectInformationLength)")
_add("NTSTATUS NtMakeTemporaryObject(HANDLE Handle)")
_add("NTSTATUS NtMakePermanentObject(HANDLE Handle)")
_add("NTSTATUS NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout)")
_add("NTSTATUS NtWaitForMultipleObjects(ULONG Count, HANDLE* Handles, WAIT_TYPE WaitType, BOOLEAN Alertable, "
     "PLARGE_INTEGER Timeout)")
_add("NTSTATUS NtSignalAndWaitForSingleObject(HANDLE SignalHandle, HANDLE WaitHandle, BOOLEAN Alertable, "
     "PLARGE_INTEGER Timeout)")
_add("NTSTATUS NtCompareObjects(HANDLE FirstObjectHandle, HANDLE SecondObjectHandle)")
_add("NTSTATUS NtCreateDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtQueryDirectoryObject(HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry, "
     "BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength)")
_add("NTSTATUS NtCreateSymbolicLinkObject(PHANDLE LinkHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes, PUNICODE_STRING LinkTarget)")
_add("NTSTATUS NtOpenSymbolicLinkObject(PHANDLE LinkHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtQuerySymbolicLinkObject(HANDLE LinkHandle, PUNICODE_STRING LinkTarget, PULONG ReturnedLength)")

# =========================================================================== synchronization objects
_add("NTSTATUS NtCreateEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "EVENT_TYPE EventType, BOOLEAN InitialState)")
_add("NTSTATUS NtOpenEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtSetEvent(HANDLE EventHandle, PLONG PreviousState)")
_add("NTSTATUS NtResetEvent(HANDLE EventHandle, PLONG PreviousState)")
_add("NTSTATUS NtClearEvent(HANDLE EventHandle)")
_add("NTSTATUS NtPulseEvent(HANDLE EventHandle, PLONG PreviousState)")
_add("NTSTATUS NtQueryEvent(HANDLE EventHandle, EVENT_INFORMATION_CLASS EventInformationClass, PVOID EventInformation, "
     "ULONG EventInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtCreateMutant(PHANDLE MutantHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "BOOLEAN InitialOwner)")
_add("NTSTATUS NtOpenMutant(PHANDLE MutantHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtReleaseMutant(HANDLE MutantHandle, PLONG PreviousCount)")
_add("NTSTATUS NtCreateSemaphore(PHANDLE SemaphoreHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes, LONG InitialCount, LONG MaximumCount)")
_add("NTSTATUS NtOpenSemaphore(PHANDLE SemaphoreHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtReleaseSemaphore(HANDLE SemaphoreHandle, LONG ReleaseCount, PLONG PreviousCount)")
_add("NTSTATUS NtCreateTimer(PHANDLE TimerHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "TIMER_TYPE TimerType)")
_add("NTSTATUS NtOpenTimer(PHANDLE TimerHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtSetTimer(HANDLE TimerHandle, PLARGE_INTEGER DueTime, PTIMER_APC_ROUTINE TimerApcRoutine, "
     "PVOID TimerContext, BOOLEAN ResumeTimer, LONG Period, PBOOLEAN PreviousState)")
_add("NTSTATUS NtCancelTimer(HANDLE TimerHandle, PBOOLEAN CurrentState)")

# =========================================================================== system information and control
_add("NTSTATUS NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, "
     "ULONG SystemInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtQuerySystemInformationEx(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID InputBuffer, "
     "ULONG InputBufferLength, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtSetSystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, "
     "ULONG SystemInformationLength)")
_add("NTSTATUS NtQuerySystemTime(PLARGE_INTEGER SystemTime)")
_add("NTSTATUS NtSetSystemTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER PreviousTime)")
_add("NTSTATUS NtQueryPerformanceCounter(PLARGE_INTEGER PerformanceCounter, PLARGE_INTEGER PerformanceFrequency)")
_add("NTSTATUS NtQueryTimerResolution(PULONG MaximumTime, PULONG MinimumTime, PULONG CurrentTime)")
_add("NTSTATUS NtSetTimerResolution(ULONG DesiredTime, BOOLEAN SetResolution, PULONG ActualTime)")
_add("NTSTATUS NtShutdownSystem(SHUTDOWN_ACTION Action)")
_add("NTSTATUS NtDisplayString(PUNICODE_STRING String)")
_add("NTSTATUS NtRaiseHardError(NTSTATUS ErrorStatus, ULONG NumberOfParameters, ULONG UnicodeStringParameterMask, "
     "PULONG_PTR Parameters, ULONG ValidResponseOptions, PULONG Response)")
_add("NTSTATUS NtQueryDefaultLocale(BOOLEAN UserProfile, PLCID DefaultLocaleId)")
_add("NTSTATUS NtQueryDebugFilterState(ULONG ComponentId, ULONG Level)")
_add("NTSTATUS NtSetDebugFilterState(ULONG ComponentId, ULONG Level, BOOLEAN State)")
_add("NTSTATUS NtSystemDebugControl(SYSDBG_COMMAND Command, PVOID InputBuffer, ULONG InputBufferLength, "
     "PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength)")
_add("ULONG NtGetCurrentProcessorNumber(VOID)")
_add("NTSTATUS NtFlushProcessWriteBuffers(VOID)")
_add("NTSTATUS NtAllocateUuids(PULARGE_INTEGER Time, PULONG Range, PULONG Sequence, PCHAR Seed)")
_add("ULONG NtGetTickCount(VOID)")
_add("NTSTATUS NtCallbackReturn(PVOID OutputBuffer, ULONG OutputLength, NTSTATUS Status)")
_add("NTSTATUS NtTraceEvent(HANDLE TraceHandle, ULONG Flags, ULONG FieldSize, PVOID Fields)")

# =========================================================================== security and tokens
_add("NTSTATUS NtOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PHANDLE TokenHandle)")
_add("NTSTATUS NtOpenProcessTokenEx(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, "
     "PHANDLE TokenHandle)")
_add("NTSTATUS NtOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf, "
     "PHANDLE TokenHandle)")
_add("NTSTATUS NtOpenThreadTokenEx(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf, "
     "ULONG HandleAttributes, PHANDLE TokenHandle)")
_add("NTSTATUS NtAdjustPrivilegesToken(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges, PTOKEN_PRIVILEGES NewState, "
     "ULONG BufferLength, PTOKEN_PRIVILEGES PreviousState, PULONG ReturnLength)")
_add("NTSTATUS NtAdjustGroupsToken(HANDLE TokenHandle, BOOLEAN ResetToDefault, PTOKEN_GROUPS NewState, "
     "ULONG BufferLength, PTOKEN_GROUPS PreviousState, PULONG ReturnLength)")
_add("NTSTATUS NtDuplicateToken(HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes, BOOLEAN EffectiveOnly, TOKEN_TYPE Type, PHANDLE NewTokenHandle)")
_add("NTSTATUS NtQueryInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, "
     "PVOID TokenInformation, ULONG TokenInformationLength, PULONG ReturnLength)")
_add("NTSTATUS NtSetInformationToken(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, "
     "PVOID TokenInformation, ULONG TokenInformationLength)")
_add("NTSTATUS NtPrivilegeCheck(HANDLE ClientToken, PPRIVILEGE_SET RequiredPrivileges, PBOOLEAN Result)")
_add("NTSTATUS NtAccessCheck(PSECURITY_DESCRIPTOR SecurityDescriptor, HANDLE ClientToken, ACCESS_MASK DesiredAccess, "
     "PGENERIC_MAPPING GenericMapping, PPRIVILEGE_SET PrivilegeSet, PULONG PrivilegeSetLength, "
     "PACCESS_MASK GrantedAccess, PNTSTATUS AccessStatus)")
_add("NTSTATUS NtQuerySecurityObject(HANDLE Handle, SECURITY_INFORMATION SecurityInformation, "
     "PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Length, PULONG LengthNeeded)")
_add("NTSTATUS NtSetSecurityObject(HANDLE Handle, SECURITY_INFORMATION SecurityInformation, "
     "PSECURITY_DESCRIPTOR SecurityDescriptor)")
_add("NTSTATUS NtFilterToken(HANDLE ExistingTokenHandle, ULONG Flags, PTOKEN_GROUPS SidsToDisable, "
     "PTOKEN_PRIVILEGES PrivilegesToDelete, PTOKEN_GROUPS RestrictedSids, PHANDLE NewTokenHandle)")
_add("NTSTATUS NtImpersonateAnonymousToken(HANDLE ThreadHandle)")

# =========================================================================== registry
_add("NTSTATUS NtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "ULONG TitleIndex, PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition)")
_add("NTSTATUS NtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes)")
_add("NTSTATUS NtOpenKeyEx(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, "
     "ULONG OpenOptions)")
_add("NTSTATUS NtDeleteKey(HANDLE KeyHandle)")
_add("NTSTATUS NtDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName)")
_add("NTSTATUS NtEnumerateKey(HANDLE KeyHandle, ULONG Index, KEY_INFORMATION_CLASS KeyInformationClass, "
     "PVOID KeyInformation, ULONG Length, PULONG ResultLength)")
_add("NTSTATUS NtEnumerateValueKey(HANDLE KeyHandle, ULONG Index, KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass, "
     "PVOID KeyValueInformation, ULONG Length, PULONG ResultLength)")
_add("NTSTATUS NtFlushKey(HANDLE KeyHandle)")
_add("NTSTATUS NtQueryKey(HANDLE KeyHandle, KEY_INFORMATION_CLASS KeyInformationClass, PVOID KeyInformation, "
     "ULONG Length, PULONG ResultLength)")
_add("NTSTATUS NtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, "
     "KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, "
     "PULONG ResultLength)")
_add("NTSTATUS NtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, "
     "ULONG DataSize)")
_add("NTSTATUS NtQueryMultipleValueKey(HANDLE KeyHandle, PKEY_VALUE_ENTRY ValueEntries, ULONG EntryCount, "
     "PVOID ValueBuffer, PULONG BufferLength, PULONG RequiredBufferLength)")
_add("NTSTATUS NtNotifyChangeKey(HANDLE KeyHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, "
     "PIO_STATUS_BLOCK IoStatusBlock, ULONG CompletionFilter, BOOLEAN WatchTree, PVOID Buffer, ULONG BufferSize, "
     "BOOLEAN Asynchronous)")
_add("NTSTATUS NtRenameKey(HANDLE KeyHandle, PUNICODE_STRING NewName)")
_add("NTSTATUS NtSaveKey(HANDLE KeyHandle, HANDLE FileHandle)")
_add("NTSTATUS NtLoadKey(POBJECT_ATTRIBUTES TargetKey, POBJECT_ATTRIBUTES SourceFile)")
_add("NTSTATUS NtUnloadKey(POBJECT_ATTRIBUTES TargetKey)")

# =========================================================================== debugging and ports
_add("NTSTATUS NtCreateDebugObject(PHANDLE DebugObjectHandle, ACCESS_MASK DesiredAccess, "
     "POBJECT_ATTRIBUTES ObjectAttributes, ULONG Flags)")
_add("NTSTATUS NtDebugActiveProcess(HANDLE ProcessHandle, HANDLE DebugObjectHandle)")
_add("NTSTATUS NtRemoveProcessDebug(HANDLE ProcessHandle, HANDLE DebugObjectHandle)")
_add("NTSTATUS NtDebugContinue(HANDLE DebugObjectHandle, PCLIENT_ID ClientId, NTSTATUS ContinueStatus)")
_add("NTSTATUS NtWaitForDebugEvent(HANDLE DebugObjectHandle, BOOLEAN Alertable, PLARGE_INTEGER Timeout, "
     "PVOID WaitStateChange)")
_add("NTSTATUS NtSetInformationDebugObject(HANDLE DebugObjectHandle, "
     "DEBUGOBJECTINFOCLASS DebugObjectInformationClass, PVOID DebugInformation, ULONG DebugInformationLength, "
     "PULONG ReturnLength)")
_add("NTSTATUS NtConnectPort(PHANDLE PortHandle, PUNICODE_STRING PortName, PSECURITY_QUALITY_OF_SERVICE SecurityQos, "
     "PVOID ClientView, PVOID ServerView, PULONG MaxMessageLength, PVOID ConnectionInformation, "
     "PULONG ConnectionInformationLength)")
_add("NTSTATUS NtAlpcConnectPort(PHANDLE PortHandle, PUNICODE_STRING PortName, POBJECT_ATTRIBUTES ObjectAttributes, "
     "PVOID PortAttributes, ULONG Flags, PSID RequiredServerSid, PVOID ConnectionMessage, PSIZE_T BufferLength, "
     "PVOID OutMessageAttributes, PVOID InMessageAttributes, PLARGE_INTEGER Timeout)")
_add("NTSTATUS NtAlpcCreatePort(PHANDLE PortHandle, POBJECT_ATTRIBUTES ObjectAttributes, PVOID PortAttributes)")
_add("NTSTATUS NtAlpcSendWaitReceivePort(HANDLE PortHandle, ULONG Flags, PVOID SendMessage, "
     "PVOID SendMessageAttributes, PVOID ReceiveMessage, PSIZE_T BufferLength, PVOID ReceiveMessageAttributes, "
     "PLARGE_INTEGER Timeout)")
_add("NTSTATUS NtRequestWaitReplyPort(HANDLE PortHandle, PVOID RequestMessage, PVOID ReplyMessage)")

# =========================================================================== loader
_add("NTSTATUS LdrLoadDll(PCWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID* DllHandle)")
_add("NTSTATUS LdrUnloadDll(PVOID DllHandle)")
_add("NTSTATUS LdrGetDllHandle(PCWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID* DllHandle)")
_add("NTSTATUS LdrGetDllHandleEx(ULONG Flags, PCWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, "
     "PVOID* DllHandle)")
_add("NTSTATUS LdrGetDllHandleByMapping(PVOID BaseAddress, PVOID* DllHandle)")
_add("NTSTATUS LdrGetDllHandleByName(PUNICODE_STRING BaseDllName, PUNICODE_STRING FullDllName, PVOID* DllHandle)")
_add("NTSTATUS LdrGetProcedureAddress(PVOID DllHandle, PANSI_STRING ProcedureName, ULONG ProcedureNumber, "
     "PVOID* ProcedureAddress)")
_add("NTSTATUS LdrGetProcedureAddressEx(PVOID DllHandle, PANSI_STRING ProcedureName, ULONG ProcedureNumber, "
     "PVOID* ProcedureAddress, ULONG Flags)")
_add("NTSTATUS LdrGetProcedureAddressForCaller(PVOID DllHandle, PANSI_STRING ProcedureName, ULONG ProcedureNumber, "
     "PVOID* ProcedureAddress, ULONG Flags, PVOID* Callback)")
_add("NTSTATUS LdrGetDllFullName(PVOID DllHandle, PUNICODE_STRING FullDllName)")
_add("NTSTATUS LdrGetDllDirectory(PUNICODE_STRING DllDirectory)")
_add("NTSTATUS LdrSetDllDirectory(PUNICODE_STRING DllDirectory)")
_add("NTSTATUS LdrFindEntryForAddress(PVOID DllHandle, PLDR_DATA_TABLE_ENTRY* Entry)")
_add("NTSTATUS LdrEnumerateLoadedModules(BOOLEAN ReservedFlag, PLDR_ENUM_CALLBACK EnumProc, PVOID Context)")
_add("NTSTATUS LdrQueryProcessModuleInformation(PVOID ModuleInformation, ULONG Size, PULONG ReturnedSize)")
_add("NTSTATUS LdrDisableThreadCalloutsForDll(PVOID DllImageBase)")
_add("NTSTATUS LdrLockLoaderLock(ULONG Flags, PULONG Disposition, PVOID* Cookie)")
_add("NTSTATUS LdrUnlockLoaderLock(ULONG Flags, PVOID Cookie)")
_add("NTSTATUS LdrRegisterDllNotification(ULONG Flags, PLDR_DLL_NOTIFICATION_FUNCTION NotificationFunction, "
     "PVOID Context, PVOID* Cookie)")
_add("NTSTATUS LdrUnregisterDllNotification(PVOID Cookie)")
_add("NTSTATUS LdrAddRefDll(ULONG Flags, PVOID DllHandle)")
_add("NTSTATUS LdrAccessResource(PVOID DllHandle, PIMAGE_RESOURCE_DATA_ENTRY ResourceDataEntry, PVOID* ResourceBuffer, "
     "PULONG ResourceLength)")
_add("NTSTATUS LdrFindResource_U(PVOID DllHandle, PLDR_RESOURCE_INFO ResourceInfo, ULONG Level, "
     "PIMAGE_RESOURCE_DATA_ENTRY* ResourceDataEntry)")
_add("NTSTATUS LdrShutdownProcess(VOID)")
_add("NTSTATUS LdrShutdownThread(VOID)")
_add("NTSTATUS LdrQueryImageFileExecutionOptions(PUNICODE_STRING SubKey, PCWSTR ValueName, ULONG ValueSize, "
     "PVOID Buffer, ULONG BufferSize, PULONG ReturnedLength)")

# =========================================================================== run-time library: strings
_add("VOID RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString)")
_add("NTSTATUS RtlInitUnicodeStringEx(PUNICODE_STRING DestinationString, PCWSTR SourceString)")
_add("VOID RtlInitAnsiString(PANSI_STRING DestinationString, PCSTR SourceString)")
_add("VOID RtlInitString(PSTRING DestinationString, PCSTR SourceString)")
_add("VOID RtlFreeUnicodeString(PUNICODE_STRING UnicodeString)")
_add("VOID RtlFreeAnsiString(PANSI_STRING AnsiString)")
_add("NTSTATUS RtlAnsiStringToUnicodeString(PUNICODE_STRING DestinationString, PCANSI_STRING SourceString, "
     "BOOLEAN AllocateDestinationString)")
_add("NTSTATUS RtlUnicodeStringToAnsiString(PANSI_STRING DestinationString, PCUNICODE_STRING SourceString, "
     "BOOLEAN AllocateDestinationString)")
_add("LONG RtlCompareUnicodeString(PCUNICODE_STRING String1, PCUNICODE_STRING String2, BOOLEAN CaseInSensitive)")
_add("BOOLEAN RtlEqualUnicodeString(PCUNICODE_STRING String1, PCUNICODE_STRING String2, BOOLEAN CaseInSensitive)")
_add("VOID RtlCopyUnicodeString(PUNICODE_STRING DestinationString, PCUNICODE_STRING SourceString)")
_add("NTSTATUS RtlAppendUnicodeToString(PUNICODE_STRING Destination, PCWSTR Source)")
_add("NTSTATUS RtlAppendUnicodeStringToString(PUNICODE_STRING Destination, PCUNICODE_STRING Source)")
_add("NTSTATUS RtlUpcaseUnicodeString(PUNICODE_STRING DestinationString, PCUNICODE_STRING SourceString, "
     "BOOLEAN AllocateDestinationString)")
_add("NTSTATUS RtlDowncaseUnicodeString(PUNICODE_STRING DestinationString, PCUNICODE_STRING SourceString, "
     "BOOLEAN AllocateDestinationString)")
_add("NTSTATUS RtlHashUnicodeString(PCUNICODE_STRING String, BOOLEAN CaseInSensitive, ULONG HashAlgorithm, "
     "PULONG HashValue)")
_add("NTSTATUS RtlUnicodeStringToInteger(PCUNICODE_STRING String, ULONG Base, PULONG Value)")
_add("NTSTATUS RtlIntegerToUnicodeString(ULONG Value, ULONG Base, PUNICODE_STRING String)")
_add("BOOLEAN RtlCreateUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString)")
_add("NTSTATUS RtlDuplicateUnicodeString(ULONG Flags, PCUNICODE_STRING StringIn, PUNICODE_STRING StringOut)")
_add("NTSTATUS RtlUnicodeToMultiByteN(PCHAR MultiByteString, ULONG MaxBytesInMultiByteString, "
     "PULONG BytesInMultiByteString, PCWCH UnicodeString, ULONG BytesInUnicodeString)")
_add("NTSTATUS RtlMultiByteToUnicodeN(PWCH UnicodeString, ULONG MaxBytesInUnicodeString, "
     "PULONG BytesInUnicodeString, PCSTR MultiByteString, ULONG BytesInMultiByteString)")

# =========================================================================== run-time library: process environment
_add("NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW VersionInformation)")
_add("VOID RtlGetNtVersionNumbers(PULONG NtMajorVersion, PULONG NtMinorVersion, PULONG NtBuildNumber)")
_add("PPEB RtlGetCurrentPeb(VOID)")
_add("ULONG RtlNtStatusToDosError(NTSTATUS Status)")
_add("ULONG RtlGetLastWin32Error(VOID)")
_add("VOID RtlSetLastWin32Error(ULONG Win32Error)")
_add("NTSTATUS RtlGetLastNtStatus(VOID)")
_add("NTSTATUS RtlAdjustPrivilege(ULONG Privilege, BOOLEAN Enable, BOOLEAN Client, PBOOLEAN WasEnabled)")
_add("NTSTATUS RtlCreateUserThread(HANDLE Process, PSECURITY_DESCRIPTOR ThreadSecurityDescriptor, "
     "BOOLEAN CreateSuspended, ULONG ZeroBits, SIZE_T MaximumStackSize, SIZE_T CommittedStackSize, "
     "PUSER_THREAD_START_ROUTINE StartAddress, PVOID Parameter, PHANDLE Thread, PCLIENT_ID ClientId)")
_add("NTSTATUS RtlCreateUserProcess(PUNICODE_STRING NtImagePathName, ULONG AttributesDeprecated, "
     "PRTL_USER_PROCESS_PARAMETERS ProcessParameters, PSECURITY_DESCRIPTOR ProcessSecurityDescriptor, "
     "PSECURITY_DESCRIPTOR ThreadSecurityDescriptor, HANDLE ParentProcess, BOOLEAN InheritHandles, "
     "HANDLE DebugPort, HANDLE TokenHandle, PRTL_USER_PROCESS_INFORMATION ProcessInformation)")
_add("NTSTATUS RtlCloneUserProcess(ULONG ProcessFlags, PSECURITY_DESCRIPTOR ProcessSecurityDescriptor, "
     "PSECURITY_DESCRIPTOR ThreadSecurityDescriptor, HANDLE DebugPort, "
     "PRTL_USER_PROCESS_INFORMATION ProcessInformation)")
_add("VOID RtlExitUserThread(NTSTATUS ExitStatus)")
_add("VOID RtlExitUserProcess(NTSTATUS ExitStatus)")
_add("NTSTATUS RtlCreateProcessParametersEx(PRTL_USER_PROCESS_PARAMETERS* pProcessParameters, "
     "PUNICODE_STRING ImagePathName, PUNICODE_STRING DllPath, PUNICODE_STRING CurrentDirectory, "
     "PUNICODE_STRING CommandLine, PVOID Environment, PUNICODE_STRING WindowTitle, PUNICODE_STRING DesktopInfo, "
     "PUNICODE_STRING ShellInfo, PUNICODE_STRING RuntimeData, ULONG Flags)")
_add("NTSTATUS RtlDestroyProcessParameters(PRTL_USER_PROCESS_PARAMETERS ProcessParameters)")
_add("NTSTATUS RtlSetProcessIsCritical(BOOLEAN NewValue, PBOOLEAN OldValue, BOOLEAN CheckFlag)")
_add("NTSTATUS RtlSetThreadIsCritical(BOOLEAN NewValue, PBOOLEAN OldValue, BOOLEAN CheckFlag)")
_add("NTSTATUS RtlCreateEnvironment(BOOLEAN CloneCurrentEnvironment, PVOID* Environment)")
_add("NTSTATUS RtlDestroyEnvironment(PVOID Environment)")
_add("NTSTATUS RtlQueryEnvironmentVariable_U(PVOID Environment, PCUNICODE_STRING Name, PUNICODE_STRING Value)")
_add("NTSTATUS RtlSetEnvironmentVariable(PVOID* Environment, PCUNICODE_STRING Name, PCUNICODE_STRING Value)")
_add("NTSTATUS RtlExpandEnvironmentStrings_U(PVOID Environment, PCUNICODE_STRING Source, PUNICODE_STRING Destination, "
     "PULONG ReturnedLength)")
_add("BOOLEAN RtlDosPathNameToNtPathName_U(PCWSTR DosFileName, PUNICODE_STRING NtFileName, PWSTR* FilePart, "
     "PRTL_RELATIVE_NAME_U RelativeName)")
_add("NTSTATUS RtlDosPathNameToNtPathName_U_WithStatus(PCWSTR DosFileName, PUNICODE_STRING NtFileName, "
     "PWSTR* FilePart, PRTL_RELATIVE_NAME_U RelativeName)")
_add("ULONG RtlGetFullPathName_U(PCWSTR FileName, ULONG BufferLength, PWSTR Buffer, PWSTR* FilePart)")
_add("ULONG RtlGetCurrentDirectory_U(ULONG BufferLength, PWSTR Buffer)")
_add("NTSTATUS RtlSetCurrentDirectory_U(PUNICODE_STRING PathName)")
_add("NTSTATUS RtlFormatCurrentUserKeyPath(PUNICODE_STRING CurrentUserKeyPath)")
_add("NTSTATUS RtlOpenCurrentUser(ACCESS_MASK DesiredAccess, PHANDLE CurrentUserKey)")
_add("NTSTATUS RtlWow64EnableFsRedirection(BOOLEAN Wow64FsEnableRedirection)")
_add("NTSTATUS RtlWow64EnableFsRedirectionEx(PVOID Wow64FsEnableRedirection, PVOID* OldFsRedirectionLevel)")
_add("NTSTATUS RtlQueueWorkItem(WORKERCALLBACKFUNC Function, PVOID Context, ULONG Flags)")

# =========================================================================== run-time library: heaps and memory
_add("PVOID RtlAllocateHeap(PVOID HeapHandle, ULONG Flags, SIZE_T Size)")
_add("LOGICAL RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress)")
_add("PVOID RtlReAllocateHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress, SIZE_T Size)")
_add("PVOID RtlCreateHeap(ULONG Flags, PVOID HeapBase, SIZE_T ReserveSize, SIZE_T CommitSize, PVOID Lock, "
     "PRTL_HEAP_PARAMETERS Parameters)")
_add("PVOID RtlDestroyHeap(PVOID HeapHandle)")
_add("SIZE_T RtlSizeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress)")
_add("ULONG RtlGetProcessHeaps(ULONG NumberOfHeaps, PVOID* ProcessHeaps)")
_add("SIZE_T RtlCompareMemory(const VOID* Source1, const VOID* Source2, SIZE_T Length)")
_add("VOID RtlMoveMemory(VOID* Destination, const VOID* Source, SIZE_T Length)")
_add("VOID RtlFillMemory(VOID* Destination, SIZE_T Length, UCHAR Fill)")
_add("VOID RtlZeroMemory(VOID* Destination, SIZE_T Length)")
_add("VOID RtlCopyMemory(VOID* Destination, const VOID* Source, SIZE_T Length)")

# =========================================================================== run-time library: images and exceptions
_add("PIMAGE_NT_HEADERS RtlImageNtHeader(PVOID BaseOfImage)")
_add("NTSTATUS RtlImageNtHeaderEx(ULONG Flags, PVOID BaseOfImage, ULONG64 Size, PIMAGE_NT_HEADERS* OutHeaders)")
_add("PVOID RtlImageDirectoryEntryToData(PVOID BaseOfImage, BOOLEAN MappedAsImage, USHORT DirectoryEntry, PULONG Size)")
_add("PVOID RtlImageRvaToVa(PIMAGE_NT_HEADERS NtHeaders, PVOID BaseOfImage, ULONG Rva, "
     "PIMAGE_SECTION_HEADER* LastRvaSection)")
_add("PIMAGE_SECTION_HEADER RtlImageRvaToSection(PIMAGE_NT_HEADERS NtHeaders, PVOID BaseOfImage, ULONG Rva)")
_add("PVOID RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage)")
_add("PVOID RtlAddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler)")
_add("ULONG RtlRemoveVectoredExceptionHandler(PVOID Handle)")
_add("PVOID RtlAddVectoredContinueHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler)")
_add("ULONG RtlRemoveVectoredContinueHandler(PVOID Handle)")
_add("BOOLEAN RtlAddFunctionTable(PRUNTIME_FUNCTION FunctionTable, ULONG EntryCount, ULONG64 BaseAddress)")
_add("BOOLEAN RtlDeleteFunctionTable(PRUNTIME_FUNCTION FunctionTable)")
_add("PRUNTIME_FUNCTION RtlLookupFunctionEntry(ULONG64 ControlPc, PULONG64 ImageBase, "
     "PUNWIND_HISTORY_TABLE HistoryTable)")
_add("PVOID RtlVirtualUnwind(ULONG HandlerType, ULONG64 ImageBase, ULONG64 ControlPc, "
     "PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord, PVOID* HandlerData, PULONG64 EstablisherFrame, "
     "PVOID ContextPointers)")
_add("VOID RtlCaptureContext(PCONTEXT ContextRecord)")
_add("VOID RtlRestoreContext(PCONTEXT ContextRecord, PEXCEPTION_RECORD ExceptionRecord)")
_add("VOID RtlRaiseException(PEXCEPTION_RECORD ExceptionRecord)")
_add("VOID RtlRaiseStatus(NTSTATUS Status)")
_add("VOID RtlUnwind(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue)")

# =========================================================================== run-time library: synchronization, misc
_add("NTSTATUS RtlEnterCriticalSection(PRTL_CRITICAL_SECTION CriticalSection)")
_add("NTSTATUS RtlLeaveCriticalSection(PRTL_CRITICAL_SECTION CriticalSection)")
_add("NTSTATUS RtlInitializeCriticalSection(PRTL_CRITICAL_SECTION CriticalSection)")
_add("NTSTATUS RtlDeleteCriticalSection(PRTL_CRITICAL_SECTION CriticalSection)")
_add("LOGICAL RtlTryEnterCriticalSection(PRTL_CRITICAL_SECTION CriticalSection)")
_add("VOID RtlInitializeSRWLock(PRTL_SRWLOCK SRWLock)")
_add("VOID RtlAcquireSRWLockExclusive(PRTL_SRWLOCK SRWLock)")
_add("VOID RtlReleaseSRWLockExclusive(PRTL_SRWLOCK SRWLock)")
_add("VOID RtlAcquireSRWLockShared(PRTL_SRWLOCK SRWLock)")
_add("VOID RtlReleaseSRWLockShared(PRTL_SRWLOCK SRWLock)")
_add("ULONG RtlRandom(PULONG Seed)")
_add("ULONG RtlRandomEx(PULONG Seed)")
_add("ULONG RtlComputeCrc32(ULONG PartialCrc, PVOID Buffer, ULONG Length)")
_add("NTSTATUS RtlCompressBuffer(USHORT CompressionFormatAndEngine, PUCHAR UncompressedBuffer, "
     "ULONG UncompressedBufferSize, PUCHAR CompressedBuffer, ULONG CompressedBufferSize, ULONG UncompressedChunkSize, "
     "PULONG FinalCompressedSize, PVOID WorkSpace)")
_add("NTSTATUS RtlDecompressBuffer(USHORT CompressionFormat, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize, "
     "PUCHAR CompressedBuffer, ULONG CompressedBufferSize, PULONG FinalUncompressedSize)")
_add("NTSTATUS RtlDecompressBufferEx(USHORT CompressionFormat, PUCHAR UncompressedBuffer, "
     "ULONG UncompressedBufferSize, PUCHAR CompressedBuffer, ULONG CompressedBufferSize, "
     "PULONG FinalUncompressedSize, PVOID WorkSpace)")
_add("NTSTATUS RtlGetCompressionWorkSpaceSize(USHORT CompressionFormatAndEngine, "
     "PULONG CompressBufferWorkSpaceSize, PULONG CompressFragmentWorkSpaceSize)")
_add("PVOID RtlEncodePointer(PVOID Ptr)")
_add("PVOID RtlDecodePointer(PVOID Ptr)")
_add("PVOID RtlEncodeSystemPointer(PVOID Ptr)")
_add("PVOID RtlDecodeSystemPointer(PVOID Ptr)")
_add("LOGICAL RtlQueryPerformanceCounter(PLARGE_INTEGER PerformanceCounter)")
_add("LOGICAL RtlQueryPerformanceFrequency(PLARGE_INTEGER PerformanceFrequency)")
_add("BOOLEAN RtlTimeToSecondsSince1970(PLARGE_INTEGER Time, PULONG ElapsedSeconds)")
_add("VOID RtlSecondsSince1970ToTime(ULONG ElapsedSeconds, PLARGE_INTEGER Time)")
_add("NTSTATUS RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Revision)")
_add("NTSTATUS RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN DaclPresent, PACL Dacl, "
     "BOOLEAN DaclDefaulted)")
_add("ULONG RtlLengthSid(PSID Sid)")
_add("BOOLEAN RtlEqualSid(PSID Sid1, PSID Sid2)")
_add("NTSTATUS RtlConvertSidToUnicodeString(PUNICODE_STRING UnicodeString, PSID Sid, "
     "BOOLEAN AllocateDestinationString)")
_add("NTSTATUS RtlAllocateAndInitializeSid(PSID_IDENTIFIER_AUTHORITY IdentifierAuthority, UCHAR SubAuthorityCount, "
     "ULONG SubAuthority0, ULONG SubAuthority1, ULONG SubAuthority2, ULONG SubAuthority3, ULONG SubAuthority4, "
     "ULONG SubAuthority5, ULONG SubAuthority6, ULONG SubAuthority7, PSID* Sid)")
_add("PVOID RtlFreeSid(PSID Sid)")

# =========================================================================== debugger support
_add("ULONG DbgPrint(PCSTR Format, ...)")
_add("ULONG DbgPrintEx(ULONG ComponentId, ULONG Level, PCSTR Format, ...)")
_add("VOID DbgBreakPoint(VOID)")
_add("VOID DbgUserBreakPoint(VOID)")
_add("VOID DbgUiRemoteBreakin(PVOID Context)")
_add("NTSTATUS DbgUiConnectToDbg(VOID)")
_add("NTSTATUS DbgUiDebugActiveProcess(HANDLE Process)")

# =========================================================================== user-mode entry points and CSR
# The kernel enters the Ki* dispatchers with their arguments already on the stack (x86) or in the
# CONTEXT it pushed (x64); the parameter lists are the ones the 32-bit public symbols record
# (KiUserExceptionDispatcher@8, KiUserApcDispatcher@16, KiUserCallbackDispatcher@12).
_add("VOID KiUserExceptionDispatcher(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT ContextRecord)")
_add("VOID KiUserApcDispatcher(PVOID NormalRoutine, PVOID NormalContext, PVOID SystemArgument1, "
     "PVOID SystemArgument2)")
_add("VOID KiUserCallbackDispatcher(ULONG ApiNumber, PVOID InputBuffer, ULONG InputLength)")
_add("NTSTATUS KiRaiseUserExceptionDispatcher(VOID)")
_add("VOID RtlUnwindEx(PVOID TargetFrame, PVOID TargetIp, PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue, "
     "PCONTEXT ContextRecord, PUNWIND_HISTORY_TABLE HistoryTable)")
_add("NTSTATUS CsrClientCallServer(PCSR_API_MSG ApiMessage, PCSR_CAPTURE_BUFFER CaptureBuffer, "
     "CSR_API_NUMBER ApiNumber, ULONG ArgumentLength)")
_add("NTSTATUS CsrClientConnectToServer(PCWSTR ObjectDirectory, ULONG ServerDllIndex, PVOID ConnectionInformation, "
     "PULONG ConnectionInformationLength, PBOOLEAN CalledFromServer)")
_add("PCSR_CAPTURE_BUFFER CsrAllocateCaptureBuffer(ULONG CountMessagePointers, ULONG Size)")
_add("VOID CsrFreeCaptureBuffer(PCSR_CAPTURE_BUFFER CaptureBuffer)")
_add("ULONG CsrAllocateMessagePointer(PCSR_CAPTURE_BUFFER CaptureBuffer, ULONG Length, PVOID* MessagePointer)")
_add("VOID CsrCaptureMessageBuffer(PCSR_CAPTURE_BUFFER CaptureBuffer, PVOID Buffer, ULONG Length, "
     "PVOID* CapturedBuffer)")
_add("VOID CsrCaptureMessageString(PCSR_CAPTURE_BUFFER CaptureBuffer, PCSTR String, ULONG Length, "
     "ULONG MaximumLength, PSTRING CapturedString)")
_add("NTSTATUS CsrCaptureMessageMultiUnicodeStringsInPlace(PCSR_CAPTURE_BUFFER* CaptureBuffer, "
     "ULONG NumberOfStringsToCapture, PUNICODE_STRING* StringsToCapture)")
_add("PLARGE_INTEGER CsrCaptureTimeout(ULONG Milliseconds, PLARGE_INTEGER Timeout)")
_add("HANDLE CsrGetProcessId(VOID)")
_add("NTSTATUS CsrIdentifyAlertableThread(VOID)")
_add("NTSTATUS CsrSetPriorityClass(HANDLE Process, PULONG PriorityClass)")
_add("NTSTATUS CsrVerifyRegion(PVOID Buffer, ULONG Length)")

#: The hand-curated prototypes above; :data:`ntdll_api.PROTOTYPES` supplies the rest (hand-curated ones win).
CURATED: FrozenSet[str] = frozenset(_P)

#: Parameters that carry flags or an enumeration although the prototype spells them ``ULONG``.
FLAG_PARAMETERS: Mapping[str, Mapping[str, str]] = MappingProxyType({
    "NtAllocateVirtualMemory": {"AllocationType": "MEM_ALLOCATION_TYPE", "Protect": "PAGE_PROTECTION"},
    "NtAllocateVirtualMemoryEx": {"AllocationType": "MEM_ALLOCATION_TYPE", "PageProtection": "PAGE_PROTECTION"},
    "NtFreeVirtualMemory": {"FreeType": "MEM_FREE_TYPE"},
    "NtProtectVirtualMemory": {"NewProtect": "PAGE_PROTECTION"},
    "NtCreateSection": {"SectionPageProtection": "PAGE_PROTECTION",
                        "AllocationAttributes": "SECTION_ALLOCATION_ATTRIBUTES"},
    "NtCreateSectionEx": {"SectionPageProtection": "PAGE_PROTECTION",
                          "AllocationAttributes": "SECTION_ALLOCATION_ATTRIBUTES"},
    "NtMapViewOfSection": {"AllocationType": "MEM_ALLOCATION_TYPE", "Win32Protect": "PAGE_PROTECTION"},
    "NtMapViewOfSectionEx": {"AllocationType": "MEM_ALLOCATION_TYPE", "PageProtection": "PAGE_PROTECTION"},
    "NtCreateFile": {"FileAttributes": "FILE_ATTRIBUTES", "ShareAccess": "FILE_SHARE_MODE",
                     "CreateDisposition": "FILE_CREATE_DISPOSITION", "CreateOptions": "FILE_CREATE_OPTIONS"},
    "NtOpenFile": {"ShareAccess": "FILE_SHARE_MODE", "OpenOptions": "FILE_CREATE_OPTIONS"},
    "NtCreateNamedPipeFile": {"ShareAccess": "FILE_SHARE_MODE", "CreateDisposition": "FILE_CREATE_DISPOSITION",
                              "CreateOptions": "FILE_CREATE_OPTIONS"},
    "NtCreateMailslotFile": {"CreateOptions": "FILE_CREATE_OPTIONS"},
    "NtCreateThreadEx": {"CreateFlags": "THREAD_CREATE_FLAGS"},
    "NtCreateUserProcess": {"ProcessFlags": "PROCESS_CREATE_FLAGS", "ThreadFlags": "THREAD_CREATE_FLAGS"},
    "NtCreateProcessEx": {"Flags": "PROCESS_CREATE_FLAGS"},
})


def _prototype_name(text: str) -> str:
    return text.split("(", 1)[0].split()[-1].lstrip("*")


def _with_flag_types(name: str, text: str) -> str:
    for param, enum_name in FLAG_PARAMETERS.get(name, {}).items():
        text, count = re.subn(rf"\bULONG {param}\b", f"{enum_name} {param}", text)
        if count != 1:
            raise AssertionError(f"{name}: no ULONG parameter {param!r} to retype")  # pragma: no cover
    return text


for _text in _api.PROTOTYPES:
    _P.setdefault(_prototype_name(_text), _text)
PROTOTYPES: Mapping[str, str] = MappingProxyType({n: _with_flag_types(n, t) for n, t in sorted(_P.items())})
del _P, _text

#: Functions that never return to their caller, in every bitness.
NORETURN: FrozenSet[str] = frozenset({
    "RtlExitUserThread", "RtlExitUserProcess", "RtlRaiseStatus", "DbgUiRemoteBreakin", "RtlRestoreContext",
    "KiUserExceptionDispatcher", "KiUserApcDispatcher", "KiUserCallbackDispatcher", "RtlUserThreadStart",
} | (_api.NORETURN & set(PROTOTYPES)))
#: Functions that never return only in one bitness: on x64 RtlUnwind ends in RtlRestoreContext.
NORETURN_BY_BITNESS: Mapping[int, FrozenSet[str]] = MappingProxyType({
    32: frozenset(), 64: frozenset({"RtlUnwind", "RtlUnwindEx"})})

#: Non-variadic exports that are ``__cdecl`` on x86 (the 32-bit ntdll returns with a plain ``ret``).
CDECL: FrozenSet[str] = frozenset({"RtlSetProcessIsCritical", "RtlSetThreadIsCritical", "RtlRestoreContext"}
                                  | (_api.CDECL & set(PROTOTYPES)))
#: Exports that are ``__fastcall`` on x86.
FASTCALL: FrozenSet[str] = frozenset(_api.FASTCALL & set(PROTOTYPES))

#: Exports that exist only in the 32-bit or only in the 64-bit ntdll.dll of Windows 11 24H2.
ARCH_ONLY: Mapping[str, int] = MappingProxyType(dict(sorted(
    [(n, 64) for n in _api.X64_ONLY if n in PROTOTYPES] + [(n, 32) for n in _api.X86_ONLY if n in PROTOTYPES])))

ALIAS_MAP: Mapping[str, str] = MappingProxyType({
    "Zw" + name[2:]: name for name in PROTOTYPES if name.startswith("Nt") and name not in _api.NO_ZW_ALIAS})


# =========================================================================== support types


@dataclass(frozen=True)
class SupportType:
    """A fallback definition; ``{BITS}`` in ``text`` and ``headers`` becomes 32 or 64."""

    name: str
    text: str
    deps: Tuple[str, ...] = ()
    headers: Tuple[str, ...] = ()


_S: Dict[str, SupportType] = {}


def _typedef(name: str, text: str, deps: Tuple[str, ...] = (), headers: Tuple[str, ...] = ()) -> None:
    _S[name] = SupportType(name, text, deps, headers)


for _name, _base in (("VOID", "void"), ("BOOLEAN", "uint8_t"), ("UCHAR", "uint8_t"), ("CHAR", "char"),
                     ("USHORT", "uint16_t"), ("WCHAR", "wchar16"), ("LONG", "int32_t"), ("ULONG", "uint32_t"),
                     ("ULONG64", "uint64_t"), ("ULONGLONG", "uint64_t"), ("SIZE_T", "size_t"),
                     ("ULONG_PTR", "size_t")):
    _typedef(_name, f"typedef {_base} {_name};")
for _name, _target in (("PBOOLEAN", "BOOLEAN"), ("PUCHAR", "UCHAR"), ("PCHAR", "CHAR"), ("PSTR", "CHAR"),
                       ("PUSHORT", "USHORT"), ("PWCH", "WCHAR"), ("PWSTR", "WCHAR"), ("PLONG", "LONG"),
                       ("PULONG", "ULONG"), ("PULONG64", "ULONG64"), ("PULONG_PTR", "ULONG_PTR"),
                       ("PSIZE_T", "SIZE_T"), ("PHANDLE", "HANDLE"), ("PNTSTATUS", "NTSTATUS"),
                       ("PACCESS_MASK", "ACCESS_MASK"), ("PLCID", "LCID")):
    _typedef(_name, f"typedef {_target}* {_name};", (_target,))
for _name, _target in (("PCSTR", "CHAR"), ("PCWCH", "WCHAR"), ("PCWSTR", "WCHAR")):
    _typedef(_name, f"typedef const {_target}* {_name};", (_target,))
_typedef("PVOID", "typedef void* PVOID;")
_typedef("HANDLE", "typedef void* HANDLE;")
_typedef("NTSTATUS", "typedef LONG NTSTATUS;", ("LONG",))
_typedef("LOGICAL", "typedef ULONG LOGICAL;", ("ULONG",))
_typedef("ACCESS_MASK", "typedef ULONG ACCESS_MASK;", ("ULONG",))
_typedef("LCID", "typedef ULONG LCID;", ("ULONG",))
_typedef("SECURITY_INFORMATION", "typedef ULONG SECURITY_INFORMATION;", ("ULONG",))
#: Flag and enumeration parameter types (FLAG_PARAMETERS): the bundled enumerations.
for _name in sorted({e for params in FLAG_PARAMETERS.values() for e in params.values()}):
    _typedef(_name, "", headers=(_name,))
#: Types backed by the bundled header structures.
_typedef("LARGE_INTEGER", "", headers=("LARGE_INTEGER",))  # the header union is named LARGE_INTEGER itself
_typedef("ULARGE_INTEGER", "", headers=("ULARGE_INTEGER",))
_typedef("UNICODE_STRING", "typedef struct UNICODE_STRING{BITS} UNICODE_STRING;", headers=("UNICODE_STRING{BITS}",))
_typedef("STRING", "typedef struct STRING{BITS} STRING;", headers=("STRING{BITS}",))
_typedef("ANSI_STRING", "typedef struct STRING{BITS} ANSI_STRING;", headers=("STRING{BITS}",))
_typedef("CLIENT_ID", "typedef struct CLIENT_ID{BITS} CLIENT_ID;", headers=("CLIENT_ID{BITS}",))
for _name, _target in (("PLARGE_INTEGER", "LARGE_INTEGER"), ("PULARGE_INTEGER", "ULARGE_INTEGER"),
                       ("PUNICODE_STRING", "UNICODE_STRING"), ("PSTRING", "STRING"),
                       ("PANSI_STRING", "ANSI_STRING"), ("PCLIENT_ID", "CLIENT_ID"),
                       ("POBJECT_ATTRIBUTES", "OBJECT_ATTRIBUTES"), ("PIO_STATUS_BLOCK", "IO_STATUS_BLOCK")):
    _typedef(_name, f"typedef {_target}* {_name};", (_target,))
for _name, _target in (("PCUNICODE_STRING", "UNICODE_STRING"), ("PCANSI_STRING", "ANSI_STRING")):
    _typedef(_name, f"typedef const {_target}* {_name};", (_target,))
for _name, _target in (("PPEB", "PEB{BITS}"), ("PTEB", "TEB{BITS}"),
                       ("PRTL_USER_PROCESS_PARAMETERS", "RTL_USER_PROCESS_PARAMETERS{BITS}"),
                       ("PLDR_DATA_TABLE_ENTRY", "LDR_DATA_TABLE_ENTRY{BITS}"),
                       ("PIMAGE_NT_HEADERS", "IMAGE_NT_HEADERS{BITS}"), ("PIMAGE_SECTION_HEADER", "IMAGE_SECTION_HEADER")):
    _typedef(_name, f"typedef struct {_target}* {_name};", headers=(_target,))
_typedef("OBJECT_ATTRIBUTES", """struct OBJECT_ATTRIBUTES
{
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    enum OBJECT_ATTRIBUTE_FLAGS Attributes;
    PSECURITY_DESCRIPTOR SecurityDescriptor;
    PSECURITY_QUALITY_OF_SERVICE SecurityQualityOfService;
};""", ("ULONG", "HANDLE", "PUNICODE_STRING", "PSECURITY_DESCRIPTOR", "PSECURITY_QUALITY_OF_SERVICE"),
         ("OBJECT_ATTRIBUTE_FLAGS",))
_typedef("POBJECT_ATTRIBUTES", "typedef OBJECT_ATTRIBUTES* POBJECT_ATTRIBUTES;", ("OBJECT_ATTRIBUTES",))
_typedef("PCOBJECT_ATTRIBUTES", "typedef const OBJECT_ATTRIBUTES* PCOBJECT_ATTRIBUTES;", ("OBJECT_ATTRIBUTES",))
_typedef("IO_STATUS_BLOCK", """struct IO_STATUS_BLOCK
{
    union
    {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};""", ("NTSTATUS", "PVOID", "ULONG_PTR"))

#: Everything else the phnt-derived prototypes use (hand-written definitions above win).
for _name, _text, _deps, _headers in _api.SUPPORT:
    _S.setdefault(_name, SupportType(_name, _text, _deps, _headers))
SUPPORT_TYPES: Mapping[str, SupportType] = MappingProxyType(dict(sorted(_S.items())))
del _S, _typedef, _name, _base, _target, _text, _deps, _headers

# =========================================================================== queries

_PREFIXES = ("__imp_", "_imp_", "j_")
#: An identifier, optionally still carrying an x86 ``@N`` suffix (removed by the next layer).
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:@[0-9]{1,3})?")
#: Decoration layers resolve() strips at most (``j_j___imp__Name@4`` needs three).
MAX_DECORATION_LAYERS = 4


def canonical_names() -> Tuple[str, ...]:
    """Every name :func:`resolve` accepts without decoration: prototypes and aliases, sorted."""
    return tuple(sorted(set(PROTOTYPES) | set(ALIAS_MAP)))


def resolve(name: str) -> Optional[str]:
    """``PROTOTYPES`` key for an export name, a ``Zw*`` alias or a decorated symbol, else ``None``.

    Accepted decorations: ``__imp_`` / ``__imp__`` / ``j_`` prefixes (also
    nested, up to ``MAX_DECORATION_LAYERS``), the ``_Name@N`` x86
    ``__stdcall`` form and a module prefix (``ntdll!Name``).
    """
    if not isinstance(name, str) or not name or len(name) > 256:
        return None
    current = name
    for _ in range(MAX_DECORATION_LAYERS + 1):
        if current in PROTOTYPES:
            return current
        if current in ALIAS_MAP:
            return ALIAS_MAP[current]
        stripped = normalize_symbol(current)
        if stripped is None or stripped == current:
            return None
        current = stripped
    return None


def normalize_symbol(name: str) -> Optional[str]:
    """Strip one layer of decoration from a symbol name; ``None`` if no identifier remains.

    A layer is a module qualifier plus either one import/thunk prefix
    (``__imp_``, ``_imp_``, ``j_``) or the x86 ``__stdcall`` decoration
    (leading ``_``, trailing ``@N``).
    """
    if not isinstance(name, str) or not name or len(name) > 256:
        return None
    base = name.rsplit("!", 1)[-1]
    for prefix in _PREFIXES:
        if base.startswith(prefix):
            base = base[len(prefix):]
            break
    else:
        if base.startswith("_"):
            base = base[1:]
        at = base.rfind("@")
        if at > 0 and base[at + 1:].isdigit() and len(base) - at - 1 <= 3:
            base = base[:at]
    return base if _IDENTIFIER.fullmatch(base) else None


def parse(name: str) -> FunctionDecl:
    """Parsed prototype of a ``PROTOTYPES`` key (``KeyError`` for unknown names)."""
    return parse_prototype(PROTOTYPES[name])


def render_prototype(name: str, bitness: int, *, function_name: Optional[str] = None) -> str:
    """Prototype text ready for Binary Ninja's ``parse_type_string`` in a view of ``bitness``.

    32-bit prototypes carry ``__stdcall`` (``__cdecl`` when variadic); functions
    that never return carry ``__noreturn``.  ``name`` may be an alias.
    """
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    decl = parse(canonical)
    calling = convention(canonical, bitness)
    if function_name is not None:
        decl = FunctionDecl(function_name, decl.returns, decl.params, decl.variadic, decl.convention)
    text = render_function(decl, convention=calling)
    if is_noreturn(canonical, bitness):
        text += " __noreturn"
    return text


def is_noreturn(name: str, bitness: int) -> bool:
    """True when the function never returns to its caller in code of ``bitness``."""
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    return canonical in NORETURN or canonical in NORETURN_BY_BITNESS[bitness]


def exported_in(name: str, bitness: int) -> bool:
    """False for an export that only the other bitness's ntdll.dll has (``ARCH_ONLY``)."""
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    return ARCH_ONLY.get(canonical, bitness) == bitness


def convention(name: str, bitness: int) -> Optional[str]:
    """``"__stdcall"``, ``"__cdecl"`` or ``"__fastcall"`` for 32-bit code; ``None`` for 64-bit (one convention)."""
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    if bitness == 64:
        return None
    if bitness != 32:
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    if canonical in FASTCALL:
        return "__fastcall"
    if canonical in CDECL or parse(canonical).variadic:
        return "__cdecl"
    return "__stdcall"


def type_names(decl: FunctionDecl) -> Tuple[str, ...]:
    """Non-builtin type names a prototype uses, in order of first use."""
    names: List[str] = []
    for ref in (decl.returns,) + tuple(p.type for p in decl.params):
        if ref.name not in BUILTIN_TYPES and ref.name not in names:
            names.append(ref.name)
    return tuple(names)


def support_closure(names: Iterable[str]) -> Tuple[str, ...]:
    """``names`` and their support dependencies, dependencies first (unknown names raise KeyError)."""
    order: List[str] = []
    state: Dict[str, int] = {}

    def visit(name: str, depth: int) -> None:
        if depth > 32:
            raise ParseError(f"support type {name!r} nests deeper than 32 levels")
        if state.get(name) == 2:
            return
        if state.get(name) == 1:
            raise ParseError(f"support type cycle through {name!r}")
        if name not in SUPPORT_TYPES:
            raise KeyError(f"no support type named {name!r}")
        state[name] = 1
        for dep in SUPPORT_TYPES[name].deps:
            visit(dep, depth + 1)
        state[name] = 2
        order.append(name)

    for name in names:
        visit(name, 0)
    return tuple(order)


def header_types_for(names: Iterable[str], bitness: int) -> Tuple[str, ...]:
    """Bundled header types (see :mod:`headers`) that the support types ``names`` refer to."""
    result: List[str] = []
    for name in names:
        for template in SUPPORT_TYPES[name].headers:
            header = template.replace("{BITS}", str(bitness))
            if header not in result:
                result.append(header)
    return tuple(result)


def support_header(names: Iterable[str], bitness: int) -> str:
    """Definitions of the support types ``names`` (already in dependency order) for ``bitness``."""
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    texts = (support_text(n, bitness) for n in names)
    return "\n".join(t for t in texts if t) + "\n"


def support_text(name: str, bitness: int) -> str:
    """The definition of one support type for ``bitness`` (empty for types the bundled headers define)."""
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    return (SUPPORT_TYPES[name].text.replace("{BITS}", str(bitness))
            .replace("{STDCALL}", "__stdcall" if bitness == 32 else "")
            .replace("{FASTCALL}", "__fastcall" if bitness == 32 else ""))


_TABLES: Dict[int, TypeTable] = {}


def support_table(bitness: int) -> TypeTable:
    """Layout table of every support type and the bundled structures they use (built once per bitness)."""
    from .headers import bundle  # local import: headers is only needed for layout queries

    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    if bitness not in _TABLES:
        support = support_closure(SUPPORT_TYPES)
        text = bundle(header_types_for(support, bitness)) + support_header(support, bitness)
        _TABLES[bitness] = TypeTable(parse_declarations(text))
    return _TABLES[bitness]


def _argument_sizes(table: TypeTable, decl: FunctionDecl) -> List[int]:
    sizes = [(table.sizeof(param.type, 32) + 3) // 4 * 4 for param in decl.params]
    returns = decl.returns
    if not returns.pointers and returns.name not in BUILTIN_TYPES and returns.name not in ("VOID", "void"):
        size = table.sizeof(returns, 32)
        if size not in (1, 2, 4, 8):  # returned through a hidden pointer the caller passes first
            sizes.insert(0, 4)
    return sizes


def argument_bytes(name: str) -> Optional[int]:
    """Bytes of all arguments of the 32-bit function, registers included (``None`` when variadic).

    This is the ``N`` of the decorated ``_Name@N`` / ``@Name@N`` symbol.
    """
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    decl = parse(canonical)
    if decl.variadic:
        return None
    return sum(_argument_sizes(support_table(32), decl))


def stack_bytes(name: str) -> Optional[int]:
    """Bytes of stack arguments of the 32-bit function (``None`` when variadic).

    A ``__stdcall`` or ``__fastcall`` function pops them with ``ret N``; for
    the ``__cdecl`` ones the caller does.  ``__fastcall`` passes the first two
    arguments of up to 4 bytes in ECX and EDX.
    """
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    decl = parse(canonical)
    if decl.variadic:
        return None
    sizes = _argument_sizes(support_table(32), decl)
    if canonical in FASTCALL:
        registers = 0
        stack = []
        for size in sizes:
            if registers < 2 and size == 4:
                registers += 1
            else:
                stack.append(size)
        sizes = stack
    return sum(sizes)


def expected_return_pop(name: str) -> Optional[int]:
    """The ``N`` of the x86 ``ret N`` that ends the function: ``stack_bytes`` for callee-cleanup
    conventions, 0 for ``__cdecl``; ``None`` when unknown (variadic)."""
    canonical = resolve(name)
    if canonical is None:
        raise KeyError(f"no prototype for {name!r}")
    if convention(canonical, 32) == "__cdecl":
        return 0
    return stack_bytes(canonical)
