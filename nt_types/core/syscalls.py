"""Direct system-call stubs: recognize them in x86/x64 code and name their service numbers.

Malware and some protectors call the kernel directly instead of through ntdll
(``mov r10, rcx; mov eax, N; syscall`` on x64, ``mov eax, N; ... int 2Eh`` or
``sysenter`` or the WoW64 transition on x86).  :func:`find_syscall_stub`
recognizes such a stub at the start of some code and returns its service
number.  Service numbers change with every Windows build;
:data:`SERVICE_NAMES_24H2` maps the numbers of Windows 11 24H2
(10.0.26100.9818, read from the ``mov eax, N`` of each ``Nt*`` export of the
x64 ntdll.dll; the WoW64 stubs use the same numbers in their low 16 bits).
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Optional

from .detector import arch_bitness
from .reader import BytesLike

__all__ = ["SERVICE_NAMES_24H2", "SyscallStub", "TABLES", "WIN32K_FIRST", "WIN32K_LAST", "find_syscall_stub",
           "is_win32k_service", "service_name"]

#: Service numbers 0x1000-0x1FFF index the second (win32k, "shadow") service table: the ``NtUser*`` and
#: ``NtGdi*`` services of win32u.dll, which the ntdll tables here do not name.
WIN32K_FIRST = 0x1000
WIN32K_LAST = 0x1FFF

#: How far after ``mov eax, N`` the system-call instruction may be.
_WINDOW = 24


@dataclass(frozen=True)
class SyscallStub:
    """``number`` is the service number (WoW64 stubs: the low 16 bits), ``gate`` how the kernel is entered."""

    number: int
    gate: str
    raw: int


SERVICE_NAMES_24H2: Mapping[int, str] = MappingProxyType({
    0x000: "NtAccessCheck", 0x001: "NtWorkerFactoryWorkerReady", 0x002: "NtAcceptConnectPort",
    0x003: "NtMapUserPhysicalPagesScatter", 0x004: "NtWaitForSingleObject", 0x005: "NtCallbackReturn",
    0x006: "NtReadFile", 0x007: "NtDeviceIoControlFile", 0x008: "NtWriteFile", 0x009: "NtRemoveIoCompletion",
    0x00a: "NtReleaseSemaphore", 0x00b: "NtReplyWaitReceivePort", 0x00c: "NtReplyPort",
    0x00d: "NtSetInformationThread", 0x00e: "NtSetEvent", 0x00f: "NtClose", 0x010: "NtQueryObject",
    0x011: "NtQueryInformationFile", 0x012: "NtOpenKey", 0x013: "NtEnumerateValueKey", 0x014: "NtFindAtom",
    0x015: "NtQueryDefaultLocale", 0x016: "NtQueryKey", 0x017: "NtQueryValueKey", 0x018: "NtAllocateVirtualMemory",
    0x019: "NtQueryInformationProcess", 0x01a: "NtWaitForMultipleObjects32", 0x01b: "NtWriteFileGather",
    0x01c: "NtSetInformationProcess", 0x01d: "NtCreateKey", 0x01e: "NtFreeVirtualMemory",
    0x01f: "NtImpersonateClientOfPort", 0x020: "NtReleaseMutant", 0x021: "NtQueryInformationToken",
    0x022: "NtRequestWaitReplyPort", 0x023: "NtQueryVirtualMemory", 0x024: "NtOpenThreadToken",
    0x025: "NtQueryInformationThread", 0x026: "NtOpenProcess", 0x027: "NtSetInformationFile",
    0x028: "NtMapViewOfSection", 0x029: "NtAccessCheckAndAuditAlarm", 0x02a: "NtUnmapViewOfSection",
    0x02b: "NtReplyWaitReceivePortEx", 0x02c: "NtTerminateProcess", 0x02d: "NtSetEventBoostPriority",
    0x02e: "NtReadFileScatter", 0x02f: "NtOpenThreadTokenEx", 0x030: "NtOpenProcessTokenEx",
    0x031: "NtQueryPerformanceCounter", 0x032: "NtEnumerateKey", 0x033: "NtOpenFile", 0x034: "NtDelayExecution",
    0x035: "NtQueryDirectoryFile", 0x036: "NtQuerySystemInformation", 0x037: "NtOpenSection",
    0x038: "NtQueryTimer", 0x039: "NtFsControlFile", 0x03a: "NtWriteVirtualMemory",
    0x03b: "NtCloseObjectAuditAlarm", 0x03c: "NtDuplicateObject", 0x03d: "NtQueryAttributesFile",
    0x03e: "NtClearEvent", 0x03f: "NtReadVirtualMemory", 0x040: "NtOpenEvent", 0x041: "NtAdjustPrivilegesToken",
    0x042: "NtDuplicateToken", 0x043: "NtContinue", 0x044: "NtQueryDefaultUILanguage", 0x045: "NtQueueApcThread",
    0x046: "NtYieldExecution", 0x047: "NtAddAtom", 0x048: "NtCreateEvent", 0x049: "NtQueryVolumeInformationFile",
    0x04a: "NtCreateSection", 0x04b: "NtFlushBuffersFile", 0x04c: "NtApphelpCacheControl",
    0x04d: "NtCreateProcessEx", 0x04e: "NtCreateThread", 0x04f: "NtIsProcessInJob",
    0x050: "NtProtectVirtualMemory", 0x051: "NtQuerySection", 0x052: "NtResumeThread", 0x053: "NtTerminateThread",
    0x054: "NtReadRequestData", 0x055: "NtCreateFile", 0x056: "NtQueryEvent", 0x057: "NtWriteRequestData",
    0x058: "NtOpenDirectoryObject", 0x059: "NtAccessCheckByTypeAndAuditAlarm", 0x05b: "NtWaitForMultipleObjects",
    0x05c: "NtSetInformationObject", 0x05d: "NtCancelIoFile", 0x05e: "NtTraceEvent", 0x05f: "NtPowerInformation",
    0x060: "NtSetValueKey", 0x061: "NtCancelTimer", 0x062: "NtSetTimer", 0x063: "NtAccessCheckByType",
    0x064: "NtAccessCheckByTypeResultList", 0x065: "NtAccessCheckByTypeResultListAndAuditAlarm",
    0x066: "NtAccessCheckByTypeResultListAndAuditAlarmByHandle", 0x067: "NtAcquireCrossVmMutant",
    0x068: "NtAcquireProcessActivityReference", 0x069: "NtAddAtomEx", 0x06a: "NtAddBootEntry",
    0x06b: "NtAddDriverEntry", 0x06c: "NtAdjustGroupsToken", 0x06d: "NtAdjustTokenClaimsAndDeviceGroups",
    0x06e: "NtAlertMultipleThreadByThreadId", 0x06f: "NtAlertResumeThread", 0x070: "NtAlertThread",
    0x071: "NtAlertThreadByThreadId", 0x072: "NtAlertThreadByThreadIdEx", 0x073: "NtAllocateLocallyUniqueId",
    0x074: "NtAllocateReserveObject", 0x075: "NtAllocateUserPhysicalPages", 0x076: "NtAllocateUserPhysicalPagesEx",
    0x077: "NtAllocateUuids", 0x078: "NtAllocateVirtualMemoryEx", 0x079: "NtAlpcAcceptConnectPort",
    0x07a: "NtAlpcCancelMessage", 0x07b: "NtAlpcConnectPort", 0x07c: "NtAlpcConnectPortEx",
    0x07d: "NtAlpcCreatePort", 0x07e: "NtAlpcCreatePortSection", 0x07f: "NtAlpcCreateResourceReserve",
    0x080: "NtAlpcCreateSectionView", 0x081: "NtAlpcCreateSecurityContext", 0x082: "NtAlpcDeletePortSection",
    0x083: "NtAlpcDeleteResourceReserve", 0x084: "NtAlpcDeleteSectionView", 0x085: "NtAlpcDeleteSecurityContext",
    0x086: "NtAlpcDisconnectPort", 0x087: "NtAlpcImpersonateClientContainerOfPort",
    0x088: "NtAlpcImpersonateClientOfPort", 0x089: "NtAlpcOpenSenderProcess", 0x08a: "NtAlpcOpenSenderThread",
    0x08b: "NtAlpcQueryInformation", 0x08c: "NtAlpcQueryInformationMessage", 0x08d: "NtAlpcRevokeSecurityContext",
    0x08e: "NtAlpcSendWaitReceivePort", 0x08f: "NtAlpcSetInformation", 0x090: "NtAreMappedFilesTheSame",
    0x091: "NtAssignProcessToJobObject", 0x092: "NtAssociateWaitCompletionPacket", 0x093: "NtCallEnclave",
    0x094: "NtCancelIoFileEx", 0x095: "NtCancelSynchronousIoFile", 0x096: "NtCancelTimer2",
    0x097: "NtCancelWaitCompletionPacket", 0x098: "NtChangeProcessState", 0x099: "NtChangeThreadState",
    0x09a: "NtCommitComplete", 0x09b: "NtCommitEnlistment", 0x09c: "NtCommitRegistryTransaction",
    0x09d: "NtCommitTransaction", 0x09e: "NtCompactKeys", 0x09f: "NtCompareObjects",
    0x0a0: "NtCompareSigningLevels", 0x0a1: "NtCompareTokens", 0x0a2: "NtCompleteConnectPort",
    0x0a3: "NtCompressKey", 0x0a4: "NtConnectPort", 0x0a5: "NtContinueEx",
    0x0a6: "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter", 0x0a7: "NtCopyFileChunk",
    0x0a8: "NtCreateCpuPartition", 0x0a9: "NtCreateCrossVmEvent", 0x0aa: "NtCreateCrossVmMutant",
    0x0ab: "NtCreateDebugObject", 0x0ac: "NtCreateDirectoryObject", 0x0ad: "NtCreateDirectoryObjectEx",
    0x0ae: "NtCreateEnclave", 0x0af: "NtCreateEnlistment", 0x0b0: "NtCreateEventPair", 0x0b1: "NtCreateIRTimer",
    0x0b2: "NtCreateIoCompletion", 0x0b3: "NtCreateIoRing", 0x0b4: "NtCreateJobObject", 0x0b5: "NtCreateJobSet",
    0x0b6: "NtCreateKeyTransacted", 0x0b7: "NtCreateKeyedEvent", 0x0b8: "NtCreateLowBoxToken",
    0x0b9: "NtCreateMailslotFile", 0x0ba: "NtCreateMutant", 0x0bb: "NtCreateNamedPipeFile",
    0x0bc: "NtCreatePagingFile", 0x0bd: "NtCreatePartition", 0x0be: "NtCreatePort",
    0x0bf: "NtCreatePrivateNamespace", 0x0c0: "NtCreateProcess", 0x0c1: "NtCreateProcessStateChange",
    0x0c2: "NtCreateProfile", 0x0c3: "NtCreateProfileEx", 0x0c4: "NtCreateRegistryTransaction",
    0x0c5: "NtCreateResourceManager", 0x0c6: "NtCreateSectionEx", 0x0c7: "NtCreateSemaphore",
    0x0c8: "NtCreateSymbolicLinkObject", 0x0c9: "NtCreateThreadEx", 0x0ca: "NtCreateThreadStateChange",
    0x0cb: "NtCreateTimer", 0x0cc: "NtCreateTimer2", 0x0cd: "NtCreateToken", 0x0ce: "NtCreateTokenEx",
    0x0cf: "NtCreateTransaction", 0x0d0: "NtCreateTransactionManager", 0x0d1: "NtCreateUserProcess",
    0x0d2: "NtCreateWaitCompletionPacket", 0x0d3: "NtCreateWaitablePort", 0x0d4: "NtCreateWnfStateName",
    0x0d5: "NtCreateWorkerFactory", 0x0d6: "NtDebugActiveProcess", 0x0d7: "NtDebugContinue", 0x0d8: "NtDeleteAtom",
    0x0d9: "NtDeleteBootEntry", 0x0da: "NtDeleteDriverEntry", 0x0db: "NtDeleteFile", 0x0dc: "NtDeleteKey",
    0x0dd: "NtDeleteObjectAuditAlarm", 0x0de: "NtDeletePrivateNamespace", 0x0df: "NtDeleteValueKey",
    0x0e0: "NtDeleteWnfStateData", 0x0e1: "NtDeleteWnfStateName", 0x0e2: "NtDirectGraphicsCall",
    0x0e3: "NtDisableLastKnownGood", 0x0e4: "NtDisplayString", 0x0e5: "NtDrawText", 0x0e6: "NtEnableLastKnownGood",
    0x0e7: "NtEnumerateBootEntries", 0x0e8: "NtEnumerateDriverEntries",
    0x0e9: "NtEnumerateSystemEnvironmentValuesEx", 0x0ea: "NtEnumerateTransactionObject", 0x0eb: "NtExtendSection",
    0x0ec: "NtFilterBootOption", 0x0ed: "NtFilterToken", 0x0ee: "NtFilterTokenEx", 0x0ef: "NtFlushBuffersFileEx",
    0x0f0: "NtFlushInstallUILanguage", 0x0f1: "NtFlushInstructionCache", 0x0f2: "NtFlushKey",
    0x0f3: "NtFlushProcessWriteBuffers", 0x0f4: "NtFlushVirtualMemory", 0x0f5: "NtFlushWriteBuffer",
    0x0f6: "NtFreeUserPhysicalPages", 0x0f7: "NtFreezeRegistry", 0x0f8: "NtFreezeTransactions",
    0x0f9: "NtGetCachedSigningLevel", 0x0fa: "NtGetCompleteWnfStateSubscription", 0x0fb: "NtGetContextThread",
    0x0fc: "NtGetCurrentProcessorNumber", 0x0fd: "NtGetCurrentProcessorNumberEx", 0x0fe: "NtGetDevicePowerState",
    0x0ff: "NtGetMUIRegistryInfo", 0x100: "NtGetNextProcess", 0x101: "NtGetNextThread",
    0x102: "NtGetNlsSectionPtr", 0x103: "NtGetNotificationResourceManager", 0x104: "NtGetWriteWatch",
    0x105: "NtImpersonateAnonymousToken", 0x106: "NtImpersonateThread", 0x107: "NtInitializeEnclave",
    0x108: "NtInitializeNlsFiles", 0x109: "NtInitializeRegistry", 0x10a: "NtInitiatePowerAction",
    0x10b: "NtIsSystemResumeAutomatic", 0x10c: "NtIsUILanguageComitted", 0x10d: "NtListenPort",
    0x10e: "NtLoadDriver", 0x10f: "NtLoadEnclaveData", 0x110: "NtLoadKey", 0x111: "NtLoadKey2",
    0x112: "NtLoadKey3", 0x113: "NtLoadKeyEx", 0x114: "NtLockFile", 0x115: "NtLockProductActivationKeys",
    0x116: "NtLockRegistryKey", 0x117: "NtLockVirtualMemory", 0x118: "NtMakePermanentObject",
    0x119: "NtMakeTemporaryObject", 0x11a: "NtManageHotPatch", 0x11b: "NtManagePartition",
    0x11c: "NtManageWobTicket", 0x11d: "NtMapCMFModule", 0x11e: "NtMapUserPhysicalPages",
    0x11f: "NtMapViewOfSectionEx", 0x120: "NtModifyBootEntry", 0x121: "NtModifyDriverEntry",
    0x122: "NtNotifyChangeDirectoryFile", 0x123: "NtNotifyChangeDirectoryFileEx", 0x124: "NtNotifyChangeKey",
    0x125: "NtNotifyChangeMultipleKeys", 0x126: "NtNotifyChangeSession", 0x127: "NtOpenCpuPartition",
    0x128: "NtOpenEnlistment", 0x129: "NtOpenEventPair", 0x12a: "NtOpenIoCompletion", 0x12b: "NtOpenJobObject",
    0x12c: "NtOpenKeyEx", 0x12d: "NtOpenKeyTransacted", 0x12e: "NtOpenKeyTransactedEx", 0x12f: "NtOpenKeyedEvent",
    0x130: "NtOpenMutant", 0x131: "NtOpenObjectAuditAlarm", 0x132: "NtOpenPartition",
    0x133: "NtOpenPrivateNamespace", 0x134: "NtOpenProcessToken", 0x135: "NtOpenRegistryTransaction",
    0x136: "NtOpenResourceManager", 0x137: "NtOpenSemaphore", 0x138: "NtOpenSession",
    0x139: "NtOpenSymbolicLinkObject", 0x13a: "NtOpenThread", 0x13b: "NtOpenTimer", 0x13c: "NtOpenTransaction",
    0x13d: "NtOpenTransactionManager", 0x13e: "NtPlugPlayControl", 0x13f: "NtPrePrepareComplete",
    0x140: "NtPrePrepareEnlistment", 0x141: "NtPrepareComplete", 0x142: "NtPrepareEnlistment",
    0x143: "NtPrivilegeCheck", 0x144: "NtPrivilegeObjectAuditAlarm", 0x145: "NtPrivilegedServiceAuditAlarm",
    0x146: "NtPropagationComplete", 0x147: "NtPropagationFailed", 0x148: "NtPssCaptureVaSpaceBulk",
    0x149: "NtPulseEvent", 0x14a: "NtQueryAuxiliaryCounterFrequency", 0x14b: "NtQueryBootEntryOrder",
    0x14c: "NtQueryBootOptions", 0x14d: "NtQueryDebugFilterState", 0x14e: "NtQueryDirectoryFileEx",
    0x14f: "NtQueryDirectoryObject", 0x150: "NtQueryDriverEntryOrder", 0x151: "NtQueryEaFile",
    0x152: "NtQueryFullAttributesFile", 0x153: "NtQueryInformationAtom", 0x154: "NtQueryInformationByName",
    0x155: "NtQueryInformationCpuPartition", 0x156: "NtQueryInformationEnlistment",
    0x157: "NtQueryInformationJobObject", 0x158: "NtQueryInformationPort",
    0x159: "NtQueryInformationResourceManager", 0x15a: "NtQueryInformationTransaction",
    0x15b: "NtQueryInformationTransactionManager", 0x15c: "NtQueryInformationWorkerFactory",
    0x15d: "NtQueryInstallUILanguage", 0x15e: "NtQueryIntervalProfile", 0x15f: "NtQueryIoCompletion",
    0x160: "NtQueryIoRingCapabilities", 0x161: "NtQueryLicenseValue", 0x162: "NtQueryMultipleValueKey",
    0x163: "NtQueryMutant", 0x164: "NtQueryOpenSubKeys", 0x165: "NtQueryOpenSubKeysEx",
    0x166: "NtQueryPortInformationProcess", 0x167: "NtQueryQuotaInformationFile",
    0x168: "NtQuerySecurityAttributesToken", 0x169: "NtQuerySecurityObject", 0x16a: "NtQuerySecurityPolicy",
    0x16b: "NtQuerySemaphore", 0x16c: "NtQuerySymbolicLinkObject", 0x16d: "NtQuerySystemEnvironmentValue",
    0x16e: "NtQuerySystemEnvironmentValueEx", 0x16f: "NtQuerySystemInformationEx", 0x170: "NtQueryTimerResolution",
    0x171: "NtQueryWnfStateData", 0x172: "NtQueryWnfStateNameInformation", 0x173: "NtQueueApcThreadEx",
    0x174: "NtQueueApcThreadEx2", 0x175: "NtRaiseException", 0x176: "NtRaiseHardError",
    0x177: "NtReadOnlyEnlistment", 0x178: "NtReadVirtualMemoryEx", 0x179: "NtRecoverEnlistment",
    0x17a: "NtRecoverResourceManager", 0x17b: "NtRecoverTransactionManager",
    0x17c: "NtRegisterProtocolAddressInformation", 0x17d: "NtRegisterThreadTerminatePort",
    0x17e: "NtReleaseKeyedEvent", 0x17f: "NtReleaseWorkerFactoryWorker", 0x180: "NtRemoveIoCompletionEx",
    0x181: "NtRemoveProcessDebug", 0x182: "NtRenameKey", 0x183: "NtRenameTransactionManager",
    0x184: "NtReplaceKey", 0x185: "NtReplacePartitionUnit", 0x186: "NtReplyWaitReplyPort", 0x187: "NtRequestPort",
    0x188: "NtResetEvent", 0x189: "NtResetWriteWatch", 0x18a: "NtRestoreKey", 0x18b: "NtResumeProcess",
    0x18c: "NtRevertContainerImpersonation", 0x18d: "NtRollbackComplete", 0x18e: "NtRollbackEnlistment",
    0x18f: "NtRollbackRegistryTransaction", 0x190: "NtRollbackTransaction",
    0x191: "NtRollforwardTransactionManager", 0x192: "NtSaveKey", 0x193: "NtSaveKeyEx", 0x194: "NtSaveMergedKeys",
    0x195: "NtSecureConnectPort", 0x196: "NtSerializeBoot", 0x197: "NtSetBootEntryOrder",
    0x198: "NtSetBootOptions", 0x199: "NtSetCachedSigningLevel", 0x19a: "NtSetCachedSigningLevel2",
    0x19b: "NtSetContextThread", 0x19c: "NtSetDebugFilterState", 0x19d: "NtSetDefaultHardErrorPort",
    0x19e: "NtSetDefaultLocale", 0x19f: "NtSetDefaultUILanguage", 0x1a0: "NtSetDriverEntryOrder",
    0x1a1: "NtSetEaFile", 0x1a2: "NtSetEventEx", 0x1a3: "NtSetHighEventPair", 0x1a4: "NtSetHighWaitLowEventPair",
    0x1a5: "NtSetIRTimer", 0x1a6: "NtSetInformationCpuPartition", 0x1a7: "NtSetInformationDebugObject",
    0x1a8: "NtSetInformationEnlistment", 0x1a9: "NtSetInformationIoRing", 0x1aa: "NtSetInformationJobObject",
    0x1ab: "NtSetInformationKey", 0x1ac: "NtSetInformationResourceManager", 0x1ad: "NtSetInformationSymbolicLink",
    0x1ae: "NtSetInformationToken", 0x1af: "NtSetInformationTransaction",
    0x1b0: "NtSetInformationTransactionManager", 0x1b1: "NtSetInformationVirtualMemory",
    0x1b2: "NtSetInformationWorkerFactory", 0x1b3: "NtSetIntervalProfile", 0x1b4: "NtSetIoCompletion",
    0x1b5: "NtSetIoCompletionEx", 0x1b6: "NtSetLdtEntries", 0x1b7: "NtSetLowEventPair",
    0x1b8: "NtSetLowWaitHighEventPair", 0x1b9: "NtSetQuotaInformationFile", 0x1ba: "NtSetSecurityObject",
    0x1bb: "NtSetSystemEnvironmentValue", 0x1bc: "NtSetSystemEnvironmentValueEx", 0x1bd: "NtSetSystemInformation",
    0x1be: "NtSetSystemPowerState", 0x1bf: "NtSetSystemTime", 0x1c0: "NtSetThreadExecutionState",
    0x1c1: "NtSetTimer2", 0x1c2: "NtSetTimerEx", 0x1c3: "NtSetTimerResolution", 0x1c4: "NtSetUuidSeed",
    0x1c5: "NtSetVolumeInformationFile", 0x1c6: "NtSetWnfProcessNotificationEvent", 0x1c7: "NtShutdownSystem",
    0x1c8: "NtShutdownWorkerFactory", 0x1c9: "NtSignalAndWaitForSingleObject", 0x1ca: "NtSinglePhaseReject",
    0x1cb: "NtStartProfile", 0x1cc: "NtStopProfile", 0x1cd: "NtSubmitIoRing", 0x1ce: "NtSubscribeWnfStateChange",
    0x1cf: "NtSuspendProcess", 0x1d0: "NtSuspendThread", 0x1d1: "NtSystemDebugControl",
    0x1d2: "NtTerminateEnclave", 0x1d3: "NtTerminateJobObject", 0x1d4: "NtTestAlert", 0x1d5: "NtThawRegistry",
    0x1d6: "NtThawTransactions", 0x1d7: "NtTraceControl", 0x1d8: "NtTranslateFilePath", 0x1d9: "NtUmsThreadYield",
    0x1da: "NtUnloadDriver", 0x1db: "NtUnloadKey", 0x1dc: "NtUnloadKey2", 0x1dd: "NtUnloadKeyEx",
    0x1de: "NtUnlockFile", 0x1df: "NtUnlockVirtualMemory", 0x1e0: "NtUnmapViewOfSectionEx",
    0x1e1: "NtUnsubscribeWnfStateChange", 0x1e2: "NtUpdateWnfStateData", 0x1e3: "NtVdmControl",
    0x1e4: "NtWaitForAlertByThreadId", 0x1e5: "NtWaitForDebugEvent", 0x1e6: "NtWaitForKeyedEvent",
    0x1e7: "NtWaitForWorkViaWorkerFactory", 0x1e8: "NtWaitHighEventPair", 0x1e9: "NtWaitLowEventPair",
})

#: Service-number tables by setting value.
TABLES: Mapping[str, Mapping[int, str]] = MappingProxyType({"24h2": SERVICE_NAMES_24H2})


def service_name(number: int, table: str) -> Optional[str]:
    """The ``Nt*`` name of a service number in ``table`` (``None`` when unknown or ``table`` is ``"none"``)."""
    if table == "none":
        return None
    if table not in TABLES:
        raise ValueError(f"unknown system-call table {table!r}; expected none or one of {', '.join(TABLES)}")
    return TABLES[table].get(number)


def is_win32k_service(number: int) -> bool:
    """True when ``number`` indexes the win32k service table (``NtUser*``/``NtGdi*``), not the ntdll one."""
    return WIN32K_FIRST <= number <= WIN32K_LAST


def _gate(code: bytes, start: int, bitness: int) -> Optional[str]:
    window = code[start:start + _WINDOW]
    if bitness == 64:
        return "syscall" if b"\x0f\x05" in window else None
    # anchored to the instruction that sets edx up for the gate, so a 0F 34 / CD 2E / BA byte inside
    # another instruction's ModRM, displacement or immediate does not count
    if b"\x8b\xd4\x0f\x34" in window or b"\x89\xe2\x0f\x34" in window:  # mov edx, esp; sysenter
        return "sysenter"
    if any(window[i:i + 3] == b"\x8d\x54\x24" and window[i + 4:i + 6] == b"\xcd\x2e"
           for i in range(len(window) - 5)):  # lea edx, [esp+N]; int 2Eh
        return "int 2e"
    if b"\x64\xff\x15\xc0\x00\x00\x00" in window:
        return "wow64 (fs:[0C0h])"
    if window[:1] == b"\xba" and window[5:7] == b"\xff\xd2":  # mov edx, imm32; call edx
        return "wow64 (call edx)"
    if b"\xff\x12" in window and b"\xba\x00\x03\xfe\x7f" in window:
        return "KiFastSystemCall"
    return None


def find_syscall_stub(code: BytesLike, arch: str) -> Optional[SyscallStub]:
    """The service number of a direct system-call stub at the start of ``code``; ``None`` for other code.

    x64: ``mov r10, rcx`` (``4C 8B D1`` or ``49 89 CA``) and ``mov eax, N`` in
    either order, then ``syscall`` within a few instructions.  x86:
    ``mov eax, N`` followed by ``sysenter``, ``int 2Eh``, a call through
    ``fs:[0C0h]`` or ``edx`` (WoW64) or ``SharedUserData!SystemCallStub``.
    """
    bitness = arch_bitness(arch)
    if not isinstance(code, (bytes, bytearray, memoryview)):
        raise TypeError(f"code must be bytes-like, not {type(code).__name__}")
    data = bytes(code[:64])
    if bitness == 64:
        for head in (b"\x4c\x8b\xd1", b"\x49\x89\xca"):
            if data.startswith(head + b"\xb8") and len(data) >= 8:
                position = 4
            elif data.startswith(b"\xb8") and data[5:8] == head:
                position = 1
            else:
                continue
            raw = int.from_bytes(data[position:position + 4], "little")
            gate = _gate(data, 8, 64)
            if gate is not None and raw < 0x10000:
                return SyscallStub(raw, gate, raw)
        return None
    if data.startswith(b"\xb8") and len(data) >= 5:
        raw = int.from_bytes(data[1:5], "little")
        gate = _gate(data, 5, 32)
        if gate is not None:
            return SyscallStub(raw & 0xFFFF, gate, raw)
    return None
