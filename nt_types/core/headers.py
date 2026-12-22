"""C definitions of Windows NT structures as Binary Ninja type source.

Layouts follow the public symbols of Windows 11 24H2 (10.0.26100): the kernel
symbols (``ntkrnlmp.pdb``) for the native 64-bit structures and for their
32-bit WoW64 twins (``_PEB32``, ``_TEB32``, ...), and SDK types compiled into
other public symbols for the ``IMAGE_*`` structures.  32-bit structures that
have no public 32-bit definition (``PEB_LDR_DATA32``, ``LDR_DATA_TABLE_ENTRY32``,
``RTL_USER_PROCESS_PARAMETERS32``) use the member list of the 64-bit symbols
with 32-bit pointers.  The test suite checks every member offset against the
symbol data.

Every pointer carries an explicit width (``__ptr32``/``__ptr64``), so a
``*32`` structure is correct in a 64-bit view (WoW64 code) and vice versa,
and every padding byte is spelled out, so the layout does not depend on the
target's alignment rules.  The three ``LDR_DATA_TABLE_ENTRY`` link orders use
Binary Ninja offset pointers: ``InMemoryOrderLinks.Flink`` points 0x10 (64-bit)
or 0x8 (32-bit) bytes into the next entry, ``InInitializationOrderLinks.Flink``
0x20 or 0x10 bytes.  As in any intrusive list, the last ``Flink`` points at the
list head in ``PEB_LDR_DATA``, not at an entry.

Besides the PEB/TEB/loader/PE structures the module bundles the KPCR and the
head of the KPRCB, CPU context, exception, synchronization, process-creation,
security, file-information and PE data-directory structures, the enumerations
of the native API and the PE format (``kind == "enum"``, defined before every
structure because C has no forward declaration for them) and a few opaque
kernel types (``opaque``: only declared).  Their layouts are checked against
tests/data/pdb_layouts_ext.json.gz.

``HEADERS[(name, bitness)]`` is a self-contained header for one structure
(forward declarations plus every type it uses), consumable by Binary Ninja's
``parse_types_from_string``.

Older Windows builds lay out the PEB, TEB, loader, process-parameter, KPCR and
shared-data structures differently; :func:`definitions`, :func:`closure` and
:func:`bundle` take a ``build`` (see :mod:`builds`) and then use that build's
definitions of those structures under the same names.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Optional, Set, Tuple

from . import builds as _builds

__all__ = [
    "BITNESSES",
    "DEFINITIONS",
    "Definition",
    "HEADERS",
    "HEADER_NAMES",
    "HEADER_TYPES",
    "ALIAS_BASES",
    "alias_declarations",
    "truncated_definition",
    "definable",
    "definitions",
    "enum_names",
    "implied_bitness",
    "layout_names",
    "SHARED_DATA_KERNEL_ADDRESS",
    "SHARED_DATA_USER_ADDRESS",
    "bundle",
    "closure",
    "forward_declarations",
    "header_keys",
    "type_name",
]

BITNESSES: Tuple[int, ...] = (32, 64)

#: Where Windows maps KUSER_SHARED_DATA: the user-mode alias is the same for x86 and x64.
SHARED_DATA_USER_ADDRESS = 0x7FFE0000
SHARED_DATA_KERNEL_ADDRESS: Mapping[int, int] = MappingProxyType({32: 0xFFDF0000, 64: 0xFFFFF78000000000})


@dataclass(frozen=True)
class Definition:
    """One struct, union or enum: ``needs`` are used by value, ``refs`` only behind pointers.

    An ``opaque`` definition has no body: only its forward declaration is
    emitted, so that a pointer to it binds to the real type when another
    source (a type library, PDB symbols) defines a type of that name.
    """

    name: str
    kind: str
    text: str
    needs: Tuple[str, ...] = ()
    refs: Tuple[str, ...] = ()
    opaque: bool = False


#: Filled by _define() while the module is imported, then frozen into _ALL (and deleted) below.
_PENDING: List[Definition] = []


def _define(name: str, text: str, needs: Tuple[str, ...] = (), refs: Tuple[str, ...] = (),
            kind: str = "struct") -> None:
    _PENDING.append(Definition(name, kind, text.strip("\n"), needs, refs))


def _define_enum(name: str, text: str) -> None:
    _PENDING.append(Definition(name, "enum", text.strip("\n")))


def _define_opaque(name: str) -> None:
    _PENDING.append(Definition(name, "struct", "", opaque=True))


# =========================================================================== enumerations
# The information classes and the other enumerations of the system-service interface carry the
# values of the Windows 11 24H2 public symbols (AppXDeploymentClient.pdb compiles the native API
# headers; its 32- and 64-bit symbols agree).  The PE and flag enumerations are the #define families
# of the Windows SDK 10.0.26100 headers (winnt.h, wintrust.h, wdm.h, ntdef.h) and of phnt (MIT).  The
# tests check every value against tests/data/pdb_layouts_ext.json.gz.

_define_enum("PROCESSINFOCLASS", """
enum PROCESSINFOCLASS : int32_t
{
    ProcessBasicInformation = 0x0,
    ProcessQuotaLimits = 0x1,
    ProcessIoCounters = 0x2,
    ProcessVmCounters = 0x3,
    ProcessTimes = 0x4,
    ProcessBasePriority = 0x5,
    ProcessRaisePriority = 0x6,
    ProcessDebugPort = 0x7,
    ProcessExceptionPort = 0x8,
    ProcessAccessToken = 0x9,
    ProcessLdtInformation = 0xa,
    ProcessLdtSize = 0xb,
    ProcessDefaultHardErrorMode = 0xc,
    ProcessIoPortHandlers = 0xd,
    ProcessPooledUsageAndLimits = 0xe,
    ProcessWorkingSetWatch = 0xf,
    ProcessUserModeIOPL = 0x10,
    ProcessEnableAlignmentFaultFixup = 0x11,
    ProcessPriorityClass = 0x12,
    ProcessWx86Information = 0x13,
    ProcessHandleCount = 0x14,
    ProcessAffinityMask = 0x15,
    ProcessPriorityBoost = 0x16,
    ProcessDeviceMap = 0x17,
    ProcessSessionInformation = 0x18,
    ProcessForegroundInformation = 0x19,
    ProcessWow64Information = 0x1a,
    ProcessImageFileName = 0x1b,
    ProcessLUIDDeviceMapsEnabled = 0x1c,
    ProcessBreakOnTermination = 0x1d,
    ProcessDebugObjectHandle = 0x1e,
    ProcessDebugFlags = 0x1f,
    ProcessHandleTracing = 0x20,
    ProcessIoPriority = 0x21,
    ProcessExecuteFlags = 0x22,
    ProcessTlsInformation = 0x23,
    ProcessCookie = 0x24,
    ProcessImageInformation = 0x25,
    ProcessCycleTime = 0x26,
    ProcessPagePriority = 0x27,
    ProcessInstrumentationCallback = 0x28,
    ProcessThreadStackAllocation = 0x29,
    ProcessWorkingSetWatchEx = 0x2a,
    ProcessImageFileNameWin32 = 0x2b,
    ProcessImageFileMapping = 0x2c,
    ProcessAffinityUpdateMode = 0x2d,
    ProcessMemoryAllocationMode = 0x2e,
    ProcessGroupInformation = 0x2f,
    ProcessTokenVirtualizationEnabled = 0x30,
    ProcessOwnerInformation = 0x31,
    ProcessWindowInformation = 0x32,
    ProcessHandleInformation = 0x33,
    ProcessMitigationPolicy = 0x34,
    ProcessDynamicFunctionTableInformation = 0x35,
    ProcessHandleCheckingMode = 0x36,
    ProcessKeepAliveCount = 0x37,
    ProcessRevokeFileHandles = 0x38,
    ProcessWorkingSetControl = 0x39,
    ProcessHandleTable = 0x3a,
    ProcessCheckStackExtentsMode = 0x3b,
    ProcessCommandLineInformation = 0x3c,
    ProcessProtectionInformation = 0x3d,
    ProcessMemoryExhaustion = 0x3e,
    ProcessFaultInformation = 0x3f,
    ProcessTelemetryIdInformation = 0x40,
    ProcessCommitReleaseInformation = 0x41,
    ProcessDefaultCpuSetsInformation = 0x42,
    ProcessAllowedCpuSetsInformation = 0x43,
    ProcessReserved1Information = 0x42,
    ProcessReserved2Information = 0x43,
    ProcessSubsystemProcess = 0x44,
    ProcessJobMemoryInformation = 0x45,
    ProcessInPrivate = 0x46,
    ProcessRaiseUMExceptionOnInvalidHandleClose = 0x47,
    ProcessIumChallengeResponse = 0x48,
    ProcessChildProcessInformation = 0x49,
    ProcessHighGraphicsPriorityInformation = 0x4a,
    ProcessSubsystemInformation = 0x4b,
    ProcessEnergyValues = 0x4c,
    ProcessPowerThrottlingState = 0x4d,
    ProcessReserved3Information = 0x4e,
    ProcessWin32kSyscallFilterInformation = 0x4f,
    ProcessDisableSystemAllowedCpuSets = 0x50,
    ProcessWakeInformation = 0x51,
    ProcessEnergyTrackingState = 0x52,
    ProcessManageWritesToExecutableMemory = 0x53,
    ProcessCaptureTrustletLiveDump = 0x54,
    ProcessTelemetryCoverage = 0x55,
    ProcessEnclaveInformation = 0x56,
    ProcessEnableReadWriteVmLogging = 0x57,
    ProcessUptimeInformation = 0x58,
    ProcessImageSection = 0x59,
    ProcessDebugAuthInformation = 0x5a,
    ProcessSystemResourceManagement = 0x5b,
    ProcessSequenceNumber = 0x5c,
    ProcessReserved4Information = 0x5d,
    ProcessSecurityDomainInformation = 0x5e,
    ProcessCombineSecurityDomainsInformation = 0x5f,
    ProcessEnableLogging = 0x60,
    ProcessLeapSecondInformation = 0x61,
    ProcessFiberShadowStackAllocation = 0x62,
    ProcessFreeFiberShadowStackAllocation = 0x63,
    ProcessAltSystemCallInformation = 0x64,
    ProcessDynamicEHContinuationTargets = 0x65,
    ProcessDynamicEnforcedCetCompatibleRanges = 0x66,
    ProcessCreateStateChange = 0x67,
    ProcessApplyStateChange = 0x68,
    ProcessEnableOptionalXStateFeatures = 0x69,
    ProcessAltPrefetchParam = 0x6a,
    ProcessAssignCpuPartitions = 0x6b,
    ProcessPriorityClassEx = 0x6c,
    ProcessMembershipInformation = 0x6d,
    ProcessEffectiveIoPriority = 0x6e,
    ProcessEffectivePagePriority = 0x6f,
    ProcessSchedulerSharedData = 0x70,
    ProcessSlistRollbackInformation = 0x71,
    ProcessNetworkIoCounters = 0x72,
    ProcessFindFirstThreadByTebValue = 0x73,
    ProcessEnclaveAddressSpaceRestriction = 0x74,
    MaxProcessInfoClass = 0x75
};""")  # AppXDeploymentClient.pdb

_define_enum("THREADINFOCLASS", """
enum THREADINFOCLASS : int32_t
{
    ThreadBasicInformation = 0x0,
    ThreadTimes = 0x1,
    ThreadPriority = 0x2,
    ThreadBasePriority = 0x3,
    ThreadAffinityMask = 0x4,
    ThreadImpersonationToken = 0x5,
    ThreadDescriptorTableEntry = 0x6,
    ThreadEnableAlignmentFaultFixup = 0x7,
    ThreadEventPair_Reusable = 0x8,
    ThreadQuerySetWin32StartAddress = 0x9,
    ThreadZeroTlsCell = 0xa,
    ThreadPerformanceCount = 0xb,
    ThreadAmILastThread = 0xc,
    ThreadIdealProcessor = 0xd,
    ThreadPriorityBoost = 0xe,
    ThreadSetTlsArrayAddress = 0xf,
    ThreadIsIoPending = 0x10,
    ThreadHideFromDebugger = 0x11,
    ThreadBreakOnTermination = 0x12,
    ThreadSwitchLegacyState = 0x13,
    ThreadIsTerminated = 0x14,
    ThreadLastSystemCall = 0x15,
    ThreadIoPriority = 0x16,
    ThreadCycleTime = 0x17,
    ThreadPagePriority = 0x18,
    ThreadActualBasePriority = 0x19,
    ThreadTebInformation = 0x1a,
    ThreadCSwitchMon = 0x1b,
    ThreadCSwitchPmu = 0x1c,
    ThreadWow64Context = 0x1d,
    ThreadGroupInformation = 0x1e,
    ThreadUmsInformation = 0x1f,
    ThreadCounterProfiling = 0x20,
    ThreadIdealProcessorEx = 0x21,
    ThreadCpuAccountingInformation = 0x22,
    ThreadSuspendCount = 0x23,
    ThreadHeterogeneousCpuPolicy = 0x24,
    ThreadContainerId = 0x25,
    ThreadNameInformation = 0x26,
    ThreadSelectedCpuSets = 0x27,
    ThreadSystemThreadInformation = 0x28,
    ThreadActualGroupAffinity = 0x29,
    ThreadDynamicCodePolicyInfo = 0x2a,
    ThreadExplicitCaseSensitivity = 0x2b,
    ThreadWorkOnBehalfTicket = 0x2c,
    ThreadSubsystemInformation = 0x2d,
    ThreadDbgkWerReportActive = 0x2e,
    ThreadAttachContainer = 0x2f,
    ThreadManageWritesToExecutableMemory = 0x30,
    ThreadPowerThrottlingState = 0x31,
    ThreadWorkloadClass = 0x32,
    ThreadCreateStateChange = 0x33,
    ThreadApplyStateChange = 0x34,
    ThreadStrongerBadHandleChecks = 0x35,
    ThreadEffectiveIoPriority = 0x36,
    ThreadEffectivePagePriority = 0x37,
    ThreadUpdateLockOwnership = 0x38,
    ThreadSchedulerSharedDataSlot = 0x39,
    ThreadTebInformationAtomic = 0x3a,
    ThreadIndexInformation = 0x3b,
    MaxThreadInfoClass = 0x3c
};""")  # AppXDeploymentClient.pdb

_define_enum("SYSTEM_INFORMATION_CLASS", """
enum SYSTEM_INFORMATION_CLASS : int32_t
{
    SystemBasicInformation = 0x0,
    SystemProcessorInformation = 0x1,
    SystemPerformanceInformation = 0x2,
    SystemTimeOfDayInformation = 0x3,
    SystemPathInformation = 0x4,
    SystemProcessInformation = 0x5,
    SystemCallCountInformation = 0x6,
    SystemDeviceInformation = 0x7,
    SystemProcessorPerformanceInformation = 0x8,
    SystemFlagsInformation = 0x9,
    SystemCallTimeInformation = 0xa,
    SystemModuleInformation = 0xb,
    SystemLocksInformation = 0xc,
    SystemStackTraceInformation = 0xd,
    SystemPagedPoolInformation = 0xe,
    SystemNonPagedPoolInformation = 0xf,
    SystemHandleInformation = 0x10,
    SystemObjectInformation = 0x11,
    SystemPageFileInformation = 0x12,
    SystemVdmInstemulInformation = 0x13,
    SystemVdmBopInformation = 0x14,
    SystemFileCacheInformation = 0x15,
    SystemPoolTagInformation = 0x16,
    SystemInterruptInformation = 0x17,
    SystemDpcBehaviorInformation = 0x18,
    SystemFullMemoryInformation = 0x19,
    SystemLoadGdiDriverInformation = 0x1a,
    SystemUnloadGdiDriverInformation = 0x1b,
    SystemTimeAdjustmentInformation = 0x1c,
    SystemSummaryMemoryInformation = 0x1d,
    SystemMirrorMemoryInformation = 0x1e,
    SystemPerformanceTraceInformation = 0x1f,
    SystemObsolete0 = 0x20,
    SystemExceptionInformation = 0x21,
    SystemCrashDumpStateInformation = 0x22,
    SystemKernelDebuggerInformation = 0x23,
    SystemContextSwitchInformation = 0x24,
    SystemRegistryQuotaInformation = 0x25,
    SystemExtendServiceTableInformation = 0x26,
    SystemPrioritySeperation = 0x27,
    SystemVerifierAddDriverInformation = 0x28,
    SystemVerifierRemoveDriverInformation = 0x29,
    SystemProcessorIdleInformation = 0x2a,
    SystemLegacyDriverInformation = 0x2b,
    SystemCurrentTimeZoneInformation = 0x2c,
    SystemLookasideInformation = 0x2d,
    SystemTimeSlipNotification = 0x2e,
    SystemSessionCreate = 0x2f,
    SystemSessionDetach = 0x30,
    SystemSessionInformation = 0x31,
    SystemRangeStartInformation = 0x32,
    SystemVerifierInformation = 0x33,
    SystemVerifierReserved = 0x34,
    SystemSessionProcessInformation = 0x35,
    SystemLoadGdiDriverInSystemSpace = 0x36,
    SystemNumaProcessorMap = 0x37,
    SystemPrefetcherInformation = 0x38,
    SystemExtendedProcessInformation = 0x39,
    SystemRecommendedSharedDataAlignment = 0x3a,
    SystemComPlusPackage = 0x3b,
    SystemNumaAvailableMemory = 0x3c,
    SystemProcessorPowerInformation = 0x3d,
    SystemEmulationBasicInformation = 0x3e,
    SystemEmulationProcessorInformation = 0x3f,
    SystemExtendedHandleInformation = 0x40,
    SystemLostDelayedWriteInformation = 0x41,
    SystemBigPoolInformation = 0x42,
    SystemSessionPoolTagInformation = 0x43,
    SystemSessionMappedViewInformation = 0x44,
    SystemHotpatchInformation = 0x45,
    SystemObjectSecurityMode = 0x46,
    SystemWatchdogTimerHandler = 0x47,
    SystemWatchdogTimerInformation = 0x48,
    SystemLogicalProcessorInformation = 0x49,
    SystemWow64SharedInformationObsolete = 0x4a,
    SystemRegisterFirmwareTableInformationHandler = 0x4b,
    SystemFirmwareTableInformation = 0x4c,
    SystemModuleInformationEx = 0x4d,
    SystemVerifierTriageInformation = 0x4e,
    SystemSuperfetchInformation = 0x4f,
    SystemMemoryListInformation = 0x50,
    SystemFileCacheInformationEx = 0x51,
    SystemThreadPriorityClientIdInformation = 0x52,
    SystemProcessorIdleCycleTimeInformation = 0x53,
    SystemVerifierCancellationInformation = 0x54,
    SystemProcessorPowerInformationEx = 0x55,
    SystemRefTraceInformation = 0x56,
    SystemSpecialPoolInformation = 0x57,
    SystemProcessIdInformation = 0x58,
    SystemErrorPortInformation = 0x59,
    SystemBootEnvironmentInformation = 0x5a,
    SystemHypervisorInformation = 0x5b,
    SystemVerifierInformationEx = 0x5c,
    SystemTimeZoneInformation = 0x5d,
    SystemImageFileExecutionOptionsInformation = 0x5e,
    SystemCoverageInformation = 0x5f,
    SystemPrefetchPatchInformation = 0x60,
    SystemVerifierFaultsInformation = 0x61,
    SystemSystemPartitionInformation = 0x62,
    SystemSystemDiskInformation = 0x63,
    SystemProcessorPerformanceDistribution = 0x64,
    SystemNumaProximityNodeInformation = 0x65,
    SystemDynamicTimeZoneInformation = 0x66,
    SystemCodeIntegrityInformation = 0x67,
    SystemProcessorMicrocodeUpdateInformation = 0x68,
    SystemProcessorBrandString = 0x69,
    SystemVirtualAddressInformation = 0x6a,
    SystemLogicalProcessorAndGroupInformation = 0x6b,
    SystemProcessorCycleTimeInformation = 0x6c,
    SystemStoreInformation = 0x6d,
    SystemRegistryAppendString = 0x6e,
    SystemAitSamplingValue = 0x6f,
    SystemVhdBootInformation = 0x70,
    SystemCpuQuotaInformation = 0x71,
    SystemNativeBasicInformation = 0x72,
    SystemErrorPortTimeouts = 0x73,
    SystemLowPriorityIoInformation = 0x74,
    SystemBootEntropyInformation = 0x75,
    SystemVerifierCountersInformation = 0x76,
    SystemPagedPoolInformationEx = 0x77,
    SystemSystemPtesInformationEx = 0x78,
    SystemNodeDistanceInformation = 0x79,
    SystemAcpiAuditInformation = 0x7a,
    SystemBasicPerformanceInformation = 0x7b,
    SystemQueryPerformanceCounterInformation = 0x7c,
    SystemSessionBigPoolInformation = 0x7d,
    SystemBootGraphicsInformation = 0x7e,
    SystemScrubPhysicalMemoryInformation = 0x7f,
    SystemBadPageInformation = 0x80,
    SystemProcessorProfileControlArea = 0x81,
    SystemCombinePhysicalMemoryInformation = 0x82,
    SystemEntropyInterruptTimingInformation = 0x83,
    SystemConsoleInformation = 0x84,
    SystemPlatformBinaryInformation = 0x85,
    SystemPolicyInformation = 0x86,
    SystemHypervisorProcessorCountInformation = 0x87,
    SystemDeviceDataInformation = 0x88,
    SystemDeviceDataEnumerationInformation = 0x89,
    SystemMemoryTopologyInformation = 0x8a,
    SystemMemoryChannelInformation = 0x8b,
    SystemBootLogoInformation = 0x8c,
    SystemProcessorPerformanceInformationEx = 0x8d,
    SystemCriticalProcessErrorLogInformation = 0x8e,
    SystemSecureBootPolicyInformation = 0x8f,
    SystemPageFileInformationEx = 0x90,
    SystemSecureBootInformation = 0x91,
    SystemEntropyInterruptTimingRawInformation = 0x92,
    SystemPortableWorkspaceEfiLauncherInformation = 0x93,
    SystemFullProcessInformation = 0x94,
    SystemKernelDebuggerInformationEx = 0x95,
    SystemBootMetadataInformation = 0x96,
    SystemSoftRebootInformation = 0x97,
    SystemElamCertificateInformation = 0x98,
    SystemOfflineDumpConfigInformation = 0x99,
    SystemProcessorFeaturesInformation = 0x9a,
    SystemRegistryReconciliationInformation = 0x9b,
    SystemEdidInformation = 0x9c,
    SystemManufacturingInformation = 0x9d,
    SystemEnergyEstimationConfigInformation = 0x9e,
    SystemHypervisorDetailInformation = 0x9f,
    SystemProcessorCycleStatsInformation = 0xa0,
    SystemVmGenerationCountInformation = 0xa1,
    SystemTrustedPlatformModuleInformation = 0xa2,
    SystemKernelDebuggerFlags = 0xa3,
    SystemCodeIntegrityPolicyInformation = 0xa4,
    SystemIsolatedUserModeInformation = 0xa5,
    SystemHardwareSecurityTestInterfaceResultsInformation = 0xa6,
    SystemSingleModuleInformation = 0xa7,
    SystemAllowedCpuSetsInformation = 0xa8,
    SystemVsmProtectionInformation = 0xa9,
    SystemInterruptCpuSetsInformation = 0xaa,
    SystemSecureBootPolicyFullInformation = 0xab,
    SystemCodeIntegrityPolicyFullInformation = 0xac,
    SystemAffinitizedInterruptProcessorInformation = 0xad,
    SystemRootSiloInformation = 0xae,
    SystemCpuSetInformation = 0xaf,
    SystemCpuSetTagInformation = 0xb0,
    SystemWin32WerStartCallout = 0xb1,
    SystemSecureKernelProfileInformation = 0xb2,
    SystemCodeIntegrityPlatformManifestInformation = 0xb3,
    SystemInterruptSteeringInformation = 0xb4,
    SystemSupportedProcessorArchitectures = 0xb5,
    SystemMemoryUsageInformation = 0xb6,
    SystemCodeIntegrityCertificateInformation = 0xb7,
    SystemPhysicalMemoryInformation = 0xb8,
    SystemControlFlowTransition = 0xb9,
    SystemKernelDebuggingAllowed = 0xba,
    SystemActivityModerationExeState = 0xbb,
    SystemActivityModerationUserSettings = 0xbc,
    SystemCodeIntegrityPoliciesFullInformation = 0xbd,
    SystemCodeIntegrityUnlockInformation = 0xbe,
    SystemIntegrityQuotaInformation = 0xbf,
    SystemFlushInformation = 0xc0,
    SystemProcessorIdleMaskInformation = 0xc1,
    SystemSecureDumpEncryptionInformation = 0xc2,
    SystemWriteConstraintInformation = 0xc3,
    SystemKernelVaShadowInformation = 0xc4,
    SystemHypervisorSharedPageInformation = 0xc5,
    SystemFirmwareBootPerformanceInformation = 0xc6,
    SystemCodeIntegrityVerificationInformation = 0xc7,
    SystemFirmwarePartitionInformation = 0xc8,
    SystemSpeculationControlInformation = 0xc9,
    SystemDmaGuardPolicyInformation = 0xca,
    SystemEnclaveLaunchControlInformation = 0xcb,
    SystemWorkloadAllowedCpuSetsInformation = 0xcc,
    SystemCodeIntegrityUnlockModeInformation = 0xcd,
    SystemLeapSecondInformation = 0xce,
    SystemFlags2Information = 0xcf,
    SystemSecurityModelInformation = 0xd0,
    SystemCodeIntegritySyntheticCacheInformation = 0xd1,
    SystemFeatureConfigurationInformation = 0xd2,
    SystemFeatureConfigurationSectionInformation = 0xd3,
    SystemFeatureUsageSubscriptionInformation = 0xd4,
    SystemSecureSpeculationControlInformation = 0xd5,
    SystemSpacesBootInformation = 0xd6,
    SystemFwRamdiskInformation = 0xd7,
    SystemWheaIpmiHardwareInformation = 0xd8,
    SystemDifSetRuleClassInformation = 0xd9,
    SystemDifClearRuleClassInformation = 0xda,
    SystemDifApplyPluginVerificationOnDriver = 0xdb,
    SystemDifRemovePluginVerificationOnDriver = 0xdc,
    SystemShadowStackInformation = 0xdd,
    SystemBuildVersionInformation = 0xde,
    SystemPoolLimitInformation = 0xdf,
    SystemCodeIntegrityAddDynamicStore = 0xe0,
    SystemCodeIntegrityClearDynamicStores = 0xe1,
    SystemDifPoolTrackingInformation = 0xe2,
    SystemPoolZeroingInformation = 0xe3,
    SystemDpcWatchdogInformation = 0xe4,
    SystemDpcWatchdogInformation2 = 0xe5,
    SystemSupportedProcessorArchitectures2 = 0xe6,
    SystemSingleProcessorRelationshipInformation = 0xe7,
    SystemXfgCheckFailureInformation = 0xe8,
    SystemIommuStateInformation = 0xe9,
    SystemHypervisorMinrootInformation = 0xea,
    SystemHypervisorBootPagesInformation = 0xeb,
    SystemPointerAuthInformation = 0xec,
    SystemSecureKernelDebuggerInformation = 0xed,
    SystemOriginalImageFeatureInformation = 0xee,
    SystemMemoryNumaInformation = 0xef,
    SystemMemoryNumaPerformanceInformation = 0xf0,
    SystemCodeIntegritySignedPoliciesFullInformation = 0xf1,
    SystemSecureCoreInformation = 0xf2,
    SystemTrustedAppsRuntimeInformation = 0xf3,
    SystemBadPageInformationEx = 0xf4,
    SystemResourceDeadlockTimeout = 0xf5,
    SystemBreakOnContextUnwindFailureInformation = 0xf6,
    SystemOslRamdiskInformation = 0xf7,
    SystemProcessorFeaturesBitMapInformation = 0xfa,
    SystemBasicProcessInformation = 0xfc,
    SystemHandleCountInformation = 0xfd,
    SystemRuntimeAttestationReport = 0xfe,
    SystemCodeIntegrityEndpointSecurityInformation = 0x100,
    MaxSystemInfoClass = 0x101
};""")  # AppXDeploymentClient.pdb

_define_enum("FILE_INFORMATION_CLASS", """
enum FILE_INFORMATION_CLASS : int32_t
{
    FileDirectoryInformation = 0x1,
    FileFullDirectoryInformation = 0x2,
    FileBothDirectoryInformation = 0x3,
    FileBasicInformation = 0x4,
    FileStandardInformation = 0x5,
    FileInternalInformation = 0x6,
    FileEaInformation = 0x7,
    FileAccessInformation = 0x8,
    FileNameInformation = 0x9,
    FileRenameInformation = 0xa,
    FileLinkInformation = 0xb,
    FileNamesInformation = 0xc,
    FileDispositionInformation = 0xd,
    FilePositionInformation = 0xe,
    FileFullEaInformation = 0xf,
    FileModeInformation = 0x10,
    FileAlignmentInformation = 0x11,
    FileAllInformation = 0x12,
    FileAllocationInformation = 0x13,
    FileEndOfFileInformation = 0x14,
    FileAlternateNameInformation = 0x15,
    FileStreamInformation = 0x16,
    FilePipeInformation = 0x17,
    FilePipeLocalInformation = 0x18,
    FilePipeRemoteInformation = 0x19,
    FileMailslotQueryInformation = 0x1a,
    FileMailslotSetInformation = 0x1b,
    FileCompressionInformation = 0x1c,
    FileObjectIdInformation = 0x1d,
    FileCompletionInformation = 0x1e,
    FileMoveClusterInformation = 0x1f,
    FileQuotaInformation = 0x20,
    FileReparsePointInformation = 0x21,
    FileNetworkOpenInformation = 0x22,
    FileAttributeTagInformation = 0x23,
    FileTrackingInformation = 0x24,
    FileIdBothDirectoryInformation = 0x25,
    FileIdFullDirectoryInformation = 0x26,
    FileValidDataLengthInformation = 0x27,
    FileShortNameInformation = 0x28,
    FileIoCompletionNotificationInformation = 0x29,
    FileIoStatusBlockRangeInformation = 0x2a,
    FileIoPriorityHintInformation = 0x2b,
    FileSfioReserveInformation = 0x2c,
    FileSfioVolumeInformation = 0x2d,
    FileHardLinkInformation = 0x2e,
    FileProcessIdsUsingFileInformation = 0x2f,
    FileNormalizedNameInformation = 0x30,
    FileNetworkPhysicalNameInformation = 0x31,
    FileIdGlobalTxDirectoryInformation = 0x32,
    FileIsRemoteDeviceInformation = 0x33,
    FileUnusedInformation = 0x34,
    FileNumaNodeInformation = 0x35,
    FileStandardLinkInformation = 0x36,
    FileRemoteProtocolInformation = 0x37,
    FileRenameInformationBypassAccessCheck = 0x38,
    FileLinkInformationBypassAccessCheck = 0x39,
    FileVolumeNameInformation = 0x3a,
    FileIdInformation = 0x3b,
    FileIdExtdDirectoryInformation = 0x3c,
    FileReplaceCompletionInformation = 0x3d,
    FileHardLinkFullIdInformation = 0x3e,
    FileIdExtdBothDirectoryInformation = 0x3f,
    FileDispositionInformationEx = 0x40,
    FileRenameInformationEx = 0x41,
    FileRenameInformationExBypassAccessCheck = 0x42,
    FileDesiredStorageClassInformation = 0x43,
    FileStatInformation = 0x44,
    FileMemoryPartitionInformation = 0x45,
    FileStatLxInformation = 0x46,
    FileCaseSensitiveInformation = 0x47,
    FileLinkInformationEx = 0x48,
    FileLinkInformationExBypassAccessCheck = 0x49,
    FileStorageReserveIdInformation = 0x4a,
    FileCaseSensitiveInformationForceAccessCheck = 0x4b,
    FileKnownFolderInformation = 0x4c,
    FileStatBasicInformation = 0x4d,
    FileId64ExtdDirectoryInformation = 0x4e,
    FileId64ExtdBothDirectoryInformation = 0x4f,
    FileIdAllExtdDirectoryInformation = 0x50,
    FileIdAllExtdBothDirectoryInformation = 0x51,
    FileStreamReservationInformation = 0x52,
    FileMupProviderInfo = 0x53,
    FileMaximumInformation = 0x54
};""")  # AppXDeploymentClient.pdb

_define_enum("FSINFOCLASS", """
enum FSINFOCLASS : int32_t
{
    FileFsVolumeInformation = 0x1,
    FileFsLabelInformation = 0x2,
    FileFsSizeInformation = 0x3,
    FileFsDeviceInformation = 0x4,
    FileFsAttributeInformation = 0x5,
    FileFsControlInformation = 0x6,
    FileFsFullSizeInformation = 0x7,
    FileFsObjectIdInformation = 0x8,
    FileFsDriverPathInformation = 0x9,
    FileFsVolumeFlagsInformation = 0xa,
    FileFsSectorSizeInformation = 0xb,
    FileFsDataCopyInformation = 0xc,
    FileFsMetadataSizeInformation = 0xd,
    FileFsFullSizeInformationEx = 0xe,
    FileFsGuidInformation = 0xf,
    FileFsMaximumInformation = 0x10
};""")  # AppXDeploymentClient.pdb

_define_enum("MEMORY_INFORMATION_CLASS", """
enum MEMORY_INFORMATION_CLASS : int32_t
{
    MemoryBasicInformation = 0x0,
    MemoryWorkingSetInformation = 0x1,
    MemoryMappedFilenameInformation = 0x2,
    MemoryRegionInformation = 0x3,
    MemoryWorkingSetExInformation = 0x4,
    MemorySharedCommitInformation = 0x5,
    MemoryImageInformation = 0x6,
    MemoryRegionInformationEx = 0x7,
    MemoryPrivilegedBasicInformation = 0x8,
    MemoryEnclaveImageInformation = 0x9,
    MemoryBasicInformationCapped = 0xa,
    MemoryPhysicalContiguityInformation = 0xb,
    MemoryBadInformation = 0xc,
    MemoryBadInformationAllProcesses = 0xd,
    MemoryImageExtensionInformation = 0xe
};""")  # AppXDeploymentClient.pdb

_define_enum("SECTION_INFORMATION_CLASS", """
enum SECTION_INFORMATION_CLASS : int32_t
{
    SectionBasicInformation = 0x0,
    SectionImageInformation = 0x1,
    SectionRelocationInformation = 0x2,
    SectionOriginalBaseInformation = 0x3,
    SectionInternalImageInformation = 0x4,
    MaxSectionInfoClass = 0x5
};""")  # AppXDeploymentClient.pdb

_define_enum("OBJECT_INFORMATION_CLASS", """
enum OBJECT_INFORMATION_CLASS : int32_t
{
    ObjectBasicInformation = 0x0,
    ObjectNameInformation = 0x1,
    ObjectTypeInformation = 0x2,
    ObjectTypesInformation = 0x3,
    ObjectHandleFlagInformation = 0x4,
    ObjectSessionInformation = 0x5,
    ObjectSessionObjectInformation = 0x6,
    MaxObjectInfoClass = 0x7
};""")  # AppXDeploymentClient.pdb

_define_enum("KEY_INFORMATION_CLASS", """
enum KEY_INFORMATION_CLASS : int32_t
{
    KeyBasicInformation = 0x0,
    KeyNodeInformation = 0x1,
    KeyFullInformation = 0x2,
    KeyNameInformation = 0x3,
    KeyCachedInformation = 0x4,
    KeyFlagsInformation = 0x5,
    KeyVirtualizationInformation = 0x6,
    KeyHandleTagsInformation = 0x7,
    KeyTrustInformation = 0x8,
    KeyLayerInformation = 0x9,
    MaxKeyInfoClass = 0xa
};""")  # AppXDeploymentClient.pdb

_define_enum("KEY_VALUE_INFORMATION_CLASS", """
enum KEY_VALUE_INFORMATION_CLASS : int32_t
{
    KeyValueBasicInformation = 0x0,
    KeyValueFullInformation = 0x1,
    KeyValuePartialInformation = 0x2,
    KeyValueFullInformationAlign64 = 0x3,
    KeyValuePartialInformationAlign64 = 0x4,
    KeyValueLayerInformation = 0x5,
    MaxKeyValueInfoClass = 0x6
};""")  # AppXDeploymentClient.pdb

_define_enum("KEY_SET_INFORMATION_CLASS", """
enum KEY_SET_INFORMATION_CLASS : int32_t
{
    KeyWriteTimeInformation = 0x0,
    KeyWow64FlagsInformation = 0x1,
    KeyControlFlagsInformation = 0x2,
    KeySetVirtualizationInformation = 0x3,
    KeySetDebugInformation = 0x4,
    KeySetHandleTagsInformation = 0x5,
    KeySetLayerInformation = 0x6,
    MaxKeySetInfoClass = 0x7
};""")  # AppXDeploymentClient.pdb

_define_enum("SECTION_INHERIT", """
enum SECTION_INHERIT : int32_t
{
    ViewShare = 0x1,
    ViewUnmap = 0x2
};""")  # AppXDeploymentClient.pdb

_define_enum("EVENT_TYPE", """
enum EVENT_TYPE : int32_t
{
    NotificationEvent = 0x0,
    SynchronizationEvent = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("EVENT_INFORMATION_CLASS", """
enum EVENT_INFORMATION_CLASS : int32_t
{
    EventBasicInformation = 0x0
};""")  # AppXDeploymentClient.pdb

_define_enum("TIMER_TYPE", """
enum TIMER_TYPE : int32_t
{
    NotificationTimer = 0x0,
    SynchronizationTimer = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("TOKEN_INFORMATION_CLASS", """
enum TOKEN_INFORMATION_CLASS : int32_t
{
    TokenUser = 0x1,
    TokenGroups = 0x2,
    TokenPrivileges = 0x3,
    TokenOwner = 0x4,
    TokenPrimaryGroup = 0x5,
    TokenDefaultDacl = 0x6,
    TokenSource = 0x7,
    TokenType = 0x8,
    TokenImpersonationLevel = 0x9,
    TokenStatistics = 0xa,
    TokenRestrictedSids = 0xb,
    TokenSessionId = 0xc,
    TokenGroupsAndPrivileges = 0xd,
    TokenSessionReference = 0xe,
    TokenSandBoxInert = 0xf,
    TokenAuditPolicy = 0x10,
    TokenOrigin = 0x11,
    TokenElevationType = 0x12,
    TokenLinkedToken = 0x13,
    TokenElevation = 0x14,
    TokenHasRestrictions = 0x15,
    TokenAccessInformation = 0x16,
    TokenVirtualizationAllowed = 0x17,
    TokenVirtualizationEnabled = 0x18,
    TokenIntegrityLevel = 0x19,
    TokenUIAccess = 0x1a,
    TokenMandatoryPolicy = 0x1b,
    TokenLogonSid = 0x1c,
    TokenIsAppContainer = 0x1d,
    TokenCapabilities = 0x1e,
    TokenAppContainerSid = 0x1f,
    TokenAppContainerNumber = 0x20,
    TokenUserClaimAttributes = 0x21,
    TokenDeviceClaimAttributes = 0x22,
    TokenRestrictedUserClaimAttributes = 0x23,
    TokenRestrictedDeviceClaimAttributes = 0x24,
    TokenDeviceGroups = 0x25,
    TokenRestrictedDeviceGroups = 0x26,
    TokenSecurityAttributes = 0x27,
    TokenIsRestricted = 0x28,
    TokenProcessTrustLevel = 0x29,
    TokenPrivateNameSpace = 0x2a,
    TokenSingletonAttributes = 0x2b,
    TokenBnoIsolation = 0x2c,
    TokenChildProcessFlags = 0x2d,
    TokenIsLessPrivilegedAppContainer = 0x2e,
    TokenIsSandboxed = 0x2f,
    TokenIsAppSilo = 0x30,
    TokenLoggingInformation = 0x31,
    TokenLearningMode = 0x32,
    TokenIsSystemManagedAdmin = 0x33,
    TokenIsInstaller = 0x34,
    TokenHasTamperProtection = 0x35,
    TokenAppIdentitySid = 0x36,
    TokenAppInstanceSid = 0x37,
    TokenAppSuiteSid = 0x38,
    TokenEntitlements = 0x39,
    TokenAgentId = 0x3a,
    MaxTokenInfoClass = 0x3b
};""")  # AppXDeploymentClient.pdb

_define_enum("TOKEN_TYPE", """
enum TOKEN_TYPE : int32_t
{
    TokenPrimary = 0x1,
    TokenImpersonation = 0x2
};""")  # AppXDeploymentClient.pdb

_define_enum("WAIT_TYPE", """
enum WAIT_TYPE : int32_t
{
    WaitAll = 0x0,
    WaitAny = 0x1,
    WaitNotification = 0x2,
    WaitDequeue = 0x3,
    WaitDpc = 0x4
};""")  # AppXDeploymentClient.pdb

_define_enum("SHUTDOWN_ACTION", """
enum SHUTDOWN_ACTION : int32_t
{
    ShutdownNoReboot = 0x0,
    ShutdownReboot = 0x1,
    ShutdownPowerOff = 0x2,
    ShutdownRebootForRecovery = 0x3
};""")  # AppXDeploymentClient.pdb

_define_enum("SYSDBG_COMMAND", """
enum SYSDBG_COMMAND : int32_t
{
    SysDbgQueryModuleInformation = 0x0,
    SysDbgQueryTraceInformation = 0x1,
    SysDbgSetTracepoint = 0x2,
    SysDbgSetSpecialCall = 0x3,
    SysDbgClearSpecialCalls = 0x4,
    SysDbgQuerySpecialCalls = 0x5,
    SysDbgBreakPoint = 0x6,
    SysDbgQueryVersion = 0x7,
    SysDbgReadVirtual = 0x8,
    SysDbgWriteVirtual = 0x9,
    SysDbgReadPhysical = 0xa,
    SysDbgWritePhysical = 0xb,
    SysDbgReadControlSpace = 0xc,
    SysDbgWriteControlSpace = 0xd,
    SysDbgReadIoSpace = 0xe,
    SysDbgWriteIoSpace = 0xf,
    SysDbgReadMsr = 0x10,
    SysDbgWriteMsr = 0x11,
    SysDbgReadBusData = 0x12,
    SysDbgWriteBusData = 0x13,
    SysDbgCheckLowMemory = 0x14,
    SysDbgEnableKernelDebugger = 0x15,
    SysDbgDisableKernelDebugger = 0x16,
    SysDbgGetAutoKdEnable = 0x17,
    SysDbgSetAutoKdEnable = 0x18,
    SysDbgGetPrintBufferSize = 0x19,
    SysDbgSetPrintBufferSize = 0x1a,
    SysDbgGetKdUmExceptionEnable = 0x1b,
    SysDbgSetKdUmExceptionEnable = 0x1c,
    SysDbgGetTriageDump = 0x1d,
    SysDbgGetKdBlockEnable = 0x1e,
    SysDbgSetKdBlockEnable = 0x1f,
    SysDbgRegisterForUmBreakInfo = 0x20,
    SysDbgGetUmBreakPid = 0x21,
    SysDbgClearUmBreakPid = 0x22,
    SysDbgGetUmAttachPid = 0x23,
    SysDbgClearUmAttachPid = 0x24,
    SysDbgGetLiveKernelDump = 0x25,
    SysDbgKdPullRemoteFile = 0x26
};""")  # AppXDeploymentClient.pdb

_define_enum("JOBOBJECTINFOCLASS", """
enum JOBOBJECTINFOCLASS : int32_t
{
    JobObjectBasicAccountingInformation = 0x1,
    JobObjectBasicLimitInformation = 0x2,
    JobObjectBasicProcessIdList = 0x3,
    JobObjectBasicUIRestrictions = 0x4,
    JobObjectSecurityLimitInformation = 0x5,
    JobObjectEndOfJobTimeInformation = 0x6,
    JobObjectAssociateCompletionPortInformation = 0x7,
    JobObjectBasicAndIoAccountingInformation = 0x8,
    JobObjectExtendedLimitInformation = 0x9,
    JobObjectJobSetInformation = 0xa,
    JobObjectGroupInformation = 0xb,
    JobObjectNotificationLimitInformation = 0xc,
    JobObjectLimitViolationInformation = 0xd,
    JobObjectGroupInformationEx = 0xe,
    JobObjectCpuRateControlInformation = 0xf,
    JobObjectCompletionFilter = 0x10,
    JobObjectCompletionCounter = 0x11,
    JobObjectFreezeInformation = 0x12,
    JobObjectExtendedAccountingInformation = 0x13,
    JobObjectWakeInformation = 0x14,
    JobObjectBackgroundInformation = 0x15,
    JobObjectSchedulingRankBiasInformation = 0x16,
    JobObjectTimerVirtualizationInformation = 0x17,
    JobObjectCycleTimeNotification = 0x18,
    JobObjectClearEvent = 0x19,
    JobObjectInterferenceInformation = 0x1a,
    JobObjectClearPeakJobMemoryUsed = 0x1b,
    JobObjectMemoryUsageInformation = 0x1c,
    JobObjectSharedCommit = 0x1d,
    JobObjectContainerId = 0x1e,
    JobObjectIoRateControlInformation = 0x1f,
    JobObjectSiloRootDirectory = 0x25,
    JobObjectServerSiloBasicInformation = 0x26,
    JobObjectServerSiloUserSharedData = 0x27,
    JobObjectServerSiloInitialize = 0x28,
    JobObjectServerSiloRunningState = 0x29,
    JobObjectIoAttribution = 0x2a,
    JobObjectMemoryPartitionInformation = 0x2b,
    JobObjectContainerTelemetryId = 0x2c,
    JobObjectSiloSystemRoot = 0x2d,
    JobObjectEnergyTrackingState = 0x2e,
    JobObjectThreadImpersonationInformation = 0x2f,
    JobObjectIoPriorityLimit = 0x30,
    JobObjectPagePriorityLimit = 0x31,
    JobObjectServerSiloDiagnosticInformation = 0x32,
    JobObjectReserved1Information = 0x12,
    JobObjectReserved2Information = 0x13,
    JobObjectReserved3Information = 0x14,
    JobObjectReserved4Information = 0x15,
    JobObjectReserved5Information = 0x16,
    JobObjectReserved6Information = 0x17,
    JobObjectReserved7Information = 0x18,
    JobObjectReserved8Information = 0x19,
    JobObjectReserved9Information = 0x1a,
    JobObjectReserved10Information = 0x1b,
    JobObjectReserved11Information = 0x1c,
    JobObjectReserved12Information = 0x1d,
    JobObjectReserved13Information = 0x1e,
    JobObjectReserved14Information = 0x1f,
    JobObjectNetRateControlInformation = 0x20,
    JobObjectNotificationLimitInformation2 = 0x21,
    JobObjectLimitViolationInformation2 = 0x22,
    JobObjectCreateSilo = 0x23,
    JobObjectSiloBasicInformation = 0x24,
    JobObjectReserved15Information = 0x25,
    JobObjectReserved16Information = 0x26,
    JobObjectReserved17Information = 0x27,
    JobObjectReserved18Information = 0x28,
    JobObjectReserved19Information = 0x29,
    JobObjectReserved20Information = 0x2a,
    JobObjectReserved21Information = 0x2b,
    JobObjectReserved22Information = 0x2c,
    JobObjectReserved23Information = 0x2d,
    JobObjectReserved24Information = 0x2e,
    JobObjectReserved25Information = 0x2f,
    JobObjectReserved26Information = 0x30,
    JobObjectReserved27Information = 0x31,
    JobObjectReserved28Information = 0x32,
    JobObjectNetworkAccountingInformation = 0x33,
    MaxJobObjectInfoClass = 0x34
};""")  # AppXDeploymentClient.pdb

_define_enum("VIRTUAL_MEMORY_INFORMATION_CLASS", """
enum VIRTUAL_MEMORY_INFORMATION_CLASS : int32_t
{
    VmPrefetchInformation = 0x0,
    VmPagePriorityInformation = 0x1,
    VmCfgCallTargetInformation = 0x2,
    VmPageDirtyStateInformation = 0x3,
    VmImageHotPatchInformation = 0x4,
    VmPhysicalContiguityInformation = 0x5,
    VmVirtualMachinePrepopulateInformation = 0x6,
    VmRemoveFromWorkingSetInformation = 0x7
};""")  # AppXDeploymentClient.pdb

_define_enum("MUTANT_INFORMATION_CLASS", """
enum MUTANT_INFORMATION_CLASS : int32_t
{
    MutantBasicInformation = 0x0,
    MutantOwnerInformation = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("SEMAPHORE_INFORMATION_CLASS", """
enum SEMAPHORE_INFORMATION_CLASS : int32_t
{
    SemaphoreBasicInformation = 0x0
};""")  # AppXDeploymentClient.pdb

_define_enum("TIMER_INFORMATION_CLASS", """
enum TIMER_INFORMATION_CLASS : int32_t
{
    TimerBasicInformation = 0x0
};""")  # AppXDeploymentClient.pdb

_define_enum("TIMER_SET_INFORMATION_CLASS", """
enum TIMER_SET_INFORMATION_CLASS : int32_t
{
    TimerSetCoalescableTimer = 0x0,
    MaxTimerInfoClass = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("IO_COMPLETION_INFORMATION_CLASS", """
enum IO_COMPLETION_INFORMATION_CLASS : int32_t
{
    IoCompletionBasicInformation = 0x0
};""")  # AppXDeploymentClient.pdb

_define_enum("PORT_INFORMATION_CLASS", """
enum PORT_INFORMATION_CLASS : int32_t
{
    PortBasicInformation = 0x0,
    PortDumpInformation = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("ALPC_PORT_INFORMATION_CLASS", """
enum ALPC_PORT_INFORMATION_CLASS : int32_t
{
    AlpcBasicInformation = 0x0,
    AlpcPortInformation = 0x1,
    AlpcAssociateCompletionPortInformation = 0x2,
    AlpcConnectedSIDInformation = 0x3,
    AlpcServerInformation = 0x4,
    AlpcMessageZoneInformation = 0x5,
    AlpcRegisterCompletionListInformation = 0x6,
    AlpcUnregisterCompletionListInformation = 0x7,
    AlpcAdjustCompletionListConcurrencyCountInformation = 0x8,
    AlpcRegisterCallbackInformation = 0x9,
    AlpcCompletionListRundownInformation = 0xa,
    AlpcWaitForPortReferences = 0xb,
    AlpcServerSessionInformation = 0xc
};""")  # AppXDeploymentClient.pdb

_define_enum("ALPC_MESSAGE_INFORMATION_CLASS", """
enum ALPC_MESSAGE_INFORMATION_CLASS : int32_t
{
    AlpcMessageSidInformation = 0x0,
    AlpcMessageTokenModifiedIdInformation = 0x1,
    AlpcMessageDirectStatusInformation = 0x2,
    AlpcMessageHandleInformation = 0x3
};""")  # AppXDeploymentClient.pdb

_define_enum("WORKERFACTORYINFOCLASS", """
enum WORKERFACTORYINFOCLASS : int32_t
{
    WorkerFactoryTimeout = 0x0,
    WorkerFactoryRetryTimeout = 0x1,
    WorkerFactoryIdleTimeout = 0x2,
    WorkerFactoryBindingCount = 0x3,
    WorkerFactoryThreadMinimum = 0x4,
    WorkerFactoryThreadMaximum = 0x5,
    WorkerFactoryPaused = 0x6,
    WorkerFactoryBasicInformation = 0x7,
    WorkerFactoryAdjustThreadGoal = 0x8,
    WorkerFactoryCallbackType = 0x9,
    WorkerFactoryStackInformation = 0xa,
    WorkerFactoryThreadBasePriority = 0xb,
    WorkerFactoryTimeoutWaiters = 0xc,
    WorkerFactoryFlags = 0xd,
    WorkerFactoryThreadSoftMaximum = 0xe,
    WorkerFactoryThreadCpuSets = 0xf,
    MaxWorkerFactoryInfoClass = 0x10
};""")  # AppXDeploymentClient.pdb

_define_enum("SECURITY_IMPERSONATION_LEVEL", """
enum SECURITY_IMPERSONATION_LEVEL : int32_t
{
    SecurityAnonymous = 0x0,
    SecurityIdentification = 0x1,
    SecurityImpersonation = 0x2,
    SecurityDelegation = 0x3
};""")  # AppXDeploymentClient.pdb

_define_enum("KPROFILE_SOURCE", """
enum KPROFILE_SOURCE : int32_t
{
    ProfileTime = 0x0,
    ProfileAlignmentFixup = 0x1,
    ProfileTotalIssues = 0x2,
    ProfilePipelineDry = 0x3,
    ProfileLoadInstructions = 0x4,
    ProfilePipelineFrozen = 0x5,
    ProfileBranchInstructions = 0x6,
    ProfileTotalNonissues = 0x7,
    ProfileDcacheMisses = 0x8,
    ProfileIcacheMisses = 0x9,
    ProfileCacheMisses = 0xa,
    ProfileBranchMispredictions = 0xb,
    ProfileStoreInstructions = 0xc,
    ProfileFpInstructions = 0xd,
    ProfileIntegerInstructions = 0xe,
    Profile2Issue = 0xf,
    Profile3Issue = 0x10,
    Profile4Issue = 0x11,
    ProfileSpecialInstructions = 0x12,
    ProfileTotalCycles = 0x13,
    ProfileIcacheIssues = 0x14,
    ProfileDcacheAccesses = 0x15,
    ProfileMemoryBarrierCycles = 0x16,
    ProfileLoadLinkedIssues = 0x17,
    ProfileMaximum = 0x18
};""")  # AppXDeploymentClient.pdb

_define_enum("TRANSACTION_INFORMATION_CLASS", """
enum TRANSACTION_INFORMATION_CLASS : int32_t
{
    TransactionBasicInformation = 0x0,
    TransactionPropertiesInformation = 0x1,
    TransactionEnlistmentInformation = 0x2,
    TransactionSuperiorEnlistmentInformation = 0x3,
    TransactionBindInformation = 0x4,
    TransactionDTCPrivateInformation = 0x5
};""")  # AppXDeploymentClient.pdb

_define_enum("ENLISTMENT_INFORMATION_CLASS", """
enum ENLISTMENT_INFORMATION_CLASS : int32_t
{
    EnlistmentBasicInformation = 0x0,
    EnlistmentRecoveryInformation = 0x1,
    EnlistmentCrmInformation = 0x2
};""")  # AppXDeploymentClient.pdb

_define_enum("RESOURCEMANAGER_INFORMATION_CLASS", """
enum RESOURCEMANAGER_INFORMATION_CLASS : int32_t
{
    ResourceManagerBasicInformation = 0x0,
    ResourceManagerCompletionInformation = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("TRANSACTIONMANAGER_INFORMATION_CLASS", """
enum TRANSACTIONMANAGER_INFORMATION_CLASS : int32_t
{
    TransactionManagerBasicInformation = 0x0,
    TransactionManagerLogInformation = 0x1,
    TransactionManagerLogPathInformation = 0x2,
    TransactionManagerRecoveryInformation = 0x4,
    TransactionManagerOnlineProbeInformation = 0x3,
    TransactionManagerOldestTransactionInformation = 0x5
};""")  # AppXDeploymentClient.pdb

_define_enum("HARDERROR_RESPONSE_OPTION", """
enum HARDERROR_RESPONSE_OPTION : int32_t
{
    OptionAbortRetryIgnore = 0x0,
    OptionOk = 0x1,
    OptionOkCancel = 0x2,
    OptionRetryCancel = 0x3,
    OptionYesNo = 0x4,
    OptionYesNoCancel = 0x5,
    OptionShutdownSystem = 0x6,
    OptionOkNoWait = 0x7,
    OptionCancelTryContinue = 0x8
};""")  # AppXDeploymentClient.pdb

_define_enum("ATOM_INFORMATION_CLASS", """
enum ATOM_INFORMATION_CLASS : int32_t
{
    AtomBasicInformation = 0x0,
    AtomTableInformation = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("DIRECTORY_NOTIFY_INFORMATION_CLASS", """
enum DIRECTORY_NOTIFY_INFORMATION_CLASS : int32_t
{
    DirectoryNotifyInformation = 0x1,
    DirectoryNotifyExtendedInformation = 0x2,
    DirectoryNotifyFullInformation = 0x3,
    DirectoryNotifyMaximumInformation = 0x4
};""")  # AppXDeploymentClient.pdb

_define_enum("HEAP_INFORMATION_CLASS", """
enum HEAP_INFORMATION_CLASS : int32_t
{
    HeapCompatibilityInformation = 0x0,
    HeapEnableTerminationOnCorruption = 0x1,
    HeapExtendedInformation = 0x2,
    HeapOptimizeResources = 0x3,
    HeapTaggingInformation = 0x4,
    HeapStackDatabase = 0x5,
    HeapMemoryLimit = 0x6,
    HeapTag = 0x7,
    HeapMemoryUsageInformation = 0x8,
    HeapDetailedFailureInformation = -0x7fffffff,
    HeapSetDebuggingInformation = -0x7ffffffe
};""")  # AppXDeploymentClient.pdb

_define_enum("WNF_STATE_NAME_LIFETIME", """
enum WNF_STATE_NAME_LIFETIME : int32_t
{
    WnfWellKnownStateName = 0x0,
    WnfPermanentStateName = 0x1,
    WnfPersistentStateName = 0x2,
    WnfTemporaryStateName = 0x3
};""")  # AppXDeploymentClient.pdb

_define_enum("WNF_DATA_SCOPE", """
enum WNF_DATA_SCOPE : int32_t
{
    WnfDataScopeSystem = 0x0,
    WnfDataScopeSession = 0x1,
    WnfDataScopeUser = 0x2,
    WnfDataScopeProcess = 0x3,
    WnfDataScopeMachine = 0x4,
    WnfDataScopePhysicalMachine = 0x5
};""")  # AppXDeploymentClient.pdb

_define_enum("MEMORY_RESERVE_TYPE", """
enum MEMORY_RESERVE_TYPE : int32_t
{
    MemoryReserveUserApc = 0x0,
    MemoryReserveIoCompletion = 0x1,
    MemoryReserveTypeMax = 0x2
};""")  # AppXDeploymentClient.pdb

_define_enum("IO_SESSION_STATE", """
enum IO_SESSION_STATE : int32_t
{
    IoSessionStateCreated = 0x1,
    IoSessionStateInitialized = 0x2,
    IoSessionStateConnected = 0x3,
    IoSessionStateDisconnected = 0x4,
    IoSessionStateDisconnectedLoggedOn = 0x5,
    IoSessionStateLoggedOn = 0x6,
    IoSessionStateLoggedOff = 0x7,
    IoSessionStateTerminated = 0x8,
    IoSessionStateMax = 0x9
};""")  # AppXDeploymentClient.pdb

_define_enum("KTMOBJECT_TYPE", """
enum KTMOBJECT_TYPE : int32_t
{
    KTMOBJECT_TRANSACTION = 0x0,
    KTMOBJECT_TRANSACTION_MANAGER = 0x1,
    KTMOBJECT_RESOURCE_MANAGER = 0x2,
    KTMOBJECT_ENLISTMENT = 0x3,
    KTMOBJECT_INVALID = 0x4
};""")  # AppXDeploymentClient.pdb

_define_enum("PROCESS_MITIGATION_POLICY", """
enum PROCESS_MITIGATION_POLICY : int32_t
{
    ProcessDEPPolicy = 0x0,
    ProcessASLRPolicy = 0x1,
    ProcessDynamicCodePolicy = 0x2,
    ProcessStrictHandleCheckPolicy = 0x3,
    ProcessSystemCallDisablePolicy = 0x4,
    ProcessMitigationOptionsMask = 0x5,
    ProcessExtensionPointDisablePolicy = 0x6,
    ProcessControlFlowGuardPolicy = 0x7,
    ProcessSignaturePolicy = 0x8,
    ProcessFontDisablePolicy = 0x9,
    ProcessImageLoadPolicy = 0xa,
    ProcessSystemCallFilterPolicy = 0xb,
    ProcessPayloadRestrictionPolicy = 0xc,
    ProcessChildProcessPolicy = 0xd,
    ProcessSideChannelIsolationPolicy = 0xe,
    ProcessUserShadowStackPolicy = 0xf,
    ProcessRedirectionTrustPolicy = 0x10,
    ProcessUserPointerAuthPolicy = 0x11,
    ProcessSEHOPPolicy = 0x12,
    MaxProcessMitigationPolicy = 0x13
};""")  # AppXDeploymentClient.pdb

_define_enum("AUDIT_EVENT_TYPE", """
enum AUDIT_EVENT_TYPE : int32_t
{
    AuditEventObjectAccess = 0x0,
    AuditEventDirectoryServiceAccess = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("SYSTEM_FIRMWARE_TABLE_ACTION", """
enum SYSTEM_FIRMWARE_TABLE_ACTION : int32_t
{
    SystemFirmwareTable_Enumerate = 0x0,
    SystemFirmwareTable_Get = 0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("PLUGPLAY_CONTROL_CLASS", """
enum PLUGPLAY_CONTROL_CLASS : int32_t
{
    PlugPlayControlEnumerateDevice = 0x0,
    PlugPlayControlRegisterNewDevice = 0x1,
    PlugPlayControlDeregisterDevice = 0x2,
    PlugPlayControlInitializeDevice = 0x3,
    PlugPlayControlStartDevice = 0x4,
    PlugPlayControlUnlockDevice = 0x5,
    PlugPlayControlQueryAndRemoveDevice = 0x6,
    PlugPlayControlUserResponse = 0x7,
    PlugPlayControlGenerateLegacyDevice = 0x8,
    PlugPlayControlGetInterfaceDeviceList = 0x9,
    PlugPlayControlProperty = 0xa,
    PlugPlayControlDeviceClassAssociation = 0xb,
    PlugPlayControlGetRelatedDevice = 0xc,
    PlugPlayControlGetInterfaceDeviceAlias = 0xd,
    PlugPlayControlDeviceStatus = 0xe,
    PlugPlayControlGetDeviceDepth = 0xf,
    PlugPlayControlQueryDeviceRelations = 0x10,
    PlugPlayControlTargetDeviceRelation = 0x11,
    PlugPlayControlQueryConflictList = 0x12,
    PlugPlayControlRetrieveDock = 0x13,
    PlugPlayControlResetDevice = 0x14,
    PlugPlayControlHaltDevice = 0x15,
    PlugPlayControlGetBlockedDriverList = 0x16,
    PlugPlayControlGetDeviceInterfaceEnabled = 0x17,
    MaxPlugPlayControl = 0x18
};""")  # AppXDeploymentClient.pdb

_define_enum("LDR_DLL_LOAD_REASON", """
enum LDR_DLL_LOAD_REASON : int32_t
{
    LoadReasonStaticDependency = 0x0,
    LoadReasonStaticForwarderDependency = 0x1,
    LoadReasonDynamicForwarderDependency = 0x2,
    LoadReasonDelayloadDependency = 0x3,
    LoadReasonDynamicLoad = 0x4,
    LoadReasonAsImageLoad = 0x5,
    LoadReasonAsDataLoad = 0x6,
    LoadReasonEnclavePrimary = 0x7,
    LoadReasonEnclaveDependency = 0x8,
    LoadReasonPatchImage = 0x9,
    LoadReasonUnknown = -0x1
};""")  # AppXDeploymentClient.pdb

_define_enum("PS_ATTRIBUTE_NUM", """
enum PS_ATTRIBUTE_NUM : int32_t
{
    PsAttributeParentProcess = 0x0,
    PsAttributeDebugObject = 0x1,
    PsAttributeToken = 0x2,
    PsAttributeClientId = 0x3,
    PsAttributeTebAddress = 0x4,
    PsAttributeImageName = 0x5,
    PsAttributeImageInfo = 0x6,
    PsAttributeMemoryReserve = 0x7,
    PsAttributePriorityClass = 0x8,
    PsAttributeErrorMode = 0x9,
    PsAttributeStdHandleInfo = 0xa,
    PsAttributeHandleList = 0xb,
    PsAttributeGroupAffinity = 0xc,
    PsAttributePreferredNode = 0xd,
    PsAttributeIdealProcessor = 0xe,
    PsAttributeUmsThread = 0xf,
    PsAttributeMitigationOptions = 0x10,
    PsAttributeProtectionLevel = 0x11,
    PsAttributeSecureProcess = 0x12,
    PsAttributeJobList = 0x13,
    PsAttributeChildProcessPolicy = 0x14,
    PsAttributeAllApplicationPackagesPolicy = 0x15,
    PsAttributeWin32kFilter = 0x16,
    PsAttributeSafeOpenPromptOriginClaim = 0x17,
    PsAttributeBnoIsolation = 0x18,
    PsAttributeDesktopAppPolicy = 0x19,
    PsAttributeChpe = 0x1a,
    PsAttributeMitigationAuditOptions = 0x1b,
    PsAttributeMachineType = 0x1c,
    PsAttributeComponentFilter = 0x1d,
    PsAttributeEnableOptionalXStateFeatures = 0x1e,
    PsAttributeSupportedMachines = 0x1f,
    PsAttributeSveVectorLength = 0x20,
    PsAttributeReserved0 = 0x21,
    PsAttributeHeapFeatures = 0x22,
    PsAttributeContainmentConfiguration = 0x23,
    PsAttributeIsolationConfiguration = 0x24,
    PsAttributeMax = 0x25
};""")  # AppXDeploymentClient.pdb

_define_enum("LDR_DDAG_STATE", """
enum LDR_DDAG_STATE : int32_t
{
    LdrModulesMerged = -0x5,
    LdrModulesInitError = -0x4,
    LdrModulesSnapError = -0x3,
    LdrModulesUnloaded = -0x2,
    LdrModulesUnloading = -0x1,
    LdrModulesPlaceHolder = 0x0,
    LdrModulesMapping = 0x1,
    LdrModulesMapped = 0x2,
    LdrModulesWaitingForDependencies = 0x3,
    LdrModulesSnapping = 0x4,
    LdrModulesSnapped = 0x5,
    LdrModulesCondensed = 0x6,
    LdrModulesReadyToInit = 0x7,
    LdrModulesInitializing = 0x8,
    LdrModulesReadyToRun = 0x9
};""")  # AppXDeploymentClient.pdb

_define_enum("PS_CREATE_STATE", """
enum PS_CREATE_STATE : int32_t
{
    PsCreateInitialState = 0x0,
    PsCreateFailOnFileOpen = 0x1,
    PsCreateFailOnSectionCreate = 0x2,
    PsCreateFailExeFormat = 0x3,
    PsCreateFailMachineMismatch = 0x4,
    PsCreateFailExeName = 0x5,
    PsCreateSuccess = 0x6,
    PsCreateMaximumStates = 0x7
};""")  # AppXDeploymentClient.pdb

_define_enum("KCONTINUE_TYPE", """
enum KCONTINUE_TYPE : int32_t
{
    KCONTINUE_UNWIND = 0x0,
    KCONTINUE_RESUME = 0x1,
    KCONTINUE_LONGJUMP = 0x2,
    KCONTINUE_SET = 0x3,
    KCONTINUE_LAST = 0x4,
    KCONTINUE_INVALID = 0x4
};""")  # AppXDeploymentClient.pdb

_define_enum("IMAGE_FILE_MACHINE", """
enum IMAGE_FILE_MACHINE : uint16_t
{
    IMAGE_FILE_MACHINE_UNKNOWN = 0x0,
    IMAGE_FILE_MACHINE_TARGET_HOST = 0x1,
    IMAGE_FILE_MACHINE_I386 = 0x14c,
    IMAGE_FILE_MACHINE_R3000 = 0x162,
    IMAGE_FILE_MACHINE_R4000 = 0x166,
    IMAGE_FILE_MACHINE_R10000 = 0x168,
    IMAGE_FILE_MACHINE_WCEMIPSV2 = 0x169,
    IMAGE_FILE_MACHINE_ALPHA = 0x184,
    IMAGE_FILE_MACHINE_SH3 = 0x1a2,
    IMAGE_FILE_MACHINE_SH3DSP = 0x1a3,
    IMAGE_FILE_MACHINE_SH3E = 0x1a4,
    IMAGE_FILE_MACHINE_SH4 = 0x1a6,
    IMAGE_FILE_MACHINE_SH5 = 0x1a8,
    IMAGE_FILE_MACHINE_ARM = 0x1c0,
    IMAGE_FILE_MACHINE_THUMB = 0x1c2,
    IMAGE_FILE_MACHINE_ARMNT = 0x1c4,
    IMAGE_FILE_MACHINE_AM33 = 0x1d3,
    IMAGE_FILE_MACHINE_POWERPC = 0x1f0,
    IMAGE_FILE_MACHINE_POWERPCFP = 0x1f1,
    IMAGE_FILE_MACHINE_IA64 = 0x200,
    IMAGE_FILE_MACHINE_MIPS16 = 0x266,
    IMAGE_FILE_MACHINE_ALPHA64 = 0x284,
    IMAGE_FILE_MACHINE_MIPSFPU = 0x366,
    IMAGE_FILE_MACHINE_MIPSFPU16 = 0x466,
    IMAGE_FILE_MACHINE_TRICORE = 0x520,
    IMAGE_FILE_MACHINE_CEF = 0xcef,
    IMAGE_FILE_MACHINE_EBC = 0xebc,
    IMAGE_FILE_MACHINE_AMD64 = 0x8664,
    IMAGE_FILE_MACHINE_M32R = 0x9041,
    IMAGE_FILE_MACHINE_ARM64 = 0xaa64,
    IMAGE_FILE_MACHINE_CEE = 0xc0ee
};""")  # winnt.h

_define_enum("IMAGE_FILE_CHARACTERISTICS", """
enum IMAGE_FILE_CHARACTERISTICS : uint16_t
{
    IMAGE_FILE_RELOCS_STRIPPED = 0x1,
    IMAGE_FILE_EXECUTABLE_IMAGE = 0x2,
    IMAGE_FILE_LINE_NUMS_STRIPPED = 0x4,
    IMAGE_FILE_LOCAL_SYMS_STRIPPED = 0x8,
    IMAGE_FILE_AGGRESIVE_WS_TRIM = 0x10,
    IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x20,
    IMAGE_FILE_BYTES_REVERSED_LO = 0x80,
    IMAGE_FILE_32BIT_MACHINE = 0x100,
    IMAGE_FILE_DEBUG_STRIPPED = 0x200,
    IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP = 0x400,
    IMAGE_FILE_NET_RUN_FROM_SWAP = 0x800,
    IMAGE_FILE_SYSTEM = 0x1000,
    IMAGE_FILE_DLL = 0x2000,
    IMAGE_FILE_UP_SYSTEM_ONLY = 0x4000,
    IMAGE_FILE_BYTES_REVERSED_HI = 0x8000
};""")  # winnt.h

_define_enum("IMAGE_OPTIONAL_HEADER_MAGIC", """
enum IMAGE_OPTIONAL_HEADER_MAGIC : uint16_t
{
    IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10b,
    IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20b,
    IMAGE_ROM_OPTIONAL_HDR_MAGIC = 0x107
};""")  # winnt.h

_define_enum("IMAGE_SUBSYSTEM", """
enum IMAGE_SUBSYSTEM : uint16_t
{
    IMAGE_SUBSYSTEM_UNKNOWN = 0x0,
    IMAGE_SUBSYSTEM_NATIVE = 0x1,
    IMAGE_SUBSYSTEM_WINDOWS_GUI = 0x2,
    IMAGE_SUBSYSTEM_WINDOWS_CUI = 0x3,
    IMAGE_SUBSYSTEM_OS2_CUI = 0x5,
    IMAGE_SUBSYSTEM_POSIX_CUI = 0x7,
    IMAGE_SUBSYSTEM_NATIVE_WINDOWS = 0x8,
    IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 0x9,
    IMAGE_SUBSYSTEM_EFI_APPLICATION = 0xa,
    IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER = 0xb,
    IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER = 0xc,
    IMAGE_SUBSYSTEM_EFI_ROM = 0xd,
    IMAGE_SUBSYSTEM_XBOX = 0xe,
    IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION = 0x10,
    IMAGE_SUBSYSTEM_XBOX_CODE_CATALOG = 0x11
};""")  # winnt.h

_define_enum("IMAGE_DLLCHARACTERISTICS", """
enum IMAGE_DLLCHARACTERISTICS : uint16_t
{
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x20,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x40,
    IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x80,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x100,
    IMAGE_DLLCHARACTERISTICS_NO_ISOLATION = 0x200,
    IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x400,
    IMAGE_DLLCHARACTERISTICS_NO_BIND = 0x800,
    IMAGE_DLLCHARACTERISTICS_APPCONTAINER = 0x1000,
    IMAGE_DLLCHARACTERISTICS_WDM_DRIVER = 0x2000,
    IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000,
    IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE = 0x8000
};""")  # winnt.h

_define_enum("IMAGE_SECTION_CHARACTERISTICS", """
enum IMAGE_SECTION_CHARACTERISTICS : uint32_t
{
    IMAGE_SCN_TYPE_NO_PAD = 0x8,
    IMAGE_SCN_CNT_CODE = 0x20,
    IMAGE_SCN_CNT_INITIALIZED_DATA = 0x40,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x80,
    IMAGE_SCN_LNK_OTHER = 0x100,
    IMAGE_SCN_LNK_INFO = 0x200,
    IMAGE_SCN_LNK_REMOVE = 0x800,
    IMAGE_SCN_LNK_COMDAT = 0x1000,
    IMAGE_SCN_NO_DEFER_SPEC_EXC = 0x4000,
    IMAGE_SCN_GPREL = 0x8000,
    IMAGE_SCN_MEM_FARDATA = 0x8000,
    IMAGE_SCN_MEM_PURGEABLE = 0x20000,
    IMAGE_SCN_MEM_16BIT = 0x20000,
    IMAGE_SCN_MEM_LOCKED = 0x40000,
    IMAGE_SCN_MEM_PRELOAD = 0x80000,
    IMAGE_SCN_LNK_NRELOC_OVFL = 0x1000000,
    IMAGE_SCN_MEM_DISCARDABLE = 0x2000000,
    IMAGE_SCN_MEM_NOT_CACHED = 0x4000000,
    IMAGE_SCN_MEM_NOT_PAGED = 0x8000000,
    IMAGE_SCN_MEM_SHARED = 0x10000000,
    IMAGE_SCN_MEM_EXECUTE = 0x20000000,
    IMAGE_SCN_MEM_READ = 0x40000000,
    IMAGE_SCN_MEM_WRITE = 0x80000000
};""")  # winnt.h

_define_enum("IMAGE_DEBUG_TYPE", """
enum IMAGE_DEBUG_TYPE : uint32_t
{
    IMAGE_DEBUG_TYPE_UNKNOWN = 0x0,
    IMAGE_DEBUG_TYPE_COFF = 0x1,
    IMAGE_DEBUG_TYPE_CODEVIEW = 0x2,
    IMAGE_DEBUG_TYPE_FPO = 0x3,
    IMAGE_DEBUG_TYPE_MISC = 0x4,
    IMAGE_DEBUG_TYPE_EXCEPTION = 0x5,
    IMAGE_DEBUG_TYPE_FIXUP = 0x6,
    IMAGE_DEBUG_TYPE_OMAP_TO_SRC = 0x7,
    IMAGE_DEBUG_TYPE_OMAP_FROM_SRC = 0x8,
    IMAGE_DEBUG_TYPE_BORLAND = 0x9,
    IMAGE_DEBUG_TYPE_RESERVED10 = 0xa,
    IMAGE_DEBUG_TYPE_CLSID = 0xb,
    IMAGE_DEBUG_TYPE_VC_FEATURE = 0xc,
    IMAGE_DEBUG_TYPE_POGO = 0xd,
    IMAGE_DEBUG_TYPE_ILTCG = 0xe,
    IMAGE_DEBUG_TYPE_MPX = 0xf,
    IMAGE_DEBUG_TYPE_REPRO = 0x10,
    IMAGE_DEBUG_TYPE_SPGO = 0x12,
    IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 0x14
};""")  # winnt.h

_define_enum("IMAGE_GUARD_FLAGS", """
enum IMAGE_GUARD_FLAGS : uint32_t
{
    IMAGE_GUARD_CF_INSTRUMENTED = 0x100,
    IMAGE_GUARD_CFW_INSTRUMENTED = 0x200,
    IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT = 0x400,
    IMAGE_GUARD_SECURITY_COOKIE_UNUSED = 0x800,
    IMAGE_GUARD_PROTECT_DELAYLOAD_IAT = 0x1000,
    IMAGE_GUARD_DELAYLOAD_IAT_IN_ITS_OWN_SECTION = 0x2000,
    IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT = 0x4000,
    IMAGE_GUARD_CF_ENABLE_EXPORT_SUPPRESSION = 0x8000,
    IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT = 0x10000,
    IMAGE_GUARD_RF_INSTRUMENTED = 0x20000,
    IMAGE_GUARD_RF_ENABLE = 0x40000,
    IMAGE_GUARD_RF_STRICT = 0x80000,
    IMAGE_GUARD_RETPOLINE_PRESENT = 0x100000,
    IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT = 0x400000,
    IMAGE_GUARD_XFG_ENABLED = 0x800000,
    IMAGE_GUARD_CASTGUARD_PRESENT = 0x1000000,
    IMAGE_GUARD_MEMCPY_PRESENT = 0x2000000
};""")  # winnt.h

_define_enum("COMIMAGE_FLAGS", """
enum COMIMAGE_FLAGS : uint32_t
{
    COMIMAGE_FLAGS_ILONLY = 0x1,
    COMIMAGE_FLAGS_32BITREQUIRED = 0x2,
    COMIMAGE_FLAGS_IL_LIBRARY = 0x4,
    COMIMAGE_FLAGS_STRONGNAMESIGNED = 0x8,
    COMIMAGE_FLAGS_NATIVE_ENTRYPOINT = 0x10,
    COMIMAGE_FLAGS_TRACKDEBUGDATA = 0x10000,
    COMIMAGE_FLAGS_32BITPREFERRED = 0x20000
};""")  # winnt.h

_define_enum("WIN_CERT_TYPE", """
enum WIN_CERT_TYPE : uint16_t
{
    WIN_CERT_TYPE_X509 = 0x1,
    WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x2,
    WIN_CERT_TYPE_RESERVED_1 = 0x3,
    WIN_CERT_TYPE_TS_STACK_SIGNED = 0x4
};""")  # wintrust.h

_define_enum("WIN_CERT_REVISION", """
enum WIN_CERT_REVISION : uint16_t
{
    WIN_CERT_REVISION_1_0 = 0x100,
    WIN_CERT_REVISION_2_0 = 0x200
};""")  # wintrust.h

_define_enum("PAGE_PROTECTION", """
enum PAGE_PROTECTION : uint32_t
{
    PAGE_NOACCESS = 0x1,
    PAGE_READONLY = 0x2,
    PAGE_READWRITE = 0x4,
    PAGE_WRITECOPY = 0x8,
    PAGE_EXECUTE = 0x10,
    PAGE_EXECUTE_READ = 0x20,
    PAGE_EXECUTE_READWRITE = 0x40,
    PAGE_EXECUTE_WRITECOPY = 0x80,
    PAGE_GUARD = 0x100,
    PAGE_NOCACHE = 0x200,
    PAGE_WRITECOMBINE = 0x400,
    PAGE_GRAPHICS_NOACCESS = 0x800,
    PAGE_GRAPHICS_READONLY = 0x1000,
    PAGE_GRAPHICS_READWRITE = 0x2000,
    PAGE_GRAPHICS_EXECUTE = 0x4000,
    PAGE_GRAPHICS_EXECUTE_READ = 0x8000,
    PAGE_GRAPHICS_EXECUTE_READWRITE = 0x10000,
    PAGE_GRAPHICS_COHERENT = 0x20000,
    PAGE_GRAPHICS_NOCACHE = 0x40000,
    PAGE_ENCLAVE_THREAD_CONTROL = 0x80000000,
    PAGE_REVERT_TO_FILE_MAP = 0x80000000,
    PAGE_TARGETS_NO_UPDATE = 0x40000000,
    PAGE_TARGETS_INVALID = 0x40000000,
    PAGE_ENCLAVE_UNVALIDATED = 0x20000000
};""")  # winnt.h

_define_enum("MEM_ALLOCATION_TYPE", """
enum MEM_ALLOCATION_TYPE : uint32_t
{
    MEM_COMMIT = 0x1000,
    MEM_RESERVE = 0x2000,
    MEM_REPLACE_PLACEHOLDER = 0x4000,
    MEM_RESERVE_PLACEHOLDER = 0x40000,
    MEM_RESET = 0x80000,
    MEM_TOP_DOWN = 0x100000,
    MEM_WRITE_WATCH = 0x200000,
    MEM_PHYSICAL = 0x400000,
    MEM_ROTATE = 0x800000,
    MEM_DIFFERENT_IMAGE_BASE_OK = 0x800000,
    MEM_RESET_UNDO = 0x1000000,
    MEM_LARGE_PAGES = 0x20000000,
    MEM_4MB_PAGES = 0x80000000
};""")  # winnt.h

_define_enum("MEM_FREE_TYPE", """
enum MEM_FREE_TYPE : uint32_t
{
    MEM_COALESCE_PLACEHOLDERS = 0x1,
    MEM_PRESERVE_PLACEHOLDER = 0x2,
    MEM_DECOMMIT = 0x4000,
    MEM_RELEASE = 0x8000
};""")  # winnt.h

_define_enum("SECTION_ALLOCATION_ATTRIBUTES", """
enum SECTION_ALLOCATION_ATTRIBUTES : uint32_t
{
    SEC_HUGE_PAGES = 0x20000,
    SEC_PARTITION_OWNER_HANDLE = 0x40000,
    SEC_64K_PAGES = 0x80000,
    SEC_FILE = 0x800000,
    SEC_IMAGE = 0x1000000,
    SEC_PROTECTED_IMAGE = 0x2000000,
    SEC_RESERVE = 0x4000000,
    SEC_COMMIT = 0x8000000,
    SEC_NOCACHE = 0x10000000,
    SEC_WRITECOMBINE = 0x40000000,
    SEC_LARGE_PAGES = 0x80000000
};""")  # winnt.h

_define_enum("FILE_ATTRIBUTES", """
enum FILE_ATTRIBUTES : uint32_t
{
    FILE_ATTRIBUTE_READONLY = 0x1,
    FILE_ATTRIBUTE_HIDDEN = 0x2,
    FILE_ATTRIBUTE_SYSTEM = 0x4,
    FILE_ATTRIBUTE_DIRECTORY = 0x10,
    FILE_ATTRIBUTE_ARCHIVE = 0x20,
    FILE_ATTRIBUTE_DEVICE = 0x40,
    FILE_ATTRIBUTE_NORMAL = 0x80,
    FILE_ATTRIBUTE_TEMPORARY = 0x100,
    FILE_ATTRIBUTE_SPARSE_FILE = 0x200,
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400,
    FILE_ATTRIBUTE_COMPRESSED = 0x800,
    FILE_ATTRIBUTE_OFFLINE = 0x1000,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x2000,
    FILE_ATTRIBUTE_ENCRYPTED = 0x4000,
    FILE_ATTRIBUTE_INTEGRITY_STREAM = 0x8000,
    FILE_ATTRIBUTE_VIRTUAL = 0x10000,
    FILE_ATTRIBUTE_NO_SCRUB_DATA = 0x20000,
    FILE_ATTRIBUTE_EA = 0x40000,
    FILE_ATTRIBUTE_PINNED = 0x80000,
    FILE_ATTRIBUTE_UNPINNED = 0x100000,
    FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000,
    FILE_ATTRIBUTE_STRICTLY_SEQUENTIAL = 0x20000000
};""")  # winnt.h

_define_enum("FILE_SHARE_MODE", """
enum FILE_SHARE_MODE : uint32_t
{
    FILE_SHARE_READ = 0x1,
    FILE_SHARE_WRITE = 0x2,
    FILE_SHARE_DELETE = 0x4
};""")  # winnt.h

_define_enum("FILE_CREATE_DISPOSITION", """
enum FILE_CREATE_DISPOSITION : uint32_t
{
    FILE_SUPERSEDE = 0x0,
    FILE_OPEN = 0x1,
    FILE_CREATE = 0x2,
    FILE_OPEN_IF = 0x3,
    FILE_OVERWRITE = 0x4,
    FILE_OVERWRITE_IF = 0x5
};""")  # wdm.h

_define_enum("FILE_CREATE_OPTIONS", """
enum FILE_CREATE_OPTIONS : uint32_t
{
    FILE_DIRECTORY_FILE = 0x1,
    FILE_WRITE_THROUGH = 0x2,
    FILE_SEQUENTIAL_ONLY = 0x4,
    FILE_NO_INTERMEDIATE_BUFFERING = 0x8,
    FILE_SYNCHRONOUS_IO_ALERT = 0x10,
    FILE_SYNCHRONOUS_IO_NONALERT = 0x20,
    FILE_NON_DIRECTORY_FILE = 0x40,
    FILE_CREATE_TREE_CONNECTION = 0x80,
    FILE_COMPLETE_IF_OPLOCKED = 0x100,
    FILE_NO_EA_KNOWLEDGE = 0x200,
    FILE_OPEN_REMOTE_INSTANCE = 0x400,
    FILE_RANDOM_ACCESS = 0x800,
    FILE_DELETE_ON_CLOSE = 0x1000,
    FILE_OPEN_BY_FILE_ID = 0x2000,
    FILE_OPEN_FOR_BACKUP_INTENT = 0x4000,
    FILE_NO_COMPRESSION = 0x8000,
    FILE_OPEN_REQUIRING_OPLOCK = 0x10000,
    FILE_DISALLOW_EXCLUSIVE = 0x20000,
    FILE_SESSION_AWARE = 0x40000,
    FILE_RESERVE_OPFILTER = 0x100000,
    FILE_OPEN_REPARSE_POINT = 0x200000,
    FILE_OPEN_NO_RECALL = 0x400000,
    FILE_OPEN_FOR_FREE_SPACE_QUERY = 0x800000,
    FILE_CONTAINS_EXTENDED_CREATE_INFORMATION = 0x10000000
};""")  # wdm.h

_define_enum("OBJECT_ATTRIBUTE_FLAGS", """
enum OBJECT_ATTRIBUTE_FLAGS : uint32_t
{
    OBJ_INHERIT = 0x2,
    OBJ_PERMANENT = 0x10,
    OBJ_EXCLUSIVE = 0x20,
    OBJ_CASE_INSENSITIVE = 0x40,
    OBJ_OPENIF = 0x80,
    OBJ_OPENLINK = 0x100,
    OBJ_KERNEL_HANDLE = 0x200,
    OBJ_FORCE_ACCESS_CHECK = 0x400,
    OBJ_IGNORE_IMPERSONATED_DEVICEMAP = 0x800,
    OBJ_DONT_REPARSE = 0x1000
};""")  # ntdef.h

_define_enum("THREAD_CREATE_FLAGS", """
enum THREAD_CREATE_FLAGS : uint32_t
{
    THREAD_CREATE_FLAGS_NONE = 0x0,
    THREAD_CREATE_FLAGS_CREATE_SUSPENDED = 0x1,
    THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH = 0x2,
    THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER = 0x4,
    THREAD_CREATE_FLAGS_LOADER_WORKER = 0x10,
    THREAD_CREATE_FLAGS_SKIP_LOADER_INIT = 0x20,
    THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE = 0x40
};""")  # phnt ntpsapi.h

_define_enum("PROCESS_CREATE_FLAGS", """
enum PROCESS_CREATE_FLAGS : uint32_t
{
    PROCESS_CREATE_FLAGS_NONE = 0x0,
    PROCESS_CREATE_FLAGS_BREAKAWAY = 0x1,
    PROCESS_CREATE_FLAGS_NO_DEBUG_INHERIT = 0x2,
    PROCESS_CREATE_FLAGS_INHERIT_HANDLES = 0x4,
    PROCESS_CREATE_FLAGS_OVERRIDE_ADDRESS_SPACE = 0x8,
    PROCESS_CREATE_FLAGS_LARGE_PAGES = 0x10,
    PROCESS_CREATE_FLAGS_LARGE_PAGE_SYSTEM_DLL = 0x20,
    PROCESS_CREATE_FLAGS_PROTECTED_PROCESS = 0x40,
    PROCESS_CREATE_FLAGS_CREATE_SESSION = 0x80,
    PROCESS_CREATE_FLAGS_INHERIT_FROM_PARENT = 0x100,
    PROCESS_CREATE_FLAGS_CREATE_SUSPENDED = 0x200,
    PROCESS_CREATE_FLAGS_FORCE_BREAKAWAY = 0x400,
    PROCESS_CREATE_FLAGS_MINIMAL_PROCESS = 0x800,
    PROCESS_CREATE_FLAGS_RELEASE_SECTION = 0x1000,
    PROCESS_CREATE_FLAGS_CLONE_MINIMAL = 0x2000,
    PROCESS_CREATE_FLAGS_CLONE_MINIMAL_REDUCED_COMMIT = 0x4000,
    PROCESS_CREATE_FLAGS_AUXILIARY_PROCESS = 0x8000,
    PROCESS_CREATE_FLAGS_CREATE_STORE = 0x20000,
    PROCESS_CREATE_FLAGS_USE_PROTECTED_ENVIRONMENT = 0x40000,
    PROCESS_CREATE_FLAGS_IMAGE_EXPANSION_MITIGATION_DISABLE = 0x80000,
    PROCESS_CREATE_FLAGS_PARTITION_CREATE_SLAB_IDENTITY = 0x400000
};""")  # phnt ntpsapi.h

#: Kernel objects only ever reached through pointers.
_define_opaque("_KTHREAD")
_define_opaque("_ACTIVATION_CONTEXT")

# =========================================================================== bitness-independent types

_define("GUID", """
struct GUID
{
    uint32_t Data1;                                         // 0x00
    uint16_t Data2;                                         // 0x04
    uint16_t Data3;                                         // 0x06
    uint8_t Data4[8];                                       // 0x08
};""")

_define("LARGE_INTEGER", kind="union", text="""
union LARGE_INTEGER
{
    struct
    {
        uint32_t LowPart;                                   // 0x00
        int32_t HighPart;                                   // 0x04
    };
    struct
    {
        uint32_t LowPart;
        int32_t HighPart;
    } u;                                                    // 0x00
    int64_t QuadPart;                                       // 0x00
};""")

_define("ULARGE_INTEGER", kind="union", text="""
union ULARGE_INTEGER
{
    struct
    {
        uint32_t LowPart;                                   // 0x00
        uint32_t HighPart;                                  // 0x04
    };
    struct
    {
        uint32_t LowPart;
        uint32_t HighPart;
    } u;                                                    // 0x00
    uint64_t QuadPart;                                      // 0x00
};""")

_define("KSYSTEM_TIME", """
struct KSYSTEM_TIME
{
    uint32_t LowPart;                                       // 0x00
    int32_t High1Time;                                      // 0x04
    int32_t High2Time;                                      // 0x08
};""")

_define("PROCESSOR_NUMBER", """
struct PROCESSOR_NUMBER
{
    uint16_t Group;                                         // 0x00
    uint8_t Number;                                         // 0x02
    uint8_t Reserved;                                       // 0x03
};""")

_define("XSTATE_FEATURE", """
struct XSTATE_FEATURE
{
    uint32_t Offset;                                        // 0x00
    uint32_t Size;                                          // 0x04
};""")

_define("XSTATE_CONFIGURATION", needs=("XSTATE_FEATURE",), text="""
struct XSTATE_CONFIGURATION
{
    uint64_t EnabledFeatures;                               // 0x000
    uint64_t EnabledVolatileFeatures;                       // 0x008
    uint32_t Size;                                          // 0x010
    union
    {
        uint32_t ControlFlags;                              // 0x014
        struct
        {
            uint32_t OptimizedSave : 1;
            uint32_t CompactionEnabled : 1;
            uint32_t ExtendedFeatureDisable : 1;
        };
    };
    struct XSTATE_FEATURE Features[64];                     // 0x018
    uint64_t EnabledSupervisorFeatures;                     // 0x218
    uint64_t AlignedFeatures;                               // 0x220
    uint32_t AllFeatureSize;                                // 0x228
    uint32_t AllFeatures[64];                               // 0x22c
    __padding uint8_t _32c[4];
    uint64_t EnabledUserVisibleSupervisorFeatures;          // 0x330
    uint64_t ExtendedFeatureDisableFeatures;                // 0x338
    uint32_t AllNonLargeFeatureSize;                        // 0x340
    uint16_t MaxSveVectorLength;                            // 0x344
    uint16_t Spare1;                                        // 0x346
};""")

_define("KUSER_SHARED_DATA", needs=("KSYSTEM_TIME", "LARGE_INTEGER", "XSTATE_CONFIGURATION"), text="""
struct KUSER_SHARED_DATA
{
    uint32_t TickCountLowDeprecated;                        // 0x000
    uint32_t TickCountMultiplier;                           // 0x004
    struct KSYSTEM_TIME InterruptTime;                      // 0x008
    struct KSYSTEM_TIME SystemTime;                         // 0x014
    struct KSYSTEM_TIME TimeZoneBias;                       // 0x020
    uint16_t ImageNumberLow;                                // 0x02c
    uint16_t ImageNumberHigh;                               // 0x02e
    wchar16 NtSystemRoot[260];                              // 0x030
    uint32_t MaxStackTraceDepth;                            // 0x238
    uint32_t CryptoExponent;                                // 0x23c
    uint32_t TimeZoneId;                                    // 0x240
    uint32_t LargePageMinimum;                              // 0x244
    uint32_t AitSamplingValue;                              // 0x248
    uint32_t AppCompatFlag;                                 // 0x24c
    uint64_t RNGSeedVersion;                                // 0x250
    uint32_t GlobalValidationRunlevel;                      // 0x258
    int32_t TimeZoneBiasStamp;                              // 0x25c
    uint32_t NtBuildNumber;                                 // 0x260
    uint32_t NtProductType;                                 // 0x264
    uint8_t ProductTypeIsValid;                             // 0x268
    uint8_t Reserved0[1];                                   // 0x269
    uint16_t NativeProcessorArchitecture;                   // 0x26a
    uint32_t NtMajorVersion;                                // 0x26c
    uint32_t NtMinorVersion;                                // 0x270
    uint8_t ProcessorFeatures[64];                          // 0x274
    uint32_t Reserved1;                                     // 0x2b4
    uint32_t Reserved3;                                     // 0x2b8
    uint32_t TimeSlip;                                      // 0x2bc
    uint32_t AlternativeArchitecture;                       // 0x2c0
    uint32_t BootId;                                        // 0x2c4
    union LARGE_INTEGER SystemExpirationDate;               // 0x2c8
    uint32_t SuiteMask;                                     // 0x2d0
    uint8_t KdDebuggerEnabled;                              // 0x2d4
    union
    {
        uint8_t MitigationPolicies;                         // 0x2d5
        struct
        {
            uint8_t NXSupportPolicy : 2;
            uint8_t SEHValidationPolicy : 2;
            uint8_t CurDirDevicesSkippedForDlls : 2;
            uint8_t Reserved : 2;
        };
    };
    uint16_t CyclesPerYield;                                // 0x2d6
    uint32_t ActiveConsoleId;                               // 0x2d8
    uint32_t DismountCount;                                 // 0x2dc
    uint32_t ComPlusPackage;                                // 0x2e0
    uint32_t LastSystemRITEventTickCount;                   // 0x2e4
    uint32_t NumberOfPhysicalPages;                         // 0x2e8
    uint8_t SafeBootMode;                                   // 0x2ec
    uint8_t VirtualizationFlags;                            // 0x2ed
    uint8_t Reserved12[2];                                  // 0x2ee
    union
    {
        uint32_t SharedDataFlags;                           // 0x2f0
        struct
        {
            uint32_t DbgErrorPortPresent : 1;
            uint32_t DbgElevationEnabled : 1;
            uint32_t DbgVirtEnabled : 1;
            uint32_t DbgInstallerDetectEnabled : 1;
            uint32_t DbgLkgEnabled : 1;
            uint32_t DbgDynProcessorEnabled : 1;
            uint32_t DbgConsoleBrokerEnabled : 1;
            uint32_t DbgSecureBootEnabled : 1;
            uint32_t DbgMultiSessionSku : 1;
            uint32_t DbgMultiUsersInSessionSku : 1;
            uint32_t DbgStateSeparationEnabled : 1;
            uint32_t SpareBits : 21;
        };
    };
    uint32_t DataFlagsPad[1];                               // 0x2f4
    uint64_t TestRetInstruction;                            // 0x2f8
    int64_t QpcFrequency;                                   // 0x300
    uint32_t SystemCall;                                    // 0x308
    uint32_t Reserved2;                                     // 0x30c
    uint64_t FullNumberOfPhysicalPages;                     // 0x310
    uint64_t SystemCallPad[1];                              // 0x318
    union
    {
        struct KSYSTEM_TIME TickCount;                      // 0x320
        uint64_t TickCountQuad;                             // 0x320
        struct
        {
            uint32_t ReservedTickCountOverlay[3];           // 0x320
            uint32_t TickCountPad[1];                       // 0x32c
        };
    };
    uint32_t Cookie;                                        // 0x330
    uint32_t CookiePad[1];                                  // 0x334
    int64_t ConsoleSessionForegroundProcessId;              // 0x338
    uint64_t TimeUpdateLock;                                // 0x340
    uint64_t BaselineSystemTimeQpc;                         // 0x348
    uint64_t BaselineInterruptTimeQpc;                      // 0x350
    uint64_t QpcSystemTimeIncrement;                        // 0x358
    uint64_t QpcInterruptTimeIncrement;                     // 0x360
    uint8_t QpcSystemTimeIncrementShift;                    // 0x368
    uint8_t QpcInterruptTimeIncrementShift;                 // 0x369
    uint16_t UnparkedProcessorCount;                        // 0x36a
    uint32_t EnclaveFeatureMask[4];                         // 0x36c
    uint32_t TelemetryCoverageRound;                        // 0x37c
    uint16_t UserModeGlobalLogger[16];                      // 0x380
    uint32_t ImageFileExecutionOptions;                     // 0x3a0
    uint32_t LangGenerationCount;                           // 0x3a4
    uint64_t Reserved4;                                     // 0x3a8
    uint64_t InterruptTimeBias;                             // 0x3b0
    uint64_t QpcBias;                                       // 0x3b8
    uint32_t ActiveProcessorCount;                          // 0x3c0
    uint8_t ActiveGroupCount;                               // 0x3c4
    uint8_t Reserved9;                                      // 0x3c5
    union
    {
        uint16_t QpcData;                                   // 0x3c6
        struct
        {
            uint8_t QpcBypassEnabled;                       // 0x3c6
            uint8_t QpcReserved;                            // 0x3c7
        };
    };
    union LARGE_INTEGER TimeZoneBiasEffectiveStart;         // 0x3c8
    union LARGE_INTEGER TimeZoneBiasEffectiveEnd;           // 0x3d0
    struct XSTATE_CONFIGURATION XState;                     // 0x3d8
    struct KSYSTEM_TIME FeatureConfigurationChangeStamp;    // 0x720
    uint32_t Spare;                                         // 0x72c
    uint64_t UserPointerAuthMask;                           // 0x730
    uint32_t Reserved10[210];                               // 0x738
};""")

# --------------------------------------------------------------------------- PE format (winnt.h)

_define("IMAGE_DOS_HEADER", """
struct IMAGE_DOS_HEADER
{
    uint16_t e_magic;                                       // 0x00
    uint16_t e_cblp;                                        // 0x02
    uint16_t e_cp;                                          // 0x04
    uint16_t e_crlc;                                        // 0x06
    uint16_t e_cparhdr;                                     // 0x08
    uint16_t e_minalloc;                                    // 0x0a
    uint16_t e_maxalloc;                                    // 0x0c
    uint16_t e_ss;                                          // 0x0e
    uint16_t e_sp;                                          // 0x10
    uint16_t e_csum;                                        // 0x12
    uint16_t e_ip;                                          // 0x14
    uint16_t e_cs;                                          // 0x16
    uint16_t e_lfarlc;                                      // 0x18
    uint16_t e_ovno;                                        // 0x1a
    uint16_t e_res[4];                                      // 0x1c
    uint16_t e_oemid;                                       // 0x24
    uint16_t e_oeminfo;                                     // 0x26
    uint16_t e_res2[10];                                    // 0x28
    int32_t e_lfanew;                                       // 0x3c
};""")

_define("IMAGE_FILE_HEADER", needs=("IMAGE_FILE_CHARACTERISTICS", "IMAGE_FILE_MACHINE"), text="""
struct IMAGE_FILE_HEADER
{
    enum IMAGE_FILE_MACHINE Machine;                        // 0x00
    uint16_t NumberOfSections;                              // 0x02
    uint32_t TimeDateStamp;                                 // 0x04
    uint32_t PointerToSymbolTable;                          // 0x08
    uint32_t NumberOfSymbols;                               // 0x0c
    uint16_t SizeOfOptionalHeader;                          // 0x10
    enum IMAGE_FILE_CHARACTERISTICS Characteristics;        // 0x12
};""")

_define("IMAGE_DATA_DIRECTORY", """
struct IMAGE_DATA_DIRECTORY
{
    uint32_t VirtualAddress;                                // 0x00
    uint32_t Size;                                          // 0x04
};""")

_define("IMAGE_OPTIONAL_HEADER32", needs=("IMAGE_DATA_DIRECTORY", "IMAGE_DLLCHARACTERISTICS",
                                       "IMAGE_OPTIONAL_HEADER_MAGIC", "IMAGE_SUBSYSTEM"), text="""
struct IMAGE_OPTIONAL_HEADER32
{
    enum IMAGE_OPTIONAL_HEADER_MAGIC Magic;                 // 0x00
    uint8_t MajorLinkerVersion;                             // 0x02
    uint8_t MinorLinkerVersion;                             // 0x03
    uint32_t SizeOfCode;                                    // 0x04
    uint32_t SizeOfInitializedData;                         // 0x08
    uint32_t SizeOfUninitializedData;                       // 0x0c
    uint32_t AddressOfEntryPoint;                           // 0x10
    uint32_t BaseOfCode;                                    // 0x14
    uint32_t BaseOfData;                                    // 0x18
    uint32_t ImageBase;                                     // 0x1c
    uint32_t SectionAlignment;                              // 0x20
    uint32_t FileAlignment;                                 // 0x24
    uint16_t MajorOperatingSystemVersion;                   // 0x28
    uint16_t MinorOperatingSystemVersion;                   // 0x2a
    uint16_t MajorImageVersion;                             // 0x2c
    uint16_t MinorImageVersion;                             // 0x2e
    uint16_t MajorSubsystemVersion;                         // 0x30
    uint16_t MinorSubsystemVersion;                         // 0x32
    uint32_t Win32VersionValue;                             // 0x34
    uint32_t SizeOfImage;                                   // 0x38
    uint32_t SizeOfHeaders;                                 // 0x3c
    uint32_t CheckSum;                                      // 0x40
    enum IMAGE_SUBSYSTEM Subsystem;                         // 0x44
    enum IMAGE_DLLCHARACTERISTICS DllCharacteristics;       // 0x46
    uint32_t SizeOfStackReserve;                            // 0x48
    uint32_t SizeOfStackCommit;                             // 0x4c
    uint32_t SizeOfHeapReserve;                             // 0x50
    uint32_t SizeOfHeapCommit;                              // 0x54
    uint32_t LoaderFlags;                                   // 0x58
    uint32_t NumberOfRvaAndSizes;                           // 0x5c
    struct IMAGE_DATA_DIRECTORY DataDirectory[16];          // 0x60
};""")

_define("IMAGE_OPTIONAL_HEADER64", needs=("IMAGE_DATA_DIRECTORY", "IMAGE_DLLCHARACTERISTICS",
                                       "IMAGE_OPTIONAL_HEADER_MAGIC", "IMAGE_SUBSYSTEM"), text="""
struct IMAGE_OPTIONAL_HEADER64
{
    enum IMAGE_OPTIONAL_HEADER_MAGIC Magic;                 // 0x00
    uint8_t MajorLinkerVersion;                             // 0x02
    uint8_t MinorLinkerVersion;                             // 0x03
    uint32_t SizeOfCode;                                    // 0x04
    uint32_t SizeOfInitializedData;                         // 0x08
    uint32_t SizeOfUninitializedData;                       // 0x0c
    uint32_t AddressOfEntryPoint;                           // 0x10
    uint32_t BaseOfCode;                                    // 0x14
    uint64_t ImageBase;                                     // 0x18
    uint32_t SectionAlignment;                              // 0x20
    uint32_t FileAlignment;                                 // 0x24
    uint16_t MajorOperatingSystemVersion;                   // 0x28
    uint16_t MinorOperatingSystemVersion;                   // 0x2a
    uint16_t MajorImageVersion;                             // 0x2c
    uint16_t MinorImageVersion;                             // 0x2e
    uint16_t MajorSubsystemVersion;                         // 0x30
    uint16_t MinorSubsystemVersion;                         // 0x32
    uint32_t Win32VersionValue;                             // 0x34
    uint32_t SizeOfImage;                                   // 0x38
    uint32_t SizeOfHeaders;                                 // 0x3c
    uint32_t CheckSum;                                      // 0x40
    enum IMAGE_SUBSYSTEM Subsystem;                         // 0x44
    enum IMAGE_DLLCHARACTERISTICS DllCharacteristics;       // 0x46
    uint64_t SizeOfStackReserve;                            // 0x48
    uint64_t SizeOfStackCommit;                             // 0x50
    uint64_t SizeOfHeapReserve;                             // 0x58
    uint64_t SizeOfHeapCommit;                              // 0x60
    uint32_t LoaderFlags;                                   // 0x68
    uint32_t NumberOfRvaAndSizes;                           // 0x6c
    struct IMAGE_DATA_DIRECTORY DataDirectory[16];          // 0x70
};""")

_define("IMAGE_NT_HEADERS32", needs=("IMAGE_FILE_HEADER", "IMAGE_OPTIONAL_HEADER32"), text="""
struct IMAGE_NT_HEADERS32
{
    uint32_t Signature;                                     // 0x00
    struct IMAGE_FILE_HEADER FileHeader;                    // 0x04
    struct IMAGE_OPTIONAL_HEADER32 OptionalHeader;          // 0x18
};""")

_define("IMAGE_NT_HEADERS64", needs=("IMAGE_FILE_HEADER", "IMAGE_OPTIONAL_HEADER64"), text="""
struct IMAGE_NT_HEADERS64
{
    uint32_t Signature;                                     // 0x00
    struct IMAGE_FILE_HEADER FileHeader;                    // 0x04
    struct IMAGE_OPTIONAL_HEADER64 OptionalHeader;          // 0x18
};""")

_define("IMAGE_SECTION_HEADER", needs=("IMAGE_SECTION_CHARACTERISTICS",), text="""
struct IMAGE_SECTION_HEADER
{
    char Name[8];                                           // 0x00
    union
    {
        uint32_t PhysicalAddress;
        uint32_t VirtualSize;
    } Misc;                                                 // 0x08
    uint32_t VirtualAddress;                                // 0x0c
    uint32_t SizeOfRawData;                                 // 0x10
    uint32_t PointerToRawData;                              // 0x14
    uint32_t PointerToRelocations;                          // 0x18
    uint32_t PointerToLinenumbers;                          // 0x1c
    uint16_t NumberOfRelocations;                           // 0x20
    uint16_t NumberOfLinenumbers;                           // 0x22
    enum IMAGE_SECTION_CHARACTERISTICS Characteristics;     // 0x24
};""")

_define("IMAGE_IMPORT_DESCRIPTOR", """
struct IMAGE_IMPORT_DESCRIPTOR
{
    union
    {
        uint32_t Characteristics;                           // 0x00
        uint32_t OriginalFirstThunk;                        // 0x00
    };
    uint32_t TimeDateStamp;                                 // 0x04
    uint32_t ForwarderChain;                                // 0x08
    uint32_t Name;                                          // 0x0c
    uint32_t FirstThunk;                                    // 0x10
};""")

_define("IMAGE_EXPORT_DIRECTORY", """
struct IMAGE_EXPORT_DIRECTORY
{
    uint32_t Characteristics;                               // 0x00
    uint32_t TimeDateStamp;                                 // 0x04
    uint16_t MajorVersion;                                  // 0x08
    uint16_t MinorVersion;                                  // 0x0a
    uint32_t Name;                                          // 0x0c
    uint32_t Base;                                          // 0x10
    uint32_t NumberOfFunctions;                             // 0x14
    uint32_t NumberOfNames;                                 // 0x18
    uint32_t AddressOfFunctions;                            // 0x1c
    uint32_t AddressOfNames;                                // 0x20
    uint32_t AddressOfNameOrdinals;                         // 0x24
};""")

# --------------------------------------------------------------------------- PE data directories, security,
# file information, API sets: bitness-independent layouts from AppXDeploymentClient.pdb (Windows 11 24H2
# 10.0.26100.9818) and winnt.h; tests/data/pdb_layouts_ext.json.gz holds the symbol data the tests check.

_define("M128A", text="""
struct M128A
{
    uint64_t Low;                                           // 0x00
    int64_t High;                                           // 0x08
};""")

_define("XSAVE_FORMAT", needs=("M128A",), text="""
struct XSAVE_FORMAT
{
    uint16_t ControlWord;                                   // 0x000
    uint16_t StatusWord;                                    // 0x002
    uint8_t TagWord;                                        // 0x004
    uint8_t Reserved1;                                      // 0x005
    uint16_t ErrorOpcode;                                   // 0x006
    uint32_t ErrorOffset;                                   // 0x008
    uint16_t ErrorSelector;                                 // 0x00c
    uint16_t Reserved2;                                     // 0x00e
    uint32_t DataOffset;                                    // 0x010
    uint16_t DataSelector;                                  // 0x014
    uint16_t Reserved3;                                     // 0x016
    uint32_t MxCsr;                                         // 0x018
    uint32_t MxCsr_Mask;                                    // 0x01c
    struct M128A FloatRegisters[8];                         // 0x020
    struct M128A XmmRegisters[16];                          // 0x0a0
    uint8_t Reserved4[96];                                  // 0x1a0
};""")

_define("IMAGE_TLS_DIRECTORY64", text="""
struct IMAGE_TLS_DIRECTORY64
{
    uint64_t StartAddressOfRawData;                         // 0x00
    uint64_t EndAddressOfRawData;                           // 0x08
    uint64_t AddressOfIndex;                                // 0x10
    uint64_t AddressOfCallBacks;                            // 0x18
    uint32_t SizeOfZeroFill;                                // 0x20
    union
    {
        uint32_t Characteristics;                           // 0x24
        struct
        {
            uint32_t Reserved0 : 20;
            uint32_t Alignment : 4;
            uint32_t Reserved1 : 8;
        };
    };
};""")

_define("IMAGE_THUNK_DATA64", text="""
struct IMAGE_THUNK_DATA64
{
    union
    {
        uint64_t ForwarderString;
        uint64_t Function;
        uint64_t Ordinal;
        uint64_t AddressOfData;
    } u1;                                                   // 0x00
};""")

_define("IMAGE_TLS_DIRECTORY32", text="""
struct IMAGE_TLS_DIRECTORY32
{
    uint32_t StartAddressOfRawData;                         // 0x00
    uint32_t EndAddressOfRawData;                           // 0x04
    uint32_t AddressOfIndex;                                // 0x08
    uint32_t AddressOfCallBacks;                            // 0x0c
    uint32_t SizeOfZeroFill;                                // 0x10
    union
    {
        uint32_t Characteristics;                           // 0x14
        struct
        {
            uint32_t Reserved0 : 20;
            uint32_t Alignment : 4;
            uint32_t Reserved1 : 8;
        };
    };
};""")

_define("IMAGE_THUNK_DATA32", text="""
struct IMAGE_THUNK_DATA32
{
    union
    {
        uint32_t ForwarderString;
        uint32_t Function;
        uint32_t Ordinal;
        uint32_t AddressOfData;
    } u1;                                                   // 0x00
};""")

_define("IMAGE_RUNTIME_FUNCTION_ENTRY", text="""
struct IMAGE_RUNTIME_FUNCTION_ENTRY
{
    uint32_t BeginAddress;                                  // 0x00
    uint32_t EndAddress;                                    // 0x04
    union
    {
        uint32_t UnwindInfoAddress;                         // 0x08
        uint32_t UnwindData;                                // 0x08
    };
};""")

# winnt.h (Windows SDK 10.0.26100): the .pdata entry of ARM64 and ARM64EC images.
_define("IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY", text="""
struct IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY
{
    uint32_t BeginAddress;                                  // 0x00
    union
    {
        uint32_t UnwindData;                                // 0x04
        struct
        {
            uint32_t Flag : 2;
            uint32_t FunctionLength : 11;
            uint32_t RegF : 3;
            uint32_t RegI : 4;
            uint32_t H : 1;
            uint32_t CR : 2;
            uint32_t FrameSize : 9;
        };
    };
};""")

_define("IMAGE_RESOURCE_DATA_ENTRY", text="""
struct IMAGE_RESOURCE_DATA_ENTRY
{
    uint32_t OffsetToData;                                  // 0x00
    uint32_t Size;                                          // 0x04
    uint32_t CodePage;                                      // 0x08
    uint32_t Reserved;                                      // 0x0c
};""")

_define("IMAGE_RESOURCE_DIRECTORY", text="""
struct IMAGE_RESOURCE_DIRECTORY
{
    uint32_t Characteristics;                               // 0x00
    uint32_t TimeDateStamp;                                 // 0x04
    uint16_t MajorVersion;                                  // 0x08
    uint16_t MinorVersion;                                  // 0x0a
    uint16_t NumberOfNamedEntries;                          // 0x0c
    uint16_t NumberOfIdEntries;                             // 0x0e
};""")

_define("IMAGE_RESOURCE_DIRECTORY_ENTRY", text="""
struct IMAGE_RESOURCE_DIRECTORY_ENTRY
{
    union
    {
        uint32_t Name;                                      // 0x00
        uint16_t Id;                                        // 0x00
        struct
        {
            uint32_t NameOffset : 31;
            uint32_t NameIsString : 1;
        };
    };
    union
    {
        uint32_t OffsetToData;                              // 0x04
        struct
        {
            uint32_t OffsetToDirectory : 31;
            uint32_t DataIsDirectory : 1;
        };
    };
};""")

_define("IMAGE_RESOURCE_DIR_STRING_U", text="""
struct IMAGE_RESOURCE_DIR_STRING_U
{
    uint16_t Length;                                        // 0x00
    wchar16 NameString[1];                                  // 0x02
};""")

_define("SID_IDENTIFIER_AUTHORITY", text="""
struct SID_IDENTIFIER_AUTHORITY
{
    uint8_t Value[6];                                       // 0x00
};""")

_define("ACL", text="""
struct ACL
{
    uint8_t AclRevision;                                    // 0x00
    uint8_t Sbz1;                                           // 0x01
    uint16_t AclSize;                                       // 0x02
    uint16_t AceCount;                                      // 0x04
    uint16_t Sbz2;                                          // 0x06
};""")

_define("ACE_HEADER", text="""
struct ACE_HEADER
{
    uint8_t AceType;                                        // 0x00
    uint8_t AceFlags;                                       // 0x01
    uint16_t AceSize;                                       // 0x02
};""")

_define("SECURITY_DESCRIPTOR_RELATIVE", text="""
struct SECURITY_DESCRIPTOR_RELATIVE
{
    uint8_t Revision;                                       // 0x00
    uint8_t Sbz1;                                           // 0x01
    uint16_t Control;                                       // 0x02
    uint32_t Owner;                                         // 0x04
    uint32_t Group;                                         // 0x08
    uint32_t Sacl;                                          // 0x0c
    uint32_t Dacl;                                          // 0x10
};""")

_define("SECURITY_QUALITY_OF_SERVICE", needs=("SECURITY_IMPERSONATION_LEVEL",), text="""
struct SECURITY_QUALITY_OF_SERVICE
{
    uint32_t Length;                                        // 0x00
    enum SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;   // 0x04
    uint8_t ContextTrackingMode;                            // 0x08
    uint8_t EffectiveOnly;                                  // 0x09
    __padding uint8_t _a[2];
};""")

_define("LUID", text="""
struct LUID
{
    uint32_t LowPart;                                       // 0x00
    int32_t HighPart;                                       // 0x04
};""")

_define("GENERIC_MAPPING", text="""
struct GENERIC_MAPPING
{
    uint32_t GenericRead;                                   // 0x00
    uint32_t GenericWrite;                                  // 0x04
    uint32_t GenericExecute;                                // 0x08
    uint32_t GenericAll;                                    // 0x0c
};""")

_define("FILE_BASIC_INFORMATION", needs=("FILE_ATTRIBUTES", "LARGE_INTEGER"), text="""
struct FILE_BASIC_INFORMATION
{
    union LARGE_INTEGER CreationTime;                       // 0x00
    union LARGE_INTEGER LastAccessTime;                     // 0x08
    union LARGE_INTEGER LastWriteTime;                      // 0x10
    union LARGE_INTEGER ChangeTime;                         // 0x18
    enum FILE_ATTRIBUTES FileAttributes;                    // 0x20
    __padding uint8_t _24[4];
};""")

_define("FILE_STANDARD_INFORMATION", needs=("LARGE_INTEGER",), text="""
struct FILE_STANDARD_INFORMATION
{
    union LARGE_INTEGER AllocationSize;                     // 0x00
    union LARGE_INTEGER EndOfFile;                          // 0x08
    uint32_t NumberOfLinks;                                 // 0x10
    uint8_t DeletePending;                                  // 0x14
    uint8_t Directory;                                      // 0x15
    __padding uint8_t _16[2];
};""")

_define("FILE_NETWORK_OPEN_INFORMATION", needs=("FILE_ATTRIBUTES", "LARGE_INTEGER"), text="""
struct FILE_NETWORK_OPEN_INFORMATION
{
    union LARGE_INTEGER CreationTime;                       // 0x00
    union LARGE_INTEGER LastAccessTime;                     // 0x08
    union LARGE_INTEGER LastWriteTime;                      // 0x10
    union LARGE_INTEGER ChangeTime;                         // 0x18
    union LARGE_INTEGER AllocationSize;                     // 0x20
    union LARGE_INTEGER EndOfFile;                          // 0x28
    enum FILE_ATTRIBUTES FileAttributes;                    // 0x30
    __padding uint8_t _34[4];
};""")

_define("OSVERSIONINFOEXW", text="""
struct OSVERSIONINFOEXW
{
    uint32_t dwOSVersionInfoSize;                           // 0x000
    uint32_t dwMajorVersion;                                // 0x004
    uint32_t dwMinorVersion;                                // 0x008
    uint32_t dwBuildNumber;                                 // 0x00c
    uint32_t dwPlatformId;                                  // 0x010
    wchar16 szCSDVersion[128];                              // 0x014
    uint16_t wServicePackMajor;                             // 0x114
    uint16_t wServicePackMinor;                             // 0x116
    uint16_t wSuiteMask;                                    // 0x118
    uint8_t wProductType;                                   // 0x11a
    uint8_t wReserved;                                      // 0x11b
};""")

_define("OSVERSIONINFOW", text="""
struct OSVERSIONINFOW
{
    uint32_t dwOSVersionInfoSize;                           // 0x000
    uint32_t dwMajorVersion;                                // 0x004
    uint32_t dwMinorVersion;                                // 0x008
    uint32_t dwBuildNumber;                                 // 0x00c
    uint32_t dwPlatformId;                                  // 0x010
    wchar16 szCSDVersion[128];                              // 0x014
};""")

_define("IMAGE_LOAD_CONFIG_CODE_INTEGRITY", text="""
struct IMAGE_LOAD_CONFIG_CODE_INTEGRITY
{
    uint16_t Flags;                                         // 0x00
    uint16_t Catalog;                                       // 0x02
    uint32_t CatalogOffset;                                 // 0x04
    uint32_t Reserved;                                      // 0x08
};""")

_define("IMAGE_DEBUG_DIRECTORY", needs=("IMAGE_DEBUG_TYPE",), text="""
struct IMAGE_DEBUG_DIRECTORY
{
    uint32_t Characteristics;                               // 0x00
    uint32_t TimeDateStamp;                                 // 0x04
    uint16_t MajorVersion;                                  // 0x08
    uint16_t MinorVersion;                                  // 0x0a
    enum IMAGE_DEBUG_TYPE Type;                             // 0x0c
    uint32_t SizeOfData;                                    // 0x10
    uint32_t AddressOfRawData;                              // 0x14
    uint32_t PointerToRawData;                              // 0x18
};""")

_define("IMAGE_BASE_RELOCATION", text="""
struct IMAGE_BASE_RELOCATION
{
    uint32_t VirtualAddress;                                // 0x00
    uint32_t SizeOfBlock;                                   // 0x04
};""")

_define("IMAGE_DELAYLOAD_DESCRIPTOR", text="""
struct IMAGE_DELAYLOAD_DESCRIPTOR
{
    union
    {
        uint32_t AllAttributes;
        struct
        {
            uint32_t RvaBased : 1;
            uint32_t ReservedAttributes : 31;
        };
    } Attributes;                                           // 0x00
    uint32_t DllNameRVA;                                    // 0x04
    uint32_t ModuleHandleRVA;                               // 0x08
    uint32_t ImportAddressTableRVA;                         // 0x0c
    uint32_t ImportNameTableRVA;                            // 0x10
    uint32_t BoundImportAddressTableRVA;                    // 0x14
    uint32_t UnloadInformationTableRVA;                     // 0x18
    uint32_t TimeDateStamp;                                 // 0x1c
};""")

_define("IMAGE_BOUND_IMPORT_DESCRIPTOR", text="""
struct IMAGE_BOUND_IMPORT_DESCRIPTOR
{
    uint32_t TimeDateStamp;                                 // 0x00
    uint16_t OffsetModuleName;                              // 0x04
    uint16_t NumberOfModuleForwarderRefs;                   // 0x06
};""")

_define("IMAGE_BOUND_FORWARDER_REF", text="""
struct IMAGE_BOUND_FORWARDER_REF
{
    uint32_t TimeDateStamp;                                 // 0x00
    uint16_t OffsetModuleName;                              // 0x04
    uint16_t Reserved;                                      // 0x06
};""")

_define("IMAGE_IMPORT_BY_NAME", text="""
struct IMAGE_IMPORT_BY_NAME
{
    uint16_t Hint;                                          // 0x00
    char Name[1];                                           // 0x02
    __padding uint8_t _3[1];
};""")

_define("WIN_CERTIFICATE", needs=("WIN_CERT_REVISION", "WIN_CERT_TYPE"), text="""
struct WIN_CERTIFICATE
{
    uint32_t dwLength;                                      // 0x00
    enum WIN_CERT_REVISION wRevision;                       // 0x04
    enum WIN_CERT_TYPE wCertificateType;                    // 0x06
    uint8_t bCertificate[1];                                // 0x08
    __padding uint8_t _9[3];
};""")

_define("FLOATING_SAVE_AREA", text="""
struct FLOATING_SAVE_AREA
{
    uint32_t ControlWord;                                   // 0x00
    uint32_t StatusWord;                                    // 0x04
    uint32_t TagWord;                                       // 0x08
    uint32_t ErrorOffset;                                   // 0x0c
    uint32_t ErrorSelector;                                 // 0x10
    uint32_t DataOffset;                                    // 0x14
    uint32_t DataSelector;                                  // 0x18
    uint8_t RegisterArea[80];                               // 0x1c
    uint32_t Spare0;                                        // 0x6c
};""")

_define("IMAGE_COR20_HEADER", needs=("COMIMAGE_FLAGS", "IMAGE_DATA_DIRECTORY"), text="""
struct IMAGE_COR20_HEADER
{
    uint32_t cb;                                            // 0x00
    uint16_t MajorRuntimeVersion;                           // 0x04
    uint16_t MinorRuntimeVersion;                           // 0x06
    struct IMAGE_DATA_DIRECTORY MetaData;                   // 0x08
    enum COMIMAGE_FLAGS Flags;                              // 0x10
    union
    {
        uint32_t EntryPointToken;                           // 0x14
        uint32_t EntryPointRVA;                             // 0x14
    };
    struct IMAGE_DATA_DIRECTORY Resources;                  // 0x18
    struct IMAGE_DATA_DIRECTORY StrongNameSignature;        // 0x20
    struct IMAGE_DATA_DIRECTORY CodeManagerTable;           // 0x28
    struct IMAGE_DATA_DIRECTORY VTableFixups;               // 0x30
    struct IMAGE_DATA_DIRECTORY ExportAddressTableJumps;    // 0x38
    struct IMAGE_DATA_DIRECTORY ManagedNativeHeader;        // 0x40
};""")

_define("CV_INFO_PDB70", needs=("GUID",), text="""
struct CV_INFO_PDB70
{
    uint32_t CvSignature;                                   // 0x00
    struct GUID Signature;                                  // 0x04
    uint32_t Age;                                           // 0x14
    char PdbFileName[1];                                    // 0x18
    __padding uint8_t _19[3];
};""")

_define("API_SET_NAMESPACE", text="""
struct API_SET_NAMESPACE
{
    uint32_t Version;                                       // 0x00
    uint32_t Size;                                          // 0x04
    uint32_t Flags;                                         // 0x08
    uint32_t Count;                                         // 0x0c
    uint32_t EntryOffset;                                   // 0x10
    uint32_t HashOffset;                                    // 0x14
    uint32_t HashFactor;                                    // 0x18
};""")

_define("API_SET_HASH_ENTRY", text="""
struct API_SET_HASH_ENTRY
{
    uint32_t Hash;                                          // 0x00
    uint32_t Index;                                         // 0x04
};""")

_define("API_SET_NAMESPACE_ENTRY", text="""
struct API_SET_NAMESPACE_ENTRY
{
    uint32_t Flags;                                         // 0x00
    uint32_t NameOffset;                                    // 0x04
    uint32_t NameLength;                                    // 0x08
    uint32_t HashedLength;                                  // 0x0c
    uint32_t ValueOffset;                                   // 0x10
    uint32_t ValueCount;                                    // 0x14
};""")

_define("API_SET_VALUE_ENTRY", text="""
struct API_SET_VALUE_ENTRY
{
    uint32_t Flags;                                         // 0x00
    uint32_t NameOffset;                                    // 0x04
    uint32_t NameLength;                                    // 0x08
    uint32_t ValueOffset;                                   // 0x0c
    uint32_t ValueLength;                                   // 0x10
};""")

_define("IMAGE_BASE_RELOCATION_ENTRY", text="""
struct IMAGE_BASE_RELOCATION_ENTRY
{
    uint16_t Offset : 12;                                   // 0x00
    uint16_t Type : 4;
};""")

_define("IMAGE_LOAD_CONFIG_DIRECTORY64", needs=("IMAGE_GUARD_FLAGS", "IMAGE_LOAD_CONFIG_CODE_INTEGRITY"), text="""
struct IMAGE_LOAD_CONFIG_DIRECTORY64
{
    uint32_t Size;                                          // 0x000
    uint32_t TimeDateStamp;                                 // 0x004
    uint16_t MajorVersion;                                  // 0x008
    uint16_t MinorVersion;                                  // 0x00a
    uint32_t GlobalFlagsClear;                              // 0x00c
    uint32_t GlobalFlagsSet;                                // 0x010
    uint32_t CriticalSectionDefaultTimeout;                 // 0x014
    uint64_t DeCommitFreeBlockThreshold;                    // 0x018
    uint64_t DeCommitTotalFreeThreshold;                    // 0x020
    uint64_t LockPrefixTable;                               // 0x028
    uint64_t MaximumAllocationSize;                         // 0x030
    uint64_t VirtualMemoryThreshold;                        // 0x038
    uint64_t ProcessAffinityMask;                           // 0x040
    uint32_t ProcessHeapFlags;                              // 0x048
    uint16_t CSDVersion;                                    // 0x04c
    uint16_t DependentLoadFlags;                            // 0x04e
    uint64_t EditList;                                      // 0x050
    uint64_t SecurityCookie;                                // 0x058
    uint64_t SEHandlerTable;                                // 0x060
    uint64_t SEHandlerCount;                                // 0x068
    uint64_t GuardCFCheckFunctionPointer;                   // 0x070
    uint64_t GuardCFDispatchFunctionPointer;                // 0x078
    uint64_t GuardCFFunctionTable;                          // 0x080
    uint64_t GuardCFFunctionCount;                          // 0x088
    enum IMAGE_GUARD_FLAGS GuardFlags;                      // 0x090
    struct IMAGE_LOAD_CONFIG_CODE_INTEGRITY CodeIntegrity;  // 0x094
    uint64_t GuardAddressTakenIatEntryTable;                // 0x0a0
    uint64_t GuardAddressTakenIatEntryCount;                // 0x0a8
    uint64_t GuardLongJumpTargetTable;                      // 0x0b0
    uint64_t GuardLongJumpTargetCount;                      // 0x0b8
    uint64_t DynamicValueRelocTable;                        // 0x0c0
    uint64_t CHPEMetadataPointer;                           // 0x0c8
    uint64_t GuardRFFailureRoutine;                         // 0x0d0
    uint64_t GuardRFFailureRoutineFunctionPointer;          // 0x0d8
    uint32_t DynamicValueRelocTableOffset;                  // 0x0e0
    uint16_t DynamicValueRelocTableSection;                 // 0x0e4
    uint16_t Reserved2;                                     // 0x0e6
    uint64_t GuardRFVerifyStackPointerFunctionPointer;      // 0x0e8
    uint32_t HotPatchTableOffset;                           // 0x0f0
    uint32_t Reserved3;                                     // 0x0f4
    uint64_t EnclaveConfigurationPointer;                   // 0x0f8
    uint64_t VolatileMetadataPointer;                       // 0x100
    uint64_t GuardEHContinuationTable;                      // 0x108
    uint64_t GuardEHContinuationCount;                      // 0x110
    uint64_t GuardXFGCheckFunctionPointer;                  // 0x118
    uint64_t GuardXFGDispatchFunctionPointer;               // 0x120
    uint64_t GuardXFGTableDispatchFunctionPointer;          // 0x128
    uint64_t CastGuardOsDeterminedFailureMode;              // 0x130
    uint64_t GuardMemcpyFunctionPointer;                    // 0x138
    uint64_t UmaFunctionPointers;                           // 0x140
};""")

_define("IMAGE_LOAD_CONFIG_DIRECTORY32", needs=("IMAGE_GUARD_FLAGS", "IMAGE_LOAD_CONFIG_CODE_INTEGRITY"), text="""
struct IMAGE_LOAD_CONFIG_DIRECTORY32
{
    uint32_t Size;                                          // 0x00
    uint32_t TimeDateStamp;                                 // 0x04
    uint16_t MajorVersion;                                  // 0x08
    uint16_t MinorVersion;                                  // 0x0a
    uint32_t GlobalFlagsClear;                              // 0x0c
    uint32_t GlobalFlagsSet;                                // 0x10
    uint32_t CriticalSectionDefaultTimeout;                 // 0x14
    uint32_t DeCommitFreeBlockThreshold;                    // 0x18
    uint32_t DeCommitTotalFreeThreshold;                    // 0x1c
    uint32_t LockPrefixTable;                               // 0x20
    uint32_t MaximumAllocationSize;                         // 0x24
    uint32_t VirtualMemoryThreshold;                        // 0x28
    uint32_t ProcessHeapFlags;                              // 0x2c
    uint32_t ProcessAffinityMask;                           // 0x30
    uint16_t CSDVersion;                                    // 0x34
    uint16_t DependentLoadFlags;                            // 0x36
    uint32_t EditList;                                      // 0x38
    uint32_t SecurityCookie;                                // 0x3c
    uint32_t SEHandlerTable;                                // 0x40
    uint32_t SEHandlerCount;                                // 0x44
    uint32_t GuardCFCheckFunctionPointer;                   // 0x48
    uint32_t GuardCFDispatchFunctionPointer;                // 0x4c
    uint32_t GuardCFFunctionTable;                          // 0x50
    uint32_t GuardCFFunctionCount;                          // 0x54
    enum IMAGE_GUARD_FLAGS GuardFlags;                      // 0x58
    struct IMAGE_LOAD_CONFIG_CODE_INTEGRITY CodeIntegrity;  // 0x5c
    uint32_t GuardAddressTakenIatEntryTable;                // 0x68
    uint32_t GuardAddressTakenIatEntryCount;                // 0x6c
    uint32_t GuardLongJumpTargetTable;                      // 0x70
    uint32_t GuardLongJumpTargetCount;                      // 0x74
    uint32_t DynamicValueRelocTable;                        // 0x78
    uint32_t CHPEMetadataPointer;                           // 0x7c
    uint32_t GuardRFFailureRoutine;                         // 0x80
    uint32_t GuardRFFailureRoutineFunctionPointer;          // 0x84
    uint32_t DynamicValueRelocTableOffset;                  // 0x88
    uint16_t DynamicValueRelocTableSection;                 // 0x8c
    uint16_t Reserved2;                                     // 0x8e
    uint32_t GuardRFVerifyStackPointerFunctionPointer;      // 0x90
    uint32_t HotPatchTableOffset;                           // 0x94
    uint32_t Reserved3;                                     // 0x98
    uint32_t EnclaveConfigurationPointer;                   // 0x9c
    uint32_t VolatileMetadataPointer;                       // 0xa0
    uint32_t GuardEHContinuationTable;                      // 0xa4
    uint32_t GuardEHContinuationCount;                      // 0xa8
    uint32_t GuardXFGCheckFunctionPointer;                  // 0xac
    uint32_t GuardXFGDispatchFunctionPointer;               // 0xb0
    uint32_t GuardXFGTableDispatchFunctionPointer;          // 0xb4
    uint32_t CastGuardOsDeterminedFailureMode;              // 0xb8
    uint32_t GuardMemcpyFunctionPointer;                    // 0xbc
    uint32_t UmaFunctionPointers;                           // 0xc0
};""")

_define("SID", needs=("SID_IDENTIFIER_AUTHORITY",), text="""
struct SID
{
    uint8_t Revision;                                       // 0x00
    uint8_t SubAuthorityCount;                              // 0x01
    struct SID_IDENTIFIER_AUTHORITY IdentifierAuthority;    // 0x02
    uint32_t SubAuthority[1];                               // 0x08
};""")

_define("LUID_AND_ATTRIBUTES", needs=("LUID",), text="""
struct LUID_AND_ATTRIBUTES
{
    struct LUID Luid;                                       // 0x00
    uint32_t Attributes;                                    // 0x08
};""")

_define("PRIVILEGE_SET", needs=("LUID_AND_ATTRIBUTES",), text="""
struct PRIVILEGE_SET
{
    uint32_t PrivilegeCount;                                // 0x00
    uint32_t Control;                                       // 0x04
    struct LUID_AND_ATTRIBUTES Privilege[1];                // 0x08
};""")

_define("TOKEN_PRIVILEGES", needs=("LUID_AND_ATTRIBUTES",), text="""
struct TOKEN_PRIVILEGES
{
    uint32_t PrivilegeCount;                                // 0x00
    struct LUID_AND_ATTRIBUTES Privileges[1];               // 0x04
};""")

# =========================================================================== 32-bit structures

_define("LIST_ENTRY32", """
struct LIST_ENTRY32
{
    struct LIST_ENTRY32* __ptr32 Flink;                     // 0x00
    struct LIST_ENTRY32* __ptr32 Blink;                     // 0x04
};""")

_define("UNICODE_STRING32", """
struct UNICODE_STRING32
{
    uint16_t Length;                                        // 0x00
    uint16_t MaximumLength;                                 // 0x02
    wchar16* __ptr32 Buffer;                                // 0x04
};""")

_define("STRING32", """
struct STRING32
{
    uint16_t Length;                                        // 0x00
    uint16_t MaximumLength;                                 // 0x02
    char* __ptr32 Buffer;                                   // 0x04
};""")

_define("CLIENT_ID32", """
struct CLIENT_ID32
{
    void* __ptr32 UniqueProcess;                            // 0x00
    void* __ptr32 UniqueThread;                             // 0x04
};""")

_define("NT_TIB32", refs=("EXCEPTION_REGISTRATION_RECORD32", "TEB32"), text="""
struct NT_TIB32
{
    struct EXCEPTION_REGISTRATION_RECORD32* __ptr32 ExceptionList;  // 0x00
    void* __ptr32 StackBase;                                // 0x04
    void* __ptr32 StackLimit;                               // 0x08
    void* __ptr32 SubSystemTib;                             // 0x0c
    union
    {
        void* __ptr32 FiberData;                            // 0x10
        uint32_t Version;                                   // 0x10
    };
    void* __ptr32 ArbitraryUserPointer;                     // 0x14
    struct TEB32* __ptr32 Self;                             // 0x18
};""")

_define("GROUP_AFFINITY32", """
struct GROUP_AFFINITY32
{
    uint32_t Mask;                                          // 0x00
    uint16_t Group;                                         // 0x04
    uint16_t Reserved[3];                                   // 0x06
};""")

_define("RTL_BALANCED_NODE32", """
struct RTL_BALANCED_NODE32
{
    union
    {
        struct RTL_BALANCED_NODE32* __ptr32 Children[2];    // 0x00
        struct
        {
            struct RTL_BALANCED_NODE32* __ptr32 Left;       // 0x00
            struct RTL_BALANCED_NODE32* __ptr32 Right;      // 0x04
        };
    };
    union
    {
        struct
        {
            uint8_t Red : 1;
        };
        struct
        {
            uint8_t Balance : 2;
        };
        uint32_t ParentValue;                               // 0x08
    };
};""")

_define("CURDIR32", needs=("UNICODE_STRING32",), text="""
struct CURDIR32
{
    struct UNICODE_STRING32 DosPath;                        // 0x00
    void* __ptr32 Handle;                                   // 0x08
};""")

_define("RTL_DRIVE_LETTER_CURDIR32", needs=("STRING32",), text="""
struct RTL_DRIVE_LETTER_CURDIR32
{
    uint16_t Flags;                                         // 0x00
    uint16_t Length;                                        // 0x02
    uint32_t TimeStamp;                                     // 0x04
    struct STRING32 DosPath;                                // 0x08
};""")

_define("RTL_USER_PROCESS_PARAMETERS32", needs=("CURDIR32", "UNICODE_STRING32", "RTL_DRIVE_LETTER_CURDIR32"),
        text="""
struct RTL_USER_PROCESS_PARAMETERS32
{
    uint32_t MaximumLength;                                 // 0x000
    uint32_t Length;                                        // 0x004
    uint32_t Flags;                                         // 0x008
    uint32_t DebugFlags;                                    // 0x00c
    void* __ptr32 ConsoleHandle;                            // 0x010
    uint32_t ConsoleFlags;                                  // 0x014
    void* __ptr32 StandardInput;                            // 0x018
    void* __ptr32 StandardOutput;                           // 0x01c
    void* __ptr32 StandardError;                            // 0x020
    struct CURDIR32 CurrentDirectory;                       // 0x024
    struct UNICODE_STRING32 DllPath;                        // 0x030
    struct UNICODE_STRING32 ImagePathName;                  // 0x038
    struct UNICODE_STRING32 CommandLine;                    // 0x040
    void* __ptr32 Environment;                              // 0x048
    uint32_t StartingX;                                     // 0x04c
    uint32_t StartingY;                                     // 0x050
    uint32_t CountX;                                        // 0x054
    uint32_t CountY;                                        // 0x058
    uint32_t CountCharsX;                                   // 0x05c
    uint32_t CountCharsY;                                   // 0x060
    uint32_t FillAttribute;                                 // 0x064
    uint32_t WindowFlags;                                   // 0x068
    uint32_t ShowWindowFlags;                               // 0x06c
    struct UNICODE_STRING32 WindowTitle;                    // 0x070
    struct UNICODE_STRING32 DesktopInfo;                    // 0x078
    struct UNICODE_STRING32 ShellInfo;                      // 0x080
    struct UNICODE_STRING32 RuntimeData;                    // 0x088
    struct RTL_DRIVE_LETTER_CURDIR32 CurrentDirectores[32]; // 0x090
    uint32_t EnvironmentSize;                               // 0x290
    uint32_t EnvironmentVersion;                            // 0x294
    void* __ptr32 PackageDependencyData;                    // 0x298
    uint32_t ProcessGroupId;                                // 0x29c
    uint32_t LoaderThreads;                                 // 0x2a0
    struct UNICODE_STRING32 RedirectionDllName;             // 0x2a4
    struct UNICODE_STRING32 HeapPartitionName;              // 0x2ac
    uint64_t* __ptr32 DefaultThreadpoolCpuSetMasks;         // 0x2b4
    uint32_t DefaultThreadpoolCpuSetMaskCount;              // 0x2b8
    uint32_t DefaultThreadpoolThreadMaximum;                // 0x2bc
    uint32_t HeapMemoryTypeMask;                            // 0x2c0
    void* __ptr32 AttributeList;                            // 0x2c4
};""")

# Loader, lock, bitmap and SEH structures the PEB32/TEB32 members point to (wntdll.pdb).

_define("EXCEPTION_REGISTRATION_RECORD32", text="""
struct EXCEPTION_REGISTRATION_RECORD32
{
    struct EXCEPTION_REGISTRATION_RECORD32* __ptr32 Next;   // 0x00
    void* __ptr32 Handler;                                  // 0x04
};""")

_define("RTL_BITMAP32", text="""
struct RTL_BITMAP32
{
    uint32_t SizeOfBitMap;                                  // 0x00
    uint32_t* __ptr32 Buffer;                               // 0x04
};""")

_define("TEB_ACTIVE_FRAME32", refs=("TEB_ACTIVE_FRAME_CONTEXT32",), text="""
struct TEB_ACTIVE_FRAME32
{
    uint32_t Flags;                                         // 0x00
    struct TEB_ACTIVE_FRAME32* __ptr32 Previous;            // 0x04
    struct TEB_ACTIVE_FRAME_CONTEXT32* __ptr32 Context;     // 0x08
};""")

_define("TEB_ACTIVE_FRAME_CONTEXT32", text="""
struct TEB_ACTIVE_FRAME_CONTEXT32
{
    uint32_t Flags;                                         // 0x00
    char* __ptr32 FrameName;                                // 0x04
};""")

_define("LDR_SERVICE_TAG_RECORD32", text="""
struct LDR_SERVICE_TAG_RECORD32
{
    struct LDR_SERVICE_TAG_RECORD32* __ptr32 Next;          // 0x00
    uint32_t ServiceTag;                                    // 0x04
};""")

_define("LDRP_CSLIST32", refs=("SINGLE_LIST_ENTRY32",), text="""
struct LDRP_CSLIST32
{
    struct SINGLE_LIST_ENTRY32* __ptr32 Tail;               // 0x00
};""")

_define("SINGLE_LIST_ENTRY32", text="""
struct SINGLE_LIST_ENTRY32
{
    struct SINGLE_LIST_ENTRY32* __ptr32 Next;               // 0x00
};""")

_define("RTL_CRITICAL_SECTION32", refs=("RTL_CRITICAL_SECTION_DEBUG32",), text="""
struct RTL_CRITICAL_SECTION32
{
    struct RTL_CRITICAL_SECTION_DEBUG32* __ptr32 DebugInfo; // 0x00
    int32_t LockCount;                                      // 0x04
    int32_t RecursionCount;                                 // 0x08
    void* __ptr32 OwningThread;                             // 0x0c
    void* __ptr32 LockSemaphore;                            // 0x10
    uint32_t SpinCount;                                     // 0x14
};""")

_define("RTL_CRITICAL_SECTION_DEBUG32", needs=("LIST_ENTRY32",), refs=("RTL_CRITICAL_SECTION32",), text="""
struct RTL_CRITICAL_SECTION_DEBUG32
{
    uint16_t Type;                                          // 0x00
    uint16_t CreatorBackTraceIndex;                         // 0x02
    struct RTL_CRITICAL_SECTION32* __ptr32 CriticalSection; // 0x04
    struct LIST_ENTRY32 ProcessLocksList;                   // 0x08
    uint32_t EntryCount;                                    // 0x10
    uint32_t ContentionCount;                               // 0x14
    uint32_t Flags;                                         // 0x18
    uint16_t CreatorBackTraceIndexHigh;                     // 0x1c
    uint16_t Identifier;                                    // 0x1e
};""")

_define("LDR_DDAG_NODE32",
        needs=("LDRP_CSLIST32", "LDR_DDAG_STATE", "LIST_ENTRY32", "SINGLE_LIST_ENTRY32"), refs=("LDR_SERVICE_TAG_RECORD32",), text="""
struct LDR_DDAG_NODE32
{
    struct LIST_ENTRY32 Modules;                            // 0x00
    struct LDR_SERVICE_TAG_RECORD32* __ptr32 ServiceTagList;// 0x08
    uint32_t LoadCount;                                     // 0x0c
    uint32_t LoadWhileUnloadingCount;                       // 0x10
    uint32_t LowestLink;                                    // 0x14
    struct LDRP_CSLIST32 Dependencies;                      // 0x18
    struct LDRP_CSLIST32 IncomingDependencies;              // 0x1c
    enum LDR_DDAG_STATE State;                              // 0x20
    struct SINGLE_LIST_ENTRY32 CondenseLink;                // 0x24
    uint32_t PreorderNumber;                                // 0x28
};""")

_define("LDR_LOAD_ORDER_LINKS32", refs=("LDR_DATA_TABLE_ENTRY32",), text="""
struct LDR_LOAD_ORDER_LINKS32
{
    struct LDR_DATA_TABLE_ENTRY32* __ptr32 Flink;           // 0x00
    struct LDR_DATA_TABLE_ENTRY32* __ptr32 Blink;           // 0x04
};""")

_define("LDR_MEMORY_ORDER_LINKS32", refs=("LDR_DATA_TABLE_ENTRY32",), text="""
struct LDR_MEMORY_ORDER_LINKS32
{
    void* __ptr32 __offset(LDR_DATA_TABLE_ENTRY32, 0x8) Flink;   // 0x00
    void* __ptr32 __offset(LDR_DATA_TABLE_ENTRY32, 0x8) Blink;   // 0x04
};""")

_define("LDR_INIT_ORDER_LINKS32", refs=("LDR_DATA_TABLE_ENTRY32",), text="""
struct LDR_INIT_ORDER_LINKS32
{
    void* __ptr32 __offset(LDR_DATA_TABLE_ENTRY32, 0x10) Flink;  // 0x00
    void* __ptr32 __offset(LDR_DATA_TABLE_ENTRY32, 0x10) Blink;  // 0x04
};""")

_define("LDR_DATA_TABLE_ENTRY32", needs=(
    "LDR_LOAD_ORDER_LINKS32", "LDR_MEMORY_ORDER_LINKS32", "LDR_INIT_ORDER_LINKS32", "UNICODE_STRING32",
    "LIST_ENTRY32", "RTL_BALANCED_NODE32", "LARGE_INTEGER", "LDR_DLL_LOAD_REASON"),
        refs=("LDR_DDAG_NODE32", "_ACTIVATION_CONTEXT"), text="""
struct LDR_DATA_TABLE_ENTRY32
{
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderLinks;             // 0x00
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderLinks;         // 0x08
    struct LDR_INIT_ORDER_LINKS32 InInitializationOrderLinks;   // 0x10
    void* __ptr32 DllBase;                                      // 0x18
    void* __ptr32 EntryPoint;                                   // 0x1c
    uint32_t SizeOfImage;                                       // 0x20
    struct UNICODE_STRING32 FullDllName;                        // 0x24
    struct UNICODE_STRING32 BaseDllName;                        // 0x2c
    union
    {
        uint8_t FlagGroup[4];                                   // 0x34
        uint32_t Flags;                                         // 0x34
        struct
        {
            uint32_t PackagedBinary : 1;
            uint32_t MarkedForRemoval : 1;
            uint32_t ImageDll : 1;
            uint32_t LoadNotificationsSent : 1;
            uint32_t TelemetryEntryProcessed : 1;
            uint32_t ProcessStaticImport : 1;
            uint32_t InLegacyLists : 1;
            uint32_t InIndexes : 1;
            uint32_t ShimDll : 1;
            uint32_t InExceptionTable : 1;
            uint32_t VerifierProvider : 1;
            uint32_t ShimEngineCalloutSent : 1;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t AuxIatCopyPrivate : 1;
            uint32_t ReservedFlags3 : 1;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t ScpInExceptionTable : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ChpeImage : 1;
            uint32_t ChpeEmulatorImage : 1;
            uint32_t ReservedFlags5 : 1;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                                 // 0x38
    uint16_t TlsIndex;                                          // 0x3a
    struct LIST_ENTRY32 HashLinks;                              // 0x3c
    uint32_t TimeDateStamp;                                     // 0x44
    struct _ACTIVATION_CONTEXT* __ptr32 EntryPointActivationContext;  // 0x48
    void* __ptr32 Lock;                                         // 0x4c
    struct LDR_DDAG_NODE32* __ptr32 DdagNode;                   // 0x50
    struct LIST_ENTRY32 NodeModuleLink;                         // 0x54
    void* __ptr32 LoadContext;                                  // 0x5c
    void* __ptr32 ParentDllBase;                                // 0x60
    void* __ptr32 SwitchBackContext;                            // 0x64
    struct RTL_BALANCED_NODE32 BaseAddressIndexNode;            // 0x68
    struct RTL_BALANCED_NODE32 MappingInfoIndexNode;            // 0x74
    uint32_t OriginalBase;                                      // 0x80
    __padding uint8_t _84[4];
    union LARGE_INTEGER LoadTime;                               // 0x88
    uint32_t BaseNameHashValue;                                 // 0x90
    enum LDR_DLL_LOAD_REASON LoadReason;                        // 0x94
    uint32_t ImplicitPathOptions;                               // 0x98
    uint32_t ReferenceCount;                                    // 0x9c
    uint32_t DependentLoadFlags;                                // 0xa0
    uint8_t SigningLevel;                                       // 0xa4
    __padding uint8_t _a5[3];
    uint32_t CheckSum;                                          // 0xa8
    void* __ptr32 ActivePatchImageBase;                         // 0xac
    int32_t HotPatchState;                                      // 0xb0
    __padding uint8_t _b4[4];
};""")

_define("PEB_LDR_DATA32", needs=("LDR_LOAD_ORDER_LINKS32", "LDR_MEMORY_ORDER_LINKS32", "LDR_INIT_ORDER_LINKS32"),
        text="""
struct PEB_LDR_DATA32
{
    uint32_t Length;                                            // 0x00
    uint8_t Initialized;                                        // 0x04
    __padding uint8_t _5[3];
    void* __ptr32 SsHandle;                                     // 0x08
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderModuleList;        // 0x0c
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderModuleList;    // 0x14
    struct LDR_INIT_ORDER_LINKS32 InInitializationOrderModuleList;  // 0x1c
    void* __ptr32 EntryInProgress;                              // 0x24
    uint8_t ShutdownInProgress;                                 // 0x28
    __padding uint8_t _29[3];
    void* __ptr32 ShutdownThreadId;                             // 0x2c
};""")

_define("PEB32", needs=("LARGE_INTEGER", "ULARGE_INTEGER", "UNICODE_STRING32", "LIST_ENTRY32"),
        refs=("PEB_LDR_DATA32", "RTL_USER_PROCESS_PARAMETERS32", "RTL_CRITICAL_SECTION32", "API_SET_NAMESPACE",
              "RTL_BITMAP32"), text="""
struct PEB32
{
    uint8_t InheritedAddressSpace;                              // 0x000
    uint8_t ReadImageFileExecOptions;                           // 0x001
    uint8_t BeingDebugged;                                      // 0x002
    union
    {
        uint8_t BitField;                                       // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t IsPackagedProcess : 1;
            uint8_t IsAppContainer : 1;
            uint8_t IsProtectedProcessLight : 1;
            uint8_t IsLongPathAwareProcess : 1;
        };
    };
    void* __ptr32 Mutant;                                       // 0x004
    void* __ptr32 ImageBaseAddress;                             // 0x008
    struct PEB_LDR_DATA32* __ptr32 Ldr;                         // 0x00c
    struct RTL_USER_PROCESS_PARAMETERS32* __ptr32 ProcessParameters;  // 0x010
    void* __ptr32 SubSystemData;                                // 0x014
    void* __ptr32 ProcessHeap;                                  // 0x018
    struct RTL_CRITICAL_SECTION32* __ptr32 FastPebLock;         // 0x01c
    void* __ptr32 AtlThunkSListPtr;                             // 0x020
    void* __ptr32 IFEOKey;                                      // 0x024
    union
    {
        uint32_t CrossProcessFlags;                             // 0x028
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ProcessPreviouslyThrottled : 1;
            uint32_t ProcessCurrentlyThrottled : 1;
            uint32_t ProcessImagesHotPatched : 1;
            uint32_t ReservedBits0 : 24;
        };
    };
    union
    {
        void* __ptr32* __ptr32 KernelCallbackTable;            // 0x02c
        void* __ptr32 UserSharedInfoPtr;                        // 0x02c
    };
    uint32_t SystemReserved;                                    // 0x030
    uint32_t AtlThunkSListPtr32;                                // 0x034
    struct API_SET_NAMESPACE* __ptr32 ApiSetMap;                // 0x038
    uint32_t TlsExpansionCounter;                               // 0x03c
    struct RTL_BITMAP32* __ptr32 TlsBitmap;                     // 0x040
    uint32_t TlsBitmapBits[2];                                  // 0x044
    void* __ptr32 ReadOnlySharedMemoryBase;                     // 0x04c
    void* __ptr32 SharedData;                                   // 0x050
    void* __ptr32* __ptr32 ReadOnlyStaticServerData;            // 0x054
    void* __ptr32 AnsiCodePageData;                             // 0x058
    void* __ptr32 OemCodePageData;                              // 0x05c
    void* __ptr32 UnicodeCaseTableData;                         // 0x060
    uint32_t NumberOfProcessors;                                // 0x064
    uint32_t NtGlobalFlag;                                      // 0x068
    __padding uint8_t _6c[4];
    union LARGE_INTEGER CriticalSectionTimeout;                 // 0x070
    uint32_t HeapSegmentReserve;                                // 0x078
    uint32_t HeapSegmentCommit;                                 // 0x07c
    uint32_t HeapDeCommitTotalFreeThreshold;                    // 0x080
    uint32_t HeapDeCommitFreeBlockThreshold;                    // 0x084
    uint32_t NumberOfHeaps;                                     // 0x088
    uint32_t MaximumNumberOfHeaps;                              // 0x08c
    void* __ptr32* __ptr32 ProcessHeaps;                        // 0x090
    void* __ptr32 GdiSharedHandleTable;                         // 0x094
    void* __ptr32 ProcessStarterHelper;                         // 0x098
    uint32_t GdiDCAttributeList;                                // 0x09c
    struct RTL_CRITICAL_SECTION32* __ptr32 LoaderLock;          // 0x0a0
    uint32_t OSMajorVersion;                                    // 0x0a4
    uint32_t OSMinorVersion;                                    // 0x0a8
    uint16_t OSBuildNumber;                                     // 0x0ac
    uint16_t OSCSDVersion;                                      // 0x0ae
    uint32_t OSPlatformId;                                      // 0x0b0
    uint32_t ImageSubsystem;                                    // 0x0b4
    uint32_t ImageSubsystemMajorVersion;                        // 0x0b8
    uint32_t ImageSubsystemMinorVersion;                        // 0x0bc
    uint32_t ActiveProcessAffinityMask;                         // 0x0c0
    uint32_t GdiHandleBuffer[34];                               // 0x0c4
    void* __ptr32 PostProcessInitRoutine;                       // 0x14c
    struct RTL_BITMAP32* __ptr32 TlsExpansionBitmap;            // 0x150
    uint32_t TlsExpansionBitmapBits[32];                        // 0x154
    uint32_t SessionId;                                         // 0x1d4
    union ULARGE_INTEGER AppCompatFlags;                        // 0x1d8
    union ULARGE_INTEGER AppCompatFlagsUser;                    // 0x1e0
    void* __ptr32 pShimData;                                    // 0x1e8
    void* __ptr32 AppCompatInfo;                                // 0x1ec
    struct UNICODE_STRING32 CSDVersion;                         // 0x1f0
    void* __ptr32 ActivationContextData;                        // 0x1f8
    void* __ptr32 ProcessAssemblyStorageMap;                    // 0x1fc
    void* __ptr32 SystemDefaultActivationContextData;           // 0x200
    void* __ptr32 SystemAssemblyStorageMap;                     // 0x204
    uint32_t MinimumStackCommit;                                // 0x208
    void* __ptr32 SparePointers[2];                             // 0x20c
    void* __ptr32 PatchLoaderData;                              // 0x214
    void* __ptr32 ChpeV2ProcessInfo;                            // 0x218
    uint32_t AppModelFeatureState;                              // 0x21c
    uint32_t SpareUlongs[2];                                    // 0x220
    uint16_t ActiveCodePage;                                    // 0x228
    uint16_t OemCodePage;                                       // 0x22a
    uint16_t UseCaseMapping;                                    // 0x22c
    uint16_t UnusedNlsField;                                    // 0x22e
    void* __ptr32 WerRegistrationData;                          // 0x230
    void* __ptr32 WerShipAssertPtr;                             // 0x234
    void* __ptr32 Spare;                                        // 0x238
    void* __ptr32 pImageHeaderHash;                             // 0x23c
    union
    {
        uint32_t TracingFlags;                                  // 0x240
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    __padding uint8_t _244[4];
    uint64_t CsrServerReadOnlySharedMemoryBase;                 // 0x248
    uint32_t TppWorkerpListLock;                                // 0x250
    struct LIST_ENTRY32 TppWorkerpList;                         // 0x254
    void* __ptr32 WaitOnAddressHashTable[128];                  // 0x25c
    void* __ptr32 TelemetryCoverageHeader;                      // 0x45c
    uint32_t CloudFileFlags;                                    // 0x460
    uint32_t CloudFileDiagFlags;                                // 0x464
    char PlaceholderCompatibilityMode;                          // 0x468
    char PlaceholderCompatibilityModeReserved[7];               // 0x469
    void* __ptr32 LeapSecondData;                               // 0x470
    union
    {
        uint32_t LeapSecondFlags;                               // 0x474
        struct
        {
            uint32_t SixtySecondEnabled : 1;
            uint32_t Reserved : 31;
        };
    };
    uint32_t NtGlobalFlag2;                                     // 0x478
    __padding uint8_t _47c[4];
    uint64_t ExtendedFeatureDisableMask;                        // 0x480
    void* __ptr32 Win32ClientProcInfo;                          // 0x488
    __padding uint8_t _48c[4];
};""")

_define("ACTIVATION_CONTEXT_STACK32", needs=("LIST_ENTRY32",), text="""
struct ACTIVATION_CONTEXT_STACK32
{
    void* __ptr32 ActiveFrame;                                  // 0x00
    struct LIST_ENTRY32 FrameListCache;                         // 0x04
    uint32_t Flags;                                             // 0x0c
    uint32_t NextCookieSequenceNumber;                          // 0x10
    uint32_t StackId;                                           // 0x14
};""")

_define("GDI_TEB_BATCH32", """
struct GDI_TEB_BATCH32
{
    uint32_t Offset : 30;
    uint32_t InProcessing : 1;
    uint32_t HasRenderingCommand : 1;
    uint32_t HDC;                                               // 0x04
    uint32_t Buffer[310];                                       // 0x08
};""")

_define("TEB32", needs=("NT_TIB32", "CLIENT_ID32", "ACTIVATION_CONTEXT_STACK32", "GDI_TEB_BATCH32",
                        "UNICODE_STRING32", "LIST_ENTRY32", "GUID", "PROCESSOR_NUMBER", "GROUP_AFFINITY32"),
        refs=("PEB32", "TEB_ACTIVE_FRAME32"), text="""
struct TEB32
{
    struct NT_TIB32 NtTib;                                      // 0x0000
    void* __ptr32 EnvironmentPointer;                           // 0x001c
    struct CLIENT_ID32 ClientId;                                // 0x0020
    void* __ptr32 ActiveRpcHandle;                              // 0x0028
    void* __ptr32* __ptr32 ThreadLocalStoragePointer;          // 0x002c
    struct PEB32* __ptr32 ProcessEnvironmentBlock;              // 0x0030
    uint32_t LastErrorValue;                                    // 0x0034
    uint32_t CountOfOwnedCriticalSections;                      // 0x0038
    void* __ptr32 CsrClientThread;                              // 0x003c
    void* __ptr32 Win32ThreadInfo;                              // 0x0040
    uint32_t User32Reserved[26];                                // 0x0044
    uint32_t UserReserved[5];                                   // 0x00ac
    void* __ptr32 WOW32Reserved;                                // 0x00c0
    uint32_t CurrentLocale;                                     // 0x00c4
    uint32_t FpSoftwareStatusRegister;                          // 0x00c8
    void* __ptr32 ReservedForDebuggerInstrumentation[16];       // 0x00cc
    void* __ptr32 SystemReserved1[21];                          // 0x010c
    void* __ptr32 HeapFlsData;                                  // 0x0160
    uint32_t RngState[4];                                       // 0x0164
    char PlaceholderCompatibilityMode;                          // 0x0174
    uint8_t PlaceholderHydrationAlwaysExplicit;                 // 0x0175
    char PlaceholderReserved[10];                               // 0x0176
    uint32_t ProxiedProcessId;                                  // 0x0180
    struct ACTIVATION_CONTEXT_STACK32 _ActivationStack;         // 0x0184
    uint8_t WorkingOnBehalfTicket[8];                           // 0x019c
    int32_t ExceptionCode;                                      // 0x01a4
    struct ACTIVATION_CONTEXT_STACK32* __ptr32 ActivationContextStackPointer;  // 0x01a8
    uint32_t InstrumentationCallbackSp;                         // 0x01ac
    uint32_t InstrumentationCallbackPreviousPc;                 // 0x01b0
    uint32_t InstrumentationCallbackPreviousSp;                 // 0x01b4
    uint8_t InstrumentationCallbackDisabled;                    // 0x01b8
    uint8_t SpareBytes[23];                                     // 0x01b9
    uint32_t TxFsContext;                                       // 0x01d0
    struct GDI_TEB_BATCH32 GdiTebBatch;                         // 0x01d4
    struct CLIENT_ID32 RealClientId;                            // 0x06b4
    void* __ptr32 GdiCachedProcessHandle;                       // 0x06bc
    uint32_t GdiClientPID;                                      // 0x06c0
    uint32_t GdiClientTID;                                      // 0x06c4
    void* __ptr32 GdiThreadLocalInfo;                           // 0x06c8
    uint32_t Win32ClientInfo[62];                               // 0x06cc
    void* __ptr32 glDispatchTable[233];                         // 0x07c4
    uint32_t glReserved1[29];                                   // 0x0b68
    void* __ptr32 glReserved2;                                  // 0x0bdc
    void* __ptr32 glSectionInfo;                                // 0x0be0
    void* __ptr32 glSection;                                    // 0x0be4
    void* __ptr32 glTable;                                      // 0x0be8
    void* __ptr32 glCurrentRC;                                  // 0x0bec
    void* __ptr32 glContext;                                    // 0x0bf0
    uint32_t LastStatusValue;                                   // 0x0bf4
    struct UNICODE_STRING32 StaticUnicodeString;                // 0x0bf8
    wchar16 StaticUnicodeBuffer[261];                           // 0x0c00
    __padding uint8_t _e0a[2];
    void* __ptr32 DeallocationStack;                            // 0x0e0c
    void* __ptr32 TlsSlots[64];                                 // 0x0e10
    struct LIST_ENTRY32 TlsLinks;                               // 0x0f10
    void* __ptr32 Vdm;                                          // 0x0f18
    void* __ptr32 ReservedForNtRpc;                             // 0x0f1c
    void* __ptr32 DbgSsReserved[2];                             // 0x0f20
    uint32_t HardErrorMode;                                     // 0x0f28
    void* __ptr32 Instrumentation[9];                           // 0x0f2c
    struct GUID ActivityId;                                     // 0x0f50
    void* __ptr32 SubProcessTag;                                // 0x0f60
    void* __ptr32 PerflibData;                                  // 0x0f64
    void* __ptr32 EtwTraceData;                                 // 0x0f68
    void* __ptr32 WinSockData;                                  // 0x0f6c
    uint32_t GdiBatchCount;                                     // 0x0f70
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;          // 0x0f74
        uint32_t IdealProcessorValue;                           // 0x0f74
        struct
        {
            uint8_t ReservedPad0;                               // 0x0f74
            uint8_t ReservedPad1;                               // 0x0f75
            uint8_t ReservedPad2;                               // 0x0f76
            uint8_t IdealProcessor;                             // 0x0f77
        };
    };
    uint32_t GuaranteedStackBytes;                              // 0x0f78
    void* __ptr32 ReservedForPerf;                              // 0x0f7c
    void* __ptr32 ReservedForOle;                               // 0x0f80
    uint32_t WaitingOnLoaderLock;                               // 0x0f84
    void* __ptr32 SavedPriorityState;                           // 0x0f88
    uint32_t ReservedForCodeCoverage;                           // 0x0f8c
    void* __ptr32 ThreadPoolData;                               // 0x0f90
    void* __ptr32* __ptr32 TlsExpansionSlots;                   // 0x0f94
    uint32_t MuiGeneration;                                     // 0x0f98
    uint32_t IsImpersonating;                                   // 0x0f9c
    void* __ptr32 NlsCache;                                     // 0x0fa0
    void* __ptr32 pShimData;                                    // 0x0fa4
    uint32_t HeapData;                                          // 0x0fa8
    void* __ptr32 CurrentTransactionHandle;                     // 0x0fac
    struct TEB_ACTIVE_FRAME32* __ptr32 ActiveFrame;             // 0x0fb0
    void* __ptr32 FlsData;                                      // 0x0fb4
    void* __ptr32 PreferredLanguages;                           // 0x0fb8
    void* __ptr32 UserPrefLanguages;                            // 0x0fbc
    void* __ptr32 MergedPrefLanguages;                          // 0x0fc0
    uint32_t MuiImpersonation;                                  // 0x0fc4
    union
    {
        uint16_t CrossTebFlags;                                 // 0x0fc8
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                                  // 0x0fca
        struct
        {
            uint16_t SafeThunkCall : 1;
            uint16_t InDebugPrint : 1;
            uint16_t HasFiberData : 1;
            uint16_t SkipThreadAttach : 1;
            uint16_t WerInShipAssertCode : 1;
            uint16_t RanProcessInit : 1;
            uint16_t ClonedThread : 1;
            uint16_t SuppressDebugMsg : 1;
            uint16_t DisableUserStackWalk : 1;
            uint16_t RtlExceptionAttached : 1;
            uint16_t InitialThread : 1;
            uint16_t SessionAware : 1;
            uint16_t LoadOwner : 1;
            uint16_t LoaderWorker : 1;
            uint16_t SkipLoaderInit : 1;
            uint16_t SkipFileAPIBrokering : 1;
        };
    };
    void* __ptr32 TxnScopeEnterCallback;                        // 0x0fcc
    void* __ptr32 TxnScopeExitCallback;                         // 0x0fd0
    void* __ptr32 TxnScopeContext;                              // 0x0fd4
    uint32_t LockCount;                                         // 0x0fd8
    int32_t WowTebOffset;                                       // 0x0fdc
    void* __ptr32 ResourceRetValue;                             // 0x0fe0
    void* __ptr32 ReservedForWdf;                               // 0x0fe4
    uint64_t ReservedForCrt;                                    // 0x0fe8
    struct GUID EffectiveContainerId;                           // 0x0ff0
    uint64_t LastSleepCounter;                                  // 0x1000
    uint32_t SpinCallCount;                                     // 0x1008
    __padding uint8_t _100c[4];
    uint64_t ExtendedFeatureDisableMask;                        // 0x1010
    void* __ptr32 SchedulerSharedDataSlot;                      // 0x1018
    void* __ptr32 HeapWalkContext;                              // 0x101c
    struct GROUP_AFFINITY32 PrimaryGroupAffinity;               // 0x1020
    uint32_t Rcu[2];                                            // 0x102c
    __padding uint8_t _1034[4];
};""")

# =========================================================================== 64-bit structures

_define("LIST_ENTRY64", """
struct LIST_ENTRY64
{
    struct LIST_ENTRY64* __ptr64 Flink;                     // 0x00
    struct LIST_ENTRY64* __ptr64 Blink;                     // 0x08
};""")

_define("UNICODE_STRING64", """
struct UNICODE_STRING64
{
    uint16_t Length;                                        // 0x00
    uint16_t MaximumLength;                                 // 0x02
    __padding uint8_t _4[4];
    wchar16* __ptr64 Buffer;                                // 0x08
};""")

_define("STRING64", """
struct STRING64
{
    uint16_t Length;                                        // 0x00
    uint16_t MaximumLength;                                 // 0x02
    __padding uint8_t _4[4];
    char* __ptr64 Buffer;                                   // 0x08
};""")

_define("CLIENT_ID64", """
struct CLIENT_ID64
{
    void* __ptr64 UniqueProcess;                            // 0x00
    void* __ptr64 UniqueThread;                             // 0x08
};""")

_define("NT_TIB64", refs=("EXCEPTION_REGISTRATION_RECORD64", "TEB64"), text="""
struct NT_TIB64
{
    struct EXCEPTION_REGISTRATION_RECORD64* __ptr64 ExceptionList;  // 0x00
    void* __ptr64 StackBase;                                // 0x08
    void* __ptr64 StackLimit;                               // 0x10
    void* __ptr64 SubSystemTib;                             // 0x18
    union
    {
        void* __ptr64 FiberData;                            // 0x20
        uint32_t Version;                                   // 0x20
    };
    void* __ptr64 ArbitraryUserPointer;                     // 0x28
    struct TEB64* __ptr64 Self;                             // 0x30
};""")

_define("GROUP_AFFINITY64", """
struct GROUP_AFFINITY64
{
    uint64_t Mask;                                          // 0x00
    uint16_t Group;                                         // 0x08
    uint16_t Reserved[3];                                   // 0x0a
};""")

_define("RTL_BALANCED_NODE64", """
struct RTL_BALANCED_NODE64
{
    union
    {
        struct RTL_BALANCED_NODE64* __ptr64 Children[2];    // 0x00
        struct
        {
            struct RTL_BALANCED_NODE64* __ptr64 Left;       // 0x00
            struct RTL_BALANCED_NODE64* __ptr64 Right;      // 0x08
        };
    };
    union
    {
        struct
        {
            uint8_t Red : 1;
        };
        struct
        {
            uint8_t Balance : 2;
        };
        uint64_t ParentValue;                               // 0x10
    };
};""")

_define("CURDIR64", needs=("UNICODE_STRING64",), text="""
struct CURDIR64
{
    struct UNICODE_STRING64 DosPath;                        // 0x00
    void* __ptr64 Handle;                                   // 0x10
};""")

_define("RTL_DRIVE_LETTER_CURDIR64", needs=("STRING64",), text="""
struct RTL_DRIVE_LETTER_CURDIR64
{
    uint16_t Flags;                                         // 0x00
    uint16_t Length;                                        // 0x02
    uint32_t TimeStamp;                                     // 0x04
    struct STRING64 DosPath;                                // 0x08
};""")

_define("RTL_USER_PROCESS_PARAMETERS64", needs=("CURDIR64", "UNICODE_STRING64", "RTL_DRIVE_LETTER_CURDIR64"),
        text="""
struct RTL_USER_PROCESS_PARAMETERS64
{
    uint32_t MaximumLength;                                 // 0x000
    uint32_t Length;                                        // 0x004
    uint32_t Flags;                                         // 0x008
    uint32_t DebugFlags;                                    // 0x00c
    void* __ptr64 ConsoleHandle;                            // 0x010
    uint32_t ConsoleFlags;                                  // 0x018
    __padding uint8_t _1c[4];
    void* __ptr64 StandardInput;                            // 0x020
    void* __ptr64 StandardOutput;                           // 0x028
    void* __ptr64 StandardError;                            // 0x030
    struct CURDIR64 CurrentDirectory;                       // 0x038
    struct UNICODE_STRING64 DllPath;                        // 0x050
    struct UNICODE_STRING64 ImagePathName;                  // 0x060
    struct UNICODE_STRING64 CommandLine;                    // 0x070
    void* __ptr64 Environment;                              // 0x080
    uint32_t StartingX;                                     // 0x088
    uint32_t StartingY;                                     // 0x08c
    uint32_t CountX;                                        // 0x090
    uint32_t CountY;                                        // 0x094
    uint32_t CountCharsX;                                   // 0x098
    uint32_t CountCharsY;                                   // 0x09c
    uint32_t FillAttribute;                                 // 0x0a0
    uint32_t WindowFlags;                                   // 0x0a4
    uint32_t ShowWindowFlags;                               // 0x0a8
    __padding uint8_t _ac[4];
    struct UNICODE_STRING64 WindowTitle;                    // 0x0b0
    struct UNICODE_STRING64 DesktopInfo;                    // 0x0c0
    struct UNICODE_STRING64 ShellInfo;                      // 0x0d0
    struct UNICODE_STRING64 RuntimeData;                    // 0x0e0
    struct RTL_DRIVE_LETTER_CURDIR64 CurrentDirectores[32]; // 0x0f0
    uint64_t EnvironmentSize;                               // 0x3f0
    uint64_t EnvironmentVersion;                            // 0x3f8
    void* __ptr64 PackageDependencyData;                    // 0x400
    uint32_t ProcessGroupId;                                // 0x408
    uint32_t LoaderThreads;                                 // 0x40c
    struct UNICODE_STRING64 RedirectionDllName;             // 0x410
    struct UNICODE_STRING64 HeapPartitionName;              // 0x420
    uint64_t* __ptr64 DefaultThreadpoolCpuSetMasks;         // 0x430
    uint32_t DefaultThreadpoolCpuSetMaskCount;              // 0x438
    uint32_t DefaultThreadpoolThreadMaximum;                // 0x43c
    uint32_t HeapMemoryTypeMask;                            // 0x440
    __padding uint8_t _444[4];
    void* __ptr64 AttributeList;                            // 0x448
};""")

# Loader, lock, bitmap and SEH structures the PEB64/TEB64 members point to (ntkrnlmp.pdb).

_define("EXCEPTION_REGISTRATION_RECORD64", text="""
struct EXCEPTION_REGISTRATION_RECORD64
{
    struct EXCEPTION_REGISTRATION_RECORD64* __ptr64 Next;   // 0x00
    void* __ptr64 Handler;                                  // 0x08
};""")

_define("RTL_BITMAP64", text="""
struct RTL_BITMAP64
{
    uint32_t SizeOfBitMap;                                  // 0x00
    __padding uint8_t _4[4];
    uint32_t* __ptr64 Buffer;                               // 0x08
};""")

_define("TEB_ACTIVE_FRAME64", refs=("TEB_ACTIVE_FRAME_CONTEXT64",), text="""
struct TEB_ACTIVE_FRAME64
{
    uint32_t Flags;                                         // 0x00
    __padding uint8_t _4[4];
    struct TEB_ACTIVE_FRAME64* __ptr64 Previous;            // 0x08
    struct TEB_ACTIVE_FRAME_CONTEXT64* __ptr64 Context;     // 0x10
};""")

_define("TEB_ACTIVE_FRAME_CONTEXT64", text="""
struct TEB_ACTIVE_FRAME_CONTEXT64
{
    uint32_t Flags;                                         // 0x00
    __padding uint8_t _4[4];
    char* __ptr64 FrameName;                                // 0x08
};""")

_define("LDR_SERVICE_TAG_RECORD64", text="""
struct LDR_SERVICE_TAG_RECORD64
{
    struct LDR_SERVICE_TAG_RECORD64* __ptr64 Next;          // 0x00
    uint32_t ServiceTag;                                    // 0x08
    __padding uint8_t _c[4];
};""")

_define("LDRP_CSLIST64", refs=("SINGLE_LIST_ENTRY64",), text="""
struct LDRP_CSLIST64
{
    struct SINGLE_LIST_ENTRY64* __ptr64 Tail;               // 0x00
};""")

_define("SINGLE_LIST_ENTRY64", text="""
struct SINGLE_LIST_ENTRY64
{
    struct SINGLE_LIST_ENTRY64* __ptr64 Next;               // 0x00
};""")

_define("RTL_CRITICAL_SECTION64", refs=("RTL_CRITICAL_SECTION_DEBUG64",), text="""
struct RTL_CRITICAL_SECTION64
{
    struct RTL_CRITICAL_SECTION_DEBUG64* __ptr64 DebugInfo; // 0x00
    int32_t LockCount;                                      // 0x08
    int32_t RecursionCount;                                 // 0x0c
    void* __ptr64 OwningThread;                             // 0x10
    void* __ptr64 LockSemaphore;                            // 0x18
    uint64_t SpinCount;                                     // 0x20
};""")

_define("RTL_CRITICAL_SECTION_DEBUG64", needs=("LIST_ENTRY64",), refs=("RTL_CRITICAL_SECTION64",), text="""
struct RTL_CRITICAL_SECTION_DEBUG64
{
    uint16_t Type;                                          // 0x00
    uint16_t CreatorBackTraceIndex;                         // 0x02
    __padding uint8_t _4[4];
    struct RTL_CRITICAL_SECTION64* __ptr64 CriticalSection; // 0x08
    struct LIST_ENTRY64 ProcessLocksList;                   // 0x10
    uint32_t EntryCount;                                    // 0x20
    uint32_t ContentionCount;                               // 0x24
    uint32_t Flags;                                         // 0x28
    uint16_t CreatorBackTraceIndexHigh;                     // 0x2c
    uint16_t Identifier;                                    // 0x2e
};""")

_define("LDR_DDAG_NODE64",
        needs=("LDRP_CSLIST64", "LDR_DDAG_STATE", "LIST_ENTRY64", "SINGLE_LIST_ENTRY64"), refs=("LDR_SERVICE_TAG_RECORD64",), text="""
struct LDR_DDAG_NODE64
{
    struct LIST_ENTRY64 Modules;                            // 0x00
    struct LDR_SERVICE_TAG_RECORD64* __ptr64 ServiceTagList;// 0x10
    uint32_t LoadCount;                                     // 0x18
    uint32_t LoadWhileUnloadingCount;                       // 0x1c
    uint32_t LowestLink;                                    // 0x20
    __padding uint8_t _24[4];
    struct LDRP_CSLIST64 Dependencies;                      // 0x28
    struct LDRP_CSLIST64 IncomingDependencies;              // 0x30
    enum LDR_DDAG_STATE State;                              // 0x38
    __padding uint8_t _3c[4];
    struct SINGLE_LIST_ENTRY64 CondenseLink;                // 0x40
    uint32_t PreorderNumber;                                // 0x48
    __padding uint8_t _4c[4];
};""")

_define("LDR_LOAD_ORDER_LINKS64", refs=("LDR_DATA_TABLE_ENTRY64",), text="""
struct LDR_LOAD_ORDER_LINKS64
{
    struct LDR_DATA_TABLE_ENTRY64* __ptr64 Flink;           // 0x00
    struct LDR_DATA_TABLE_ENTRY64* __ptr64 Blink;           // 0x08
};""")

_define("LDR_MEMORY_ORDER_LINKS64", refs=("LDR_DATA_TABLE_ENTRY64",), text="""
struct LDR_MEMORY_ORDER_LINKS64
{
    void* __ptr64 __offset(LDR_DATA_TABLE_ENTRY64, 0x10) Flink;  // 0x00
    void* __ptr64 __offset(LDR_DATA_TABLE_ENTRY64, 0x10) Blink;  // 0x08
};""")

_define("LDR_INIT_ORDER_LINKS64", refs=("LDR_DATA_TABLE_ENTRY64",), text="""
struct LDR_INIT_ORDER_LINKS64
{
    void* __ptr64 __offset(LDR_DATA_TABLE_ENTRY64, 0x20) Flink;  // 0x00
    void* __ptr64 __offset(LDR_DATA_TABLE_ENTRY64, 0x20) Blink;  // 0x08
};""")

_define("LDR_DATA_TABLE_ENTRY64", needs=(
    "LDR_LOAD_ORDER_LINKS64", "LDR_MEMORY_ORDER_LINKS64", "LDR_INIT_ORDER_LINKS64", "UNICODE_STRING64",
    "LIST_ENTRY64", "RTL_BALANCED_NODE64", "LARGE_INTEGER", "LDR_DLL_LOAD_REASON"),
        refs=("LDR_DDAG_NODE64", "_ACTIVATION_CONTEXT"), text="""
struct LDR_DATA_TABLE_ENTRY64
{
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderLinks;             // 0x000
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderLinks;         // 0x010
    struct LDR_INIT_ORDER_LINKS64 InInitializationOrderLinks;   // 0x020
    void* __ptr64 DllBase;                                      // 0x030
    void* __ptr64 EntryPoint;                                   // 0x038
    uint32_t SizeOfImage;                                       // 0x040
    __padding uint8_t _44[4];
    struct UNICODE_STRING64 FullDllName;                        // 0x048
    struct UNICODE_STRING64 BaseDllName;                        // 0x058
    union
    {
        uint8_t FlagGroup[4];                                   // 0x068
        uint32_t Flags;                                         // 0x068
        struct
        {
            uint32_t PackagedBinary : 1;
            uint32_t MarkedForRemoval : 1;
            uint32_t ImageDll : 1;
            uint32_t LoadNotificationsSent : 1;
            uint32_t TelemetryEntryProcessed : 1;
            uint32_t ProcessStaticImport : 1;
            uint32_t InLegacyLists : 1;
            uint32_t InIndexes : 1;
            uint32_t ShimDll : 1;
            uint32_t InExceptionTable : 1;
            uint32_t VerifierProvider : 1;
            uint32_t ShimEngineCalloutSent : 1;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t AuxIatCopyPrivate : 1;
            uint32_t ReservedFlags3 : 1;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t ScpInExceptionTable : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ChpeImage : 1;
            uint32_t ChpeEmulatorImage : 1;
            uint32_t ReservedFlags5 : 1;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                                 // 0x06c
    uint16_t TlsIndex;                                          // 0x06e
    struct LIST_ENTRY64 HashLinks;                              // 0x070
    uint32_t TimeDateStamp;                                     // 0x080
    __padding uint8_t _84[4];
    struct _ACTIVATION_CONTEXT* __ptr64 EntryPointActivationContext;  // 0x088
    void* __ptr64 Lock;                                         // 0x090
    struct LDR_DDAG_NODE64* __ptr64 DdagNode;                   // 0x098
    struct LIST_ENTRY64 NodeModuleLink;                         // 0x0a0
    void* __ptr64 LoadContext;                                  // 0x0b0
    void* __ptr64 ParentDllBase;                                // 0x0b8
    void* __ptr64 SwitchBackContext;                            // 0x0c0
    struct RTL_BALANCED_NODE64 BaseAddressIndexNode;            // 0x0c8
    struct RTL_BALANCED_NODE64 MappingInfoIndexNode;            // 0x0e0
    uint64_t OriginalBase;                                      // 0x0f8
    union LARGE_INTEGER LoadTime;                               // 0x100
    uint32_t BaseNameHashValue;                                 // 0x108
    enum LDR_DLL_LOAD_REASON LoadReason;                        // 0x10c
    uint32_t ImplicitPathOptions;                               // 0x110
    uint32_t ReferenceCount;                                    // 0x114
    uint32_t DependentLoadFlags;                                // 0x118
    uint8_t SigningLevel;                                       // 0x11c
    __padding uint8_t _11d[3];
    uint32_t CheckSum;                                          // 0x120
    __padding uint8_t _124[4];
    void* __ptr64 ActivePatchImageBase;                         // 0x128
    int32_t HotPatchState;                                      // 0x130
    __padding uint8_t _134[4];
};""")

_define("PEB_LDR_DATA64", needs=("LDR_LOAD_ORDER_LINKS64", "LDR_MEMORY_ORDER_LINKS64", "LDR_INIT_ORDER_LINKS64"),
        text="""
struct PEB_LDR_DATA64
{
    uint32_t Length;                                            // 0x00
    uint8_t Initialized;                                        // 0x04
    __padding uint8_t _5[3];
    void* __ptr64 SsHandle;                                     // 0x08
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderModuleList;        // 0x10
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderModuleList;    // 0x20
    struct LDR_INIT_ORDER_LINKS64 InInitializationOrderModuleList;  // 0x30
    void* __ptr64 EntryInProgress;                              // 0x40
    uint8_t ShutdownInProgress;                                 // 0x48
    __padding uint8_t _49[7];
    void* __ptr64 ShutdownThreadId;                             // 0x50
};""")

_define("PEB64", needs=("LARGE_INTEGER", "ULARGE_INTEGER", "UNICODE_STRING64", "LIST_ENTRY64"),
        refs=("PEB_LDR_DATA64", "RTL_USER_PROCESS_PARAMETERS64", "RTL_CRITICAL_SECTION64", "API_SET_NAMESPACE",
              "RTL_BITMAP64"), text="""
struct PEB64
{
    uint8_t InheritedAddressSpace;                              // 0x000
    uint8_t ReadImageFileExecOptions;                           // 0x001
    uint8_t BeingDebugged;                                      // 0x002
    union
    {
        uint8_t BitField;                                       // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t IsPackagedProcess : 1;
            uint8_t IsAppContainer : 1;
            uint8_t IsProtectedProcessLight : 1;
            uint8_t IsLongPathAwareProcess : 1;
        };
    };
    uint8_t Padding0[4];                                        // 0x004
    void* __ptr64 Mutant;                                       // 0x008
    void* __ptr64 ImageBaseAddress;                             // 0x010
    struct PEB_LDR_DATA64* __ptr64 Ldr;                         // 0x018
    struct RTL_USER_PROCESS_PARAMETERS64* __ptr64 ProcessParameters;  // 0x020
    void* __ptr64 SubSystemData;                                // 0x028
    void* __ptr64 ProcessHeap;                                  // 0x030
    struct RTL_CRITICAL_SECTION64* __ptr64 FastPebLock;         // 0x038
    void* __ptr64 AtlThunkSListPtr;                             // 0x040
    void* __ptr64 IFEOKey;                                      // 0x048
    union
    {
        uint32_t CrossProcessFlags;                             // 0x050
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ProcessPreviouslyThrottled : 1;
            uint32_t ProcessCurrentlyThrottled : 1;
            uint32_t ProcessImagesHotPatched : 1;
            uint32_t ReservedBits0 : 24;
        };
    };
    uint8_t Padding1[4];                                        // 0x054
    union
    {
        void* __ptr64* __ptr64 KernelCallbackTable;            // 0x058
        void* __ptr64 UserSharedInfoPtr;                        // 0x058
    };
    uint32_t SystemReserved;                                    // 0x060
    uint32_t AtlThunkSListPtr32;                                // 0x064
    struct API_SET_NAMESPACE* __ptr64 ApiSetMap;                // 0x068
    uint32_t TlsExpansionCounter;                               // 0x070
    uint8_t Padding2[4];                                        // 0x074
    struct RTL_BITMAP64* __ptr64 TlsBitmap;                     // 0x078
    uint32_t TlsBitmapBits[2];                                  // 0x080
    void* __ptr64 ReadOnlySharedMemoryBase;                     // 0x088
    void* __ptr64 SharedData;                                   // 0x090
    void* __ptr64* __ptr64 ReadOnlyStaticServerData;            // 0x098
    void* __ptr64 AnsiCodePageData;                             // 0x0a0
    void* __ptr64 OemCodePageData;                              // 0x0a8
    void* __ptr64 UnicodeCaseTableData;                         // 0x0b0
    uint32_t NumberOfProcessors;                                // 0x0b8
    uint32_t NtGlobalFlag;                                      // 0x0bc
    union LARGE_INTEGER CriticalSectionTimeout;                 // 0x0c0
    uint64_t HeapSegmentReserve;                                // 0x0c8
    uint64_t HeapSegmentCommit;                                 // 0x0d0
    uint64_t HeapDeCommitTotalFreeThreshold;                    // 0x0d8
    uint64_t HeapDeCommitFreeBlockThreshold;                    // 0x0e0
    uint32_t NumberOfHeaps;                                     // 0x0e8
    uint32_t MaximumNumberOfHeaps;                              // 0x0ec
    void* __ptr64* __ptr64 ProcessHeaps;                        // 0x0f0
    void* __ptr64 GdiSharedHandleTable;                         // 0x0f8
    void* __ptr64 ProcessStarterHelper;                         // 0x100
    uint32_t GdiDCAttributeList;                                // 0x108
    uint8_t Padding3[4];                                        // 0x10c
    struct RTL_CRITICAL_SECTION64* __ptr64 LoaderLock;          // 0x110
    uint32_t OSMajorVersion;                                    // 0x118
    uint32_t OSMinorVersion;                                    // 0x11c
    uint16_t OSBuildNumber;                                     // 0x120
    uint16_t OSCSDVersion;                                      // 0x122
    uint32_t OSPlatformId;                                      // 0x124
    uint32_t ImageSubsystem;                                    // 0x128
    uint32_t ImageSubsystemMajorVersion;                        // 0x12c
    uint32_t ImageSubsystemMinorVersion;                        // 0x130
    uint8_t Padding4[4];                                        // 0x134
    uint64_t ActiveProcessAffinityMask;                         // 0x138
    uint32_t GdiHandleBuffer[60];                               // 0x140
    void* __ptr64 PostProcessInitRoutine;                       // 0x230
    struct RTL_BITMAP64* __ptr64 TlsExpansionBitmap;            // 0x238
    uint32_t TlsExpansionBitmapBits[32];                        // 0x240
    uint32_t SessionId;                                         // 0x2c0
    uint8_t Padding5[4];                                        // 0x2c4
    union ULARGE_INTEGER AppCompatFlags;                        // 0x2c8
    union ULARGE_INTEGER AppCompatFlagsUser;                    // 0x2d0
    void* __ptr64 pShimData;                                    // 0x2d8
    void* __ptr64 AppCompatInfo;                                // 0x2e0
    struct UNICODE_STRING64 CSDVersion;                         // 0x2e8
    void* __ptr64 ActivationContextData;                        // 0x2f8
    void* __ptr64 ProcessAssemblyStorageMap;                    // 0x300
    void* __ptr64 SystemDefaultActivationContextData;           // 0x308
    void* __ptr64 SystemAssemblyStorageMap;                     // 0x310
    uint64_t MinimumStackCommit;                                // 0x318
    void* __ptr64 SparePointers[2];                             // 0x320
    void* __ptr64 PatchLoaderData;                              // 0x330
    void* __ptr64 ChpeV2ProcessInfo;                            // 0x338
    uint32_t AppModelFeatureState;                              // 0x340
    uint32_t SpareUlongs[2];                                    // 0x344
    uint16_t ActiveCodePage;                                    // 0x34c
    uint16_t OemCodePage;                                       // 0x34e
    uint16_t UseCaseMapping;                                    // 0x350
    uint16_t UnusedNlsField;                                    // 0x352
    __padding uint8_t _354[4];
    void* __ptr64 WerRegistrationData;                          // 0x358
    void* __ptr64 WerShipAssertPtr;                             // 0x360
    void* __ptr64 EcCodeBitMap;                                 // 0x368
    void* __ptr64 pImageHeaderHash;                             // 0x370
    union
    {
        uint32_t TracingFlags;                                  // 0x378
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    uint8_t Padding6[4];                                        // 0x37c
    uint64_t CsrServerReadOnlySharedMemoryBase;                 // 0x380
    uint64_t TppWorkerpListLock;                                // 0x388
    struct LIST_ENTRY64 TppWorkerpList;                         // 0x390
    void* __ptr64 WaitOnAddressHashTable[128];                  // 0x3a0
    void* __ptr64 TelemetryCoverageHeader;                      // 0x7a0
    uint32_t CloudFileFlags;                                    // 0x7a8
    uint32_t CloudFileDiagFlags;                                // 0x7ac
    char PlaceholderCompatibilityMode;                          // 0x7b0
    char PlaceholderCompatibilityModeReserved[7];               // 0x7b1
    void* __ptr64 LeapSecondData;                               // 0x7b8
    union
    {
        uint32_t LeapSecondFlags;                               // 0x7c0
        struct
        {
            uint32_t SixtySecondEnabled : 1;
            uint32_t Reserved : 31;
        };
    };
    uint32_t NtGlobalFlag2;                                     // 0x7c4
    uint64_t ExtendedFeatureDisableMask;                        // 0x7c8
    void* __ptr64 Win32ClientProcInfo;                          // 0x7d0
};""")

_define("ACTIVATION_CONTEXT_STACK64", needs=("LIST_ENTRY64",), text="""
struct ACTIVATION_CONTEXT_STACK64
{
    void* __ptr64 ActiveFrame;                                  // 0x00
    struct LIST_ENTRY64 FrameListCache;                         // 0x08
    uint32_t Flags;                                             // 0x18
    uint32_t NextCookieSequenceNumber;                          // 0x1c
    uint32_t StackId;                                           // 0x20
    __padding uint8_t _24[4];
};""")

_define("GDI_TEB_BATCH64", """
struct GDI_TEB_BATCH64
{
    uint32_t Offset : 30;
    uint32_t InProcessing : 1;
    uint32_t HasRenderingCommand : 1;
    __padding uint8_t _4[4];
    uint64_t HDC;                                               // 0x08
    uint32_t Buffer[310];                                       // 0x10
};""")

_define("TEB64", needs=("NT_TIB64", "CLIENT_ID64", "ACTIVATION_CONTEXT_STACK64", "GDI_TEB_BATCH64",
                        "UNICODE_STRING64", "LIST_ENTRY64", "GUID", "PROCESSOR_NUMBER", "GROUP_AFFINITY64"),
        refs=("PEB64", "TEB_ACTIVE_FRAME64"), text="""
struct TEB64
{
    struct NT_TIB64 NtTib;                                      // 0x0000
    void* __ptr64 EnvironmentPointer;                           // 0x0038
    struct CLIENT_ID64 ClientId;                                // 0x0040
    void* __ptr64 ActiveRpcHandle;                              // 0x0050
    void* __ptr64* __ptr64 ThreadLocalStoragePointer;          // 0x0058
    struct PEB64* __ptr64 ProcessEnvironmentBlock;              // 0x0060
    uint32_t LastErrorValue;                                    // 0x0068
    uint32_t CountOfOwnedCriticalSections;                      // 0x006c
    void* __ptr64 CsrClientThread;                              // 0x0070
    void* __ptr64 Win32ThreadInfo;                              // 0x0078
    uint32_t User32Reserved[26];                                // 0x0080
    uint32_t UserReserved[5];                                   // 0x00e8
    __padding uint8_t _fc[4];
    void* __ptr64 WOW32Reserved;                                // 0x0100
    uint32_t CurrentLocale;                                     // 0x0108
    uint32_t FpSoftwareStatusRegister;                          // 0x010c
    void* __ptr64 ReservedForDebuggerInstrumentation[16];       // 0x0110
    void* __ptr64 SystemReserved1[25];                          // 0x0190
    void* __ptr64 HeapFlsData;                                  // 0x0258
    uint64_t RngState[4];                                       // 0x0260
    char PlaceholderCompatibilityMode;                          // 0x0280
    uint8_t PlaceholderHydrationAlwaysExplicit;                 // 0x0281
    char PlaceholderReserved[10];                               // 0x0282
    uint32_t ProxiedProcessId;                                  // 0x028c
    struct ACTIVATION_CONTEXT_STACK64 _ActivationStack;         // 0x0290
    uint8_t WorkingOnBehalfTicket[8];                           // 0x02b8
    int32_t ExceptionCode;                                      // 0x02c0
    uint8_t Padding0[4];                                        // 0x02c4
    struct ACTIVATION_CONTEXT_STACK64* __ptr64 ActivationContextStackPointer;  // 0x02c8
    uint64_t InstrumentationCallbackSp;                         // 0x02d0
    uint64_t InstrumentationCallbackPreviousPc;                 // 0x02d8
    uint64_t InstrumentationCallbackPreviousSp;                 // 0x02e0
    uint32_t TxFsContext;                                       // 0x02e8
    uint8_t InstrumentationCallbackDisabled;                    // 0x02ec
    uint8_t UnalignedLoadStoreExceptions;                       // 0x02ed
    uint8_t Padding1[2];                                        // 0x02ee
    struct GDI_TEB_BATCH64 GdiTebBatch;                         // 0x02f0
    struct CLIENT_ID64 RealClientId;                            // 0x07d8
    void* __ptr64 GdiCachedProcessHandle;                       // 0x07e8
    uint32_t GdiClientPID;                                      // 0x07f0
    uint32_t GdiClientTID;                                      // 0x07f4
    void* __ptr64 GdiThreadLocalInfo;                           // 0x07f8
    uint64_t Win32ClientInfo[62];                               // 0x0800
    void* __ptr64 glDispatchTable[233];                         // 0x09f0
    uint64_t glReserved1[29];                                   // 0x1138
    void* __ptr64 glReserved2;                                  // 0x1220
    void* __ptr64 glSectionInfo;                                // 0x1228
    void* __ptr64 glSection;                                    // 0x1230
    void* __ptr64 glTable;                                      // 0x1238
    void* __ptr64 glCurrentRC;                                  // 0x1240
    void* __ptr64 glContext;                                    // 0x1248
    uint32_t LastStatusValue;                                   // 0x1250
    uint8_t Padding2[4];                                        // 0x1254
    struct UNICODE_STRING64 StaticUnicodeString;                // 0x1258
    wchar16 StaticUnicodeBuffer[261];                           // 0x1268
    uint8_t Padding3[6];                                        // 0x1472
    void* __ptr64 DeallocationStack;                            // 0x1478
    void* __ptr64 TlsSlots[64];                                 // 0x1480
    struct LIST_ENTRY64 TlsLinks;                               // 0x1680
    void* __ptr64 Vdm;                                          // 0x1690
    void* __ptr64 ReservedForNtRpc;                             // 0x1698
    void* __ptr64 DbgSsReserved[2];                             // 0x16a0
    uint32_t HardErrorMode;                                     // 0x16b0
    uint8_t Padding4[4];                                        // 0x16b4
    void* __ptr64 Instrumentation[11];                          // 0x16b8
    struct GUID ActivityId;                                     // 0x1710
    void* __ptr64 SubProcessTag;                                // 0x1720
    void* __ptr64 PerflibData;                                  // 0x1728
    void* __ptr64 EtwTraceData;                                 // 0x1730
    void* __ptr64 WinSockData;                                  // 0x1738
    uint32_t GdiBatchCount;                                     // 0x1740
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;          // 0x1744
        uint32_t IdealProcessorValue;                           // 0x1744
        struct
        {
            uint8_t ReservedPad0;                               // 0x1744
            uint8_t ReservedPad1;                               // 0x1745
            uint8_t ReservedPad2;                               // 0x1746
            uint8_t IdealProcessor;                             // 0x1747
        };
    };
    uint32_t GuaranteedStackBytes;                              // 0x1748
    uint8_t Padding5[4];                                        // 0x174c
    void* __ptr64 ReservedForPerf;                              // 0x1750
    void* __ptr64 ReservedForOle;                               // 0x1758
    uint32_t WaitingOnLoaderLock;                               // 0x1760
    uint8_t Padding6[4];                                        // 0x1764
    void* __ptr64 SavedPriorityState;                           // 0x1768
    uint64_t ReservedForCodeCoverage;                           // 0x1770
    void* __ptr64 ThreadPoolData;                               // 0x1778
    void* __ptr64* __ptr64 TlsExpansionSlots;                   // 0x1780
    void* __ptr64 ChpeV2CpuAreaInfo;                            // 0x1788
    void* __ptr64 Unused;                                       // 0x1790
    uint32_t MuiGeneration;                                     // 0x1798
    uint32_t IsImpersonating;                                   // 0x179c
    void* __ptr64 NlsCache;                                     // 0x17a0
    void* __ptr64 pShimData;                                    // 0x17a8
    uint32_t HeapData;                                          // 0x17b0
    uint8_t Padding7[4];                                        // 0x17b4
    void* __ptr64 CurrentTransactionHandle;                     // 0x17b8
    struct TEB_ACTIVE_FRAME64* __ptr64 ActiveFrame;             // 0x17c0
    void* __ptr64 FlsData;                                      // 0x17c8
    void* __ptr64 PreferredLanguages;                           // 0x17d0
    void* __ptr64 UserPrefLanguages;                            // 0x17d8
    void* __ptr64 MergedPrefLanguages;                          // 0x17e0
    uint32_t MuiImpersonation;                                  // 0x17e8
    union
    {
        uint16_t CrossTebFlags;                                 // 0x17ec
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                                  // 0x17ee
        struct
        {
            uint16_t SafeThunkCall : 1;
            uint16_t InDebugPrint : 1;
            uint16_t HasFiberData : 1;
            uint16_t SkipThreadAttach : 1;
            uint16_t WerInShipAssertCode : 1;
            uint16_t RanProcessInit : 1;
            uint16_t ClonedThread : 1;
            uint16_t SuppressDebugMsg : 1;
            uint16_t DisableUserStackWalk : 1;
            uint16_t RtlExceptionAttached : 1;
            uint16_t InitialThread : 1;
            uint16_t SessionAware : 1;
            uint16_t LoadOwner : 1;
            uint16_t LoaderWorker : 1;
            uint16_t SkipLoaderInit : 1;
            uint16_t SkipFileAPIBrokering : 1;
        };
    };
    void* __ptr64 TxnScopeEnterCallback;                        // 0x17f0
    void* __ptr64 TxnScopeExitCallback;                         // 0x17f8
    void* __ptr64 TxnScopeContext;                              // 0x1800
    uint32_t LockCount;                                         // 0x1808
    int32_t WowTebOffset;                                       // 0x180c
    void* __ptr64 ResourceRetValue;                             // 0x1810
    void* __ptr64 ReservedForWdf;                               // 0x1818
    uint64_t ReservedForCrt;                                    // 0x1820
    struct GUID EffectiveContainerId;                           // 0x1828
    uint64_t LastSleepCounter;                                  // 0x1838
    uint32_t SpinCallCount;                                     // 0x1840
    uint8_t Padding8[4];                                        // 0x1844
    uint64_t ExtendedFeatureDisableMask;                        // 0x1848
    void* __ptr64 SchedulerSharedDataSlot;                      // 0x1850
    void* __ptr64 HeapWalkContext;                              // 0x1858
    struct GROUP_AFFINITY64 PrimaryGroupAffinity;               // 0x1860
    uint32_t Rcu[2];                                            // 0x1870
};""")


# =========================================================================== kernel, CPU context, exceptions,
# synchronization and process creation
# 64-bit layouts follow ntkrnlmp.pdb and AppXDeploymentClient.pdb, 32-bit layouts wntdll.pdb (which also
# holds the x86 KPCR and KPRCB) and the x86 AppXDeploymentClient.pdb, all of Windows 11 24H2
# 10.0.26100.9818.  KPRCB32/KPRCB64 spell out the head of the processor block (up to ProcessorState) and
# keep its full size.

_define("KPRCB64", refs=("_KTHREAD",), text="""
struct KPRCB64
{
    uint32_t MxCsr;                                         // 0x000
    uint8_t LegacyNumber;                                   // 0x004
    uint8_t ReservedMustBeZero;                             // 0x005
    uint8_t InterruptRequest;                               // 0x006
    uint8_t IdleHalt;                                       // 0x007
    struct _KTHREAD* __ptr64 CurrentThread;                 // 0x008
    struct _KTHREAD* __ptr64 NextThread;                    // 0x010
    struct _KTHREAD* __ptr64 IdleThread;                    // 0x018
    uint8_t NestingLevel;                                   // 0x020
    uint8_t ClockOwner;                                     // 0x021
    union
    {
        uint8_t PendingTickFlags;                           // 0x022
        struct
        {
            uint8_t PendingTick : 1;
            uint8_t PendingBackupTick : 1;
        };
    };
    uint8_t IdleState;                                      // 0x023
    uint32_t Number;                                        // 0x024
    uint64_t RspBase;                                       // 0x028
    uint64_t PrcbLock;                                      // 0x030
    void* __ptr64 PriorityState;                            // 0x038
    char CpuType;                                           // 0x040
    char CpuID;                                             // 0x041
    union
    {
        uint16_t CpuStep;                                   // 0x042
        struct
        {
            uint8_t CpuStepping;
            uint8_t CpuModel;
        };
    };
    uint32_t MHz;                                           // 0x044
    uint64_t HalReserved[8];                                // 0x048
    uint16_t MinorVersion;                                  // 0x088
    uint16_t MajorVersion;                                  // 0x08a
    uint8_t BuildType;                                      // 0x08c
    uint8_t CpuVendor;                                      // 0x08d
    uint8_t LegacyCoresPerPhysicalProcessor;                // 0x08e
    uint8_t LegacyLogicalProcessorsPerCore;                 // 0x08f
    uint64_t TscFrequency;                                  // 0x090
    void* __ptr64 TracepointLog;                            // 0x098
    uint32_t CoresPerPhysicalProcessor;                     // 0x0a0
    uint32_t LogicalProcessorsPerCore;                      // 0x0a4
    uint32_t SelfIpiRequestSummary;                         // 0x0a8
    uint8_t QpcToTscIncrementShift;                         // 0x0ac
    uint8_t PrcbPad03[3];                                   // 0x0ad
    uint64_t QpcToTscIncrement;                             // 0x0b0
    uint64_t PrcbPad04;                                     // 0x0b8
    void* __ptr64 SchedulerSubNode;                         // 0x0c0
    uint64_t GroupSetMember;                                // 0x0c8
    uint8_t Group;                                          // 0x0d0
    uint8_t GroupIndex;                                     // 0x0d1
    uint8_t PrcbPad05[2];                                   // 0x0d2
    uint32_t InitialApicId;                                 // 0x0d4
    uint32_t ScbOffset;                                     // 0x0d8
    uint32_t ApicMask;                                      // 0x0dc
    void* __ptr64 AcpiReserved;                             // 0x0e0
    uint32_t CFlushSize;                                    // 0x0e8
    union
    {
        union
        {
            int32_t PrcbFlags;
            struct
            {
                uint32_t BamQosLevel : 8;
                uint32_t PendingQosUpdate : 1;
                uint32_t CacheIsolationEnabled : 1;
                uint32_t TracepointActive : 1;
                uint32_t LongDpcRunning : 1;
                uint32_t PrcbFlagsReserved : 20;
            };
        } PrcbFlags;                                        // 0x0ec
        uint32_t PrcbFlagsReserved;                         // 0x0ec
    };
    uint64_t PrcbPad11[2];                                  // 0x0f0
    __padding uint8_t _100[52736];
};""")

_define("EXCEPTION_RECORD64", text="""
struct EXCEPTION_RECORD64
{
    int32_t ExceptionCode;                                  // 0x00
    uint32_t ExceptionFlags;                                // 0x04
    struct EXCEPTION_RECORD64* __ptr64 ExceptionRecord;     // 0x08
    void* __ptr64 ExceptionAddress;                         // 0x10
    uint32_t NumberParameters;                              // 0x18
    __padding uint8_t _1c[4];
    uint64_t ExceptionInformation[15];                      // 0x20
};""")

_define("EXCEPTION_POINTERS64", refs=("CONTEXT64", "EXCEPTION_RECORD64"), text="""
struct EXCEPTION_POINTERS64
{
    struct EXCEPTION_RECORD64* __ptr64 ExceptionRecord;     // 0x00
    struct CONTEXT64* __ptr64 ContextRecord;                // 0x08
};""")

_define("KPRCB32", refs=("_KTHREAD",), text="""
struct KPRCB32
{
    uint16_t MinorVersion;                                  // 0x000
    uint16_t MajorVersion;                                  // 0x002
    struct _KTHREAD* __ptr32 CurrentThread;                 // 0x004
    struct _KTHREAD* __ptr32 NextThread;                    // 0x008
    struct _KTHREAD* __ptr32 IdleThread;                    // 0x00c
    uint8_t LegacyNumber;                                   // 0x010
    uint8_t NestingLevel;                                   // 0x011
    uint16_t BuildType;                                     // 0x012
    char CpuType;                                           // 0x014
    char CpuID;                                             // 0x015
    union
    {
        uint16_t CpuStep;                                   // 0x016
        struct
        {
            uint8_t CpuStepping;
            uint8_t CpuModel;
        };
    };
    __padding uint8_t _18[25728];
};""")

_define("EXCEPTION_RECORD32", text="""
struct EXCEPTION_RECORD32
{
    int32_t ExceptionCode;                                  // 0x00
    uint32_t ExceptionFlags;                                // 0x04
    struct EXCEPTION_RECORD32* __ptr32 ExceptionRecord;     // 0x08
    void* __ptr32 ExceptionAddress;                         // 0x0c
    uint32_t NumberParameters;                              // 0x10
    uint32_t ExceptionInformation[15];                      // 0x14
};""")

_define("RTL_SRWLOCK64", text="""
struct RTL_SRWLOCK64
{
    void* __ptr64 Ptr;                                      // 0x00
};""")

_define("RTL_CONDITION_VARIABLE64", text="""
struct RTL_CONDITION_VARIABLE64
{
    union
    {
        uint64_t Value;                                     // 0x00
        void* __ptr64 Ptr;                                  // 0x00
        struct
        {
            uint64_t WakeCount : 3;
            uint64_t Waking : 1;
        };
    };
};""")

_define("RTL_RUN_ONCE64", kind="union", text="""
union RTL_RUN_ONCE64
{
    void* __ptr64 Ptr;                                      // 0x00
    uint64_t Value;                                         // 0x00
    struct
    {
        uint64_t State : 2;
    };
};""")

_define("INITIAL_TEB64", text="""
struct INITIAL_TEB64
{
    struct
    {
        void* __ptr64 OldStackBase;
        void* __ptr64 OldStackLimit;
    } OldInitialTeb;                                        // 0x00
    void* __ptr64 StackBase;                                // 0x10
    void* __ptr64 StackLimit;                               // 0x18
    void* __ptr64 StackAllocationBase;                      // 0x20
};""")

_define("PS_ATTRIBUTE64", text="""
struct PS_ATTRIBUTE64
{
    uint64_t Attribute;                                     // 0x00
    uint64_t Size;                                          // 0x08
    union
    {
        uint64_t Value;                                     // 0x10
        void* __ptr64 ValuePtr;                             // 0x10
    };
    uint64_t* __ptr64 ReturnLength;                         // 0x18
};""")

_define("PS_ATTRIBUTE_LIST64", needs=("PS_ATTRIBUTE64",), text="""
struct PS_ATTRIBUTE_LIST64
{
    uint64_t TotalLength;                                   // 0x00
    struct PS_ATTRIBUTE64 Attributes[1];                    // 0x08
};""")

_define("PS_CREATE_INFO64", needs=("PS_CREATE_STATE",), text="""
struct PS_CREATE_INFO64
{
    uint64_t Size;                                          // 0x00
    enum PS_CREATE_STATE State;                             // 0x08
    __padding uint8_t _c[4];
    union
    {
        struct
        {
            union
            {
                uint32_t InitFlags;
                struct
                {
                    uint8_t WriteOutputOnExit : 1;
                    uint8_t DetectManifest : 1;
                    uint8_t IFEOSkipRedirects : 1;
                    uint8_t IFEODoNotPropagateKeyState : 1;
                    uint8_t SpareBits1 : 4;
                    uint8_t SpareBits2 : 8;
                    uint16_t ProhibitedImageCharacteristics : 16;
                };
            };
            uint32_t AdditionalFileAccess;
        } InitState;                                        // 0x10
        struct
        {
            void* __ptr64 FileHandle;
        } FailSection;                                      // 0x10
        struct
        {
            uint16_t DllCharacteristics;
        } ExeFormat;                                        // 0x10
        struct
        {
            void* __ptr64 IFEOKey;
        } ExeName;                                          // 0x10
        struct
        {
            union
            {
                uint32_t OutputFlags;
                struct
                {
                    uint8_t ProtectedProcess : 1;
                    uint8_t AddressSpaceOverride : 1;
                    uint8_t DevOverrideEnabled : 1;
                    uint8_t ManifestDetected : 1;
                    uint8_t ProtectedProcessLight : 1;
                    uint8_t TamperProtectedProcess : 1;
                    uint8_t SpareBits1 : 2;
                    uint8_t SpareBits2 : 8;
                    uint16_t SpareBits3 : 16;
                };
            };
            __padding uint8_t _4[4];
            void* __ptr64 FileHandle;
            void* __ptr64 SectionHandle;
            uint64_t UserProcessParametersNative;
            uint32_t UserProcessParametersWow64;
            uint32_t CurrentParameterFlags;
            uint64_t PebAddressNative;
            uint32_t PebAddressWow64;
            __padding uint8_t _34[4];
            uint64_t ManifestAddress;
            uint32_t ManifestSize;
            __padding uint8_t _44[4];
        } SuccessState;                                     // 0x10
    };
};""")

_define("SID_AND_ATTRIBUTES64", refs=("SID",), text="""
struct SID_AND_ATTRIBUTES64
{
    struct SID* __ptr64 Sid;                                // 0x00
    uint32_t Attributes;                                    // 0x08
    __padding uint8_t _c[4];
};""")

_define("SECURITY_DESCRIPTOR64", refs=("ACL", "SID"), text="""
struct SECURITY_DESCRIPTOR64
{
    uint8_t Revision;                                       // 0x00
    uint8_t Sbz1;                                           // 0x01
    uint16_t Control;                                       // 0x02
    __padding uint8_t _4[4];
    struct SID* __ptr64 Owner;                              // 0x08
    struct SID* __ptr64 Group;                              // 0x10
    struct ACL* __ptr64 Sacl;                               // 0x18
    struct ACL* __ptr64 Dacl;                               // 0x20
};""")

_define("TOKEN_GROUPS64", needs=("SID_AND_ATTRIBUTES64",), text="""
struct TOKEN_GROUPS64
{
    uint32_t GroupCount;                                    // 0x00
    __padding uint8_t _4[4];
    struct SID_AND_ATTRIBUTES64 Groups[1];                  // 0x08
};""")

_define("PROCESS_BASIC_INFORMATION64", refs=("PEB64",), text="""
struct PROCESS_BASIC_INFORMATION64
{
    int32_t ExitStatus;                                     // 0x00
    __padding uint8_t _4[4];
    struct PEB64* __ptr64 PebBaseAddress;                   // 0x08
    uint64_t AffinityMask;                                  // 0x10
    int32_t BasePriority;                                   // 0x18
    __padding uint8_t _1c[4];
    uint64_t UniqueProcessId;                               // 0x20
    uint64_t InheritedFromUniqueProcessId;                  // 0x28
};""")

_define("KEY_VALUE_ENTRY64", refs=("UNICODE_STRING64",), text="""
struct KEY_VALUE_ENTRY64
{
    struct UNICODE_STRING64* __ptr64 ValueName;             // 0x00
    uint32_t DataLength;                                    // 0x08
    uint32_t DataOffset;                                    // 0x0c
    uint32_t Type;                                          // 0x10
    __padding uint8_t _14[4];
};""")

_define("IO_STATUS_BLOCK64", text="""
struct IO_STATUS_BLOCK64
{
    union
    {
        int32_t Status;                                     // 0x00
        void* __ptr64 Pointer;                              // 0x00
    };
    uint64_t Information;                                   // 0x08
};""")

_define("EXCEPTION_POINTERS32", refs=("CONTEXT32", "EXCEPTION_RECORD32"), text="""
struct EXCEPTION_POINTERS32
{
    struct EXCEPTION_RECORD32* __ptr32 ExceptionRecord;     // 0x00
    struct CONTEXT32* __ptr32 ContextRecord;                // 0x04
};""")

_define("RTL_SRWLOCK32", text="""
struct RTL_SRWLOCK32
{
    void* __ptr32 Ptr;                                      // 0x00
};""")

_define("RTL_CONDITION_VARIABLE32", text="""
struct RTL_CONDITION_VARIABLE32
{
    union
    {
        uint32_t Value;                                     // 0x00
        void* __ptr32 Ptr;                                  // 0x00
        struct
        {
            uint32_t WakeCount : 3;
            uint32_t Waking : 1;
        };
    };
};""")

_define("RTL_RUN_ONCE32", kind="union", text="""
union RTL_RUN_ONCE32
{
    void* __ptr32 Ptr;                                      // 0x00
    uint32_t Value;                                         // 0x00
    struct
    {
        uint32_t State : 2;
    };
};""")

_define("INITIAL_TEB32", text="""
struct INITIAL_TEB32
{
    struct
    {
        void* __ptr32 OldStackBase;
        void* __ptr32 OldStackLimit;
    } OldInitialTeb;                                        // 0x00
    void* __ptr32 StackBase;                                // 0x08
    void* __ptr32 StackLimit;                               // 0x0c
    void* __ptr32 StackAllocationBase;                      // 0x10
};""")

_define("PS_ATTRIBUTE32", text="""
struct PS_ATTRIBUTE32
{
    uint32_t Attribute;                                     // 0x00
    uint32_t Size;                                          // 0x04
    union
    {
        uint32_t Value;                                     // 0x08
        void* __ptr32 ValuePtr;                             // 0x08
    };
    uint32_t* __ptr32 ReturnLength;                         // 0x0c
};""")

_define("PS_ATTRIBUTE_LIST32", needs=("PS_ATTRIBUTE32",), text="""
struct PS_ATTRIBUTE_LIST32
{
    uint32_t TotalLength;                                   // 0x00
    struct PS_ATTRIBUTE32 Attributes[1];                    // 0x04
};""")

_define("PS_CREATE_INFO32", needs=("PS_CREATE_STATE",), text="""
struct PS_CREATE_INFO32
{
    uint32_t Size;                                          // 0x00
    enum PS_CREATE_STATE State;                             // 0x04
    union
    {
        struct
        {
            union
            {
                uint32_t InitFlags;
                struct
                {
                    uint8_t WriteOutputOnExit : 1;
                    uint8_t DetectManifest : 1;
                    uint8_t IFEOSkipRedirects : 1;
                    uint8_t IFEODoNotPropagateKeyState : 1;
                    uint8_t SpareBits1 : 4;
                    uint8_t SpareBits2 : 8;
                    uint16_t ProhibitedImageCharacteristics : 16;
                };
            };
            uint32_t AdditionalFileAccess;
        } InitState;                                        // 0x08
        struct
        {
            void* __ptr32 FileHandle;
        } FailSection;                                      // 0x08
        struct
        {
            uint16_t DllCharacteristics;
        } ExeFormat;                                        // 0x08
        struct
        {
            void* __ptr32 IFEOKey;
        } ExeName;                                          // 0x08
        struct
        {
            union
            {
                uint32_t OutputFlags;
                struct
                {
                    uint8_t ProtectedProcess : 1;
                    uint8_t AddressSpaceOverride : 1;
                    uint8_t DevOverrideEnabled : 1;
                    uint8_t ManifestDetected : 1;
                    uint8_t ProtectedProcessLight : 1;
                    uint8_t TamperProtectedProcess : 1;
                    uint8_t SpareBits1 : 2;
                    uint8_t SpareBits2 : 8;
                    uint16_t SpareBits3 : 16;
                };
            };
            void* __ptr32 FileHandle;
            void* __ptr32 SectionHandle;
            __padding uint8_t _c[4];
            uint64_t UserProcessParametersNative;
            uint32_t UserProcessParametersWow64;
            uint32_t CurrentParameterFlags;
            uint64_t PebAddressNative;
            uint32_t PebAddressWow64;
            __padding uint8_t _2c[4];
            uint64_t ManifestAddress;
            uint32_t ManifestSize;
            __padding uint8_t _3c[4];
        } SuccessState;                                     // 0x08
    };
};""")

_define("SID_AND_ATTRIBUTES32", refs=("SID",), text="""
struct SID_AND_ATTRIBUTES32
{
    struct SID* __ptr32 Sid;                                // 0x00
    uint32_t Attributes;                                    // 0x04
};""")

_define("SECURITY_DESCRIPTOR32", refs=("ACL", "SID"), text="""
struct SECURITY_DESCRIPTOR32
{
    uint8_t Revision;                                       // 0x00
    uint8_t Sbz1;                                           // 0x01
    uint16_t Control;                                       // 0x02
    struct SID* __ptr32 Owner;                              // 0x04
    struct SID* __ptr32 Group;                              // 0x08
    struct ACL* __ptr32 Sacl;                               // 0x0c
    struct ACL* __ptr32 Dacl;                               // 0x10
};""")

_define("TOKEN_GROUPS32", needs=("SID_AND_ATTRIBUTES32",), text="""
struct TOKEN_GROUPS32
{
    uint32_t GroupCount;                                    // 0x00
    struct SID_AND_ATTRIBUTES32 Groups[1];                  // 0x04
};""")

_define("PROCESS_BASIC_INFORMATION32", refs=("PEB32",), text="""
struct PROCESS_BASIC_INFORMATION32
{
    int32_t ExitStatus;                                     // 0x00
    struct PEB32* __ptr32 PebBaseAddress;                   // 0x04
    uint32_t AffinityMask;                                  // 0x08
    int32_t BasePriority;                                   // 0x0c
    uint32_t UniqueProcessId;                               // 0x10
    uint32_t InheritedFromUniqueProcessId;                  // 0x14
};""")

_define("KEY_VALUE_ENTRY32", refs=("UNICODE_STRING32",), text="""
struct KEY_VALUE_ENTRY32
{
    struct UNICODE_STRING32* __ptr32 ValueName;             // 0x00
    uint32_t DataLength;                                    // 0x04
    uint32_t DataOffset;                                    // 0x08
    uint32_t Type;                                          // 0x0c
};""")

_define("IO_STATUS_BLOCK32", text="""
struct IO_STATUS_BLOCK32
{
    union
    {
        int32_t Status;                                     // 0x00
        void* __ptr32 Pointer;                              // 0x00
    };
    uint32_t Information;                                   // 0x04
};""")

_define("KPCR64", needs=("KPRCB64", "NT_TIB64"), text="""
struct KPCR64
{
    union
    {
        struct
        {
            void* __ptr64 GdtBase;                          // 0x000
            void* __ptr64 TssBase;
            uint64_t UserRsp;
            struct KPCR64* __ptr64 Self;
            struct KPRCB64* __ptr64 CurrentPrcb;
            void* __ptr64 LockArray;
            void* __ptr64 Used_Self;
        };
        struct NT_TIB64 NtTib;                              // 0x000
    };
    void* __ptr64 IdtBase;                                  // 0x038
    uint64_t Unused[2];                                     // 0x040
    uint8_t Irql;                                           // 0x050
    uint8_t SecondLevelCacheAssociativity;                  // 0x051
    uint8_t ObsoleteNumber;                                 // 0x052
    uint8_t Fill0;                                          // 0x053
    uint32_t Unused0[3];                                    // 0x054
    uint16_t MajorVersion;                                  // 0x060
    uint16_t MinorVersion;                                  // 0x062
    uint32_t StallScaleFactor;                              // 0x064
    void* __ptr64 Unused1[3];                               // 0x068
    uint32_t KernelReserved[15];                            // 0x080
    uint32_t SecondLevelCacheSize;                          // 0x0bc
    uint32_t HalReserved[16];                               // 0x0c0
    uint32_t Unused2;                                       // 0x100
    __padding uint8_t _104[4];
    void* __ptr64 KdVersionBlock;                           // 0x108
    void* __ptr64 Unused3;                                  // 0x110
    uint32_t PcrAlign1[24];                                 // 0x118
    __padding uint8_t _178[8];
    struct KPRCB64 Prcb;                                    // 0x180
};""")

_define("CONTEXT64", needs=("M128A", "XSAVE_FORMAT"), text="""
struct CONTEXT64
{
    uint64_t P1Home;                                        // 0x000
    uint64_t P2Home;                                        // 0x008
    uint64_t P3Home;                                        // 0x010
    uint64_t P4Home;                                        // 0x018
    uint64_t P5Home;                                        // 0x020
    uint64_t P6Home;                                        // 0x028
    uint32_t ContextFlags;                                  // 0x030
    uint32_t MxCsr;                                         // 0x034
    uint16_t SegCs;                                         // 0x038
    uint16_t SegDs;                                         // 0x03a
    uint16_t SegEs;                                         // 0x03c
    uint16_t SegFs;                                         // 0x03e
    uint16_t SegGs;                                         // 0x040
    uint16_t SegSs;                                         // 0x042
    uint32_t EFlags;                                        // 0x044
    uint64_t Dr0;                                           // 0x048
    uint64_t Dr1;                                           // 0x050
    uint64_t Dr2;                                           // 0x058
    uint64_t Dr3;                                           // 0x060
    uint64_t Dr6;                                           // 0x068
    uint64_t Dr7;                                           // 0x070
    uint64_t Rax;                                           // 0x078
    uint64_t Rcx;                                           // 0x080
    uint64_t Rdx;                                           // 0x088
    uint64_t Rbx;                                           // 0x090
    uint64_t Rsp;                                           // 0x098
    uint64_t Rbp;                                           // 0x0a0
    uint64_t Rsi;                                           // 0x0a8
    uint64_t Rdi;                                           // 0x0b0
    uint64_t R8;                                            // 0x0b8
    uint64_t R9;                                            // 0x0c0
    uint64_t R10;                                           // 0x0c8
    uint64_t R11;                                           // 0x0d0
    uint64_t R12;                                           // 0x0d8
    uint64_t R13;                                           // 0x0e0
    uint64_t R14;                                           // 0x0e8
    uint64_t R15;                                           // 0x0f0
    uint64_t Rip;                                           // 0x0f8
    union
    {
        struct XSAVE_FORMAT FltSave;                        // 0x100
        struct
        {
            struct M128A Header[2];
            struct M128A Legacy[8];
            struct M128A Xmm0;
            struct M128A Xmm1;
            struct M128A Xmm2;
            struct M128A Xmm3;
            struct M128A Xmm4;
            struct M128A Xmm5;
            struct M128A Xmm6;
            struct M128A Xmm7;
            struct M128A Xmm8;
            struct M128A Xmm9;
            struct M128A Xmm10;
            struct M128A Xmm11;
            struct M128A Xmm12;
            struct M128A Xmm13;
            struct M128A Xmm14;
            struct M128A Xmm15;
        };
    };
    struct M128A VectorRegister[26];                        // 0x300
    uint64_t VectorControl;                                 // 0x4a0
    uint64_t DebugControl;                                  // 0x4a8
    uint64_t LastBranchToRip;                               // 0x4b0
    uint64_t LastBranchFromRip;                             // 0x4b8
    uint64_t LastExceptionToRip;                            // 0x4c0
    uint64_t LastExceptionFromRip;                          // 0x4c8
};""")

_define("KPCR32", needs=("KPRCB32", "NT_TIB32"), refs=("EXCEPTION_REGISTRATION_RECORD32",), text="""
struct KPCR32
{
    union
    {
        struct
        {
            struct EXCEPTION_REGISTRATION_RECORD32* __ptr32 Used_ExceptionList;  // 0x000
            void* __ptr32 Used_StackBase;
            uint32_t MxCsr;
            void* __ptr32 TssCopy;
            uint32_t ContextSwitches;
            uint32_t SetMemberCopy;
            void* __ptr32 Used_Self;
        };
        struct NT_TIB32 NtTib;                              // 0x000
    };
    struct KPCR32* __ptr32 SelfPcr;                         // 0x01c
    struct KPRCB32* __ptr32 Prcb;                           // 0x020
    uint8_t Irql;                                           // 0x024
    __padding uint8_t _25[3];
    uint32_t IRR;                                           // 0x028
    uint32_t IrrActive;                                     // 0x02c
    uint32_t IDR;                                           // 0x030
    void* __ptr32 KdVersionBlock;                           // 0x034
    void* __ptr32 IDT;                                      // 0x038
    void* __ptr32 GDT;                                      // 0x03c
    void* __ptr32 TSS;                                      // 0x040
    uint16_t MajorVersion;                                  // 0x044
    uint16_t MinorVersion;                                  // 0x046
    uint32_t SetMember;                                     // 0x048
    uint32_t StallScaleFactor;                              // 0x04c
    uint8_t SpareUnused;                                    // 0x050
    uint8_t Number;                                         // 0x051
    uint8_t Spare0;                                         // 0x052
    uint8_t SecondLevelCacheAssociativity;                  // 0x053
    uint32_t VdmAlert;                                      // 0x054
    uint32_t KernelReserved[14];                            // 0x058
    uint32_t SecondLevelCacheSize;                          // 0x090
    uint32_t HalReserved[16];                               // 0x094
    uint32_t InterruptMode;                                 // 0x0d4
    uint8_t Spare1;                                         // 0x0d8
    __padding uint8_t _d9[3];
    uint32_t KernelReserved2[17];                           // 0x0dc
    struct KPRCB32 PrcbData;                                // 0x120
};""")

_define("CONTEXT32", needs=("FLOATING_SAVE_AREA",), text="""
struct CONTEXT32
{
    uint32_t ContextFlags;                                  // 0x000
    uint32_t Dr0;                                           // 0x004
    uint32_t Dr1;                                           // 0x008
    uint32_t Dr2;                                           // 0x00c
    uint32_t Dr3;                                           // 0x010
    uint32_t Dr6;                                           // 0x014
    uint32_t Dr7;                                           // 0x018
    struct FLOATING_SAVE_AREA FloatSave;                    // 0x01c
    uint32_t SegGs;                                         // 0x08c
    uint32_t SegFs;                                         // 0x090
    uint32_t SegEs;                                         // 0x094
    uint32_t SegDs;                                         // 0x098
    uint32_t Edi;                                           // 0x09c
    uint32_t Esi;                                           // 0x0a0
    uint32_t Ebx;                                           // 0x0a4
    uint32_t Edx;                                           // 0x0a8
    uint32_t Ecx;                                           // 0x0ac
    uint32_t Eax;                                           // 0x0b0
    uint32_t Ebp;                                           // 0x0b4
    uint32_t Eip;                                           // 0x0b8
    uint32_t SegCs;                                         // 0x0bc
    uint32_t EFlags;                                        // 0x0c0
    uint32_t Esp;                                           // 0x0c4
    uint32_t SegSs;                                         // 0x0c8
    uint8_t ExtendedRegisters[512];                         // 0x0cc
};""")

_define("FILE_IO_COMPLETION_INFORMATION64", needs=("IO_STATUS_BLOCK64",), text="""
struct FILE_IO_COMPLETION_INFORMATION64
{
    void* __ptr64 KeyContext;                               // 0x00
    void* __ptr64 ApcContext;                               // 0x08
    struct IO_STATUS_BLOCK64 IoStatusBlock;                 // 0x10
};""")

_define("FILE_IO_COMPLETION_INFORMATION32", needs=("IO_STATUS_BLOCK32",), text="""
struct FILE_IO_COMPLETION_INFORMATION32
{
    void* __ptr32 KeyContext;                               // 0x00
    void* __ptr32 ApcContext;                               // 0x04
    struct IO_STATUS_BLOCK32 IoStatusBlock;                 // 0x08
};""")


# =========================================================================== indexes

_ALL: Tuple[Definition, ...] = tuple(_PENDING)
del _PENDING

DEFINITIONS: Mapping[str, Definition] = MappingProxyType({d.name: d for d in _ALL})
_ORDER: Mapping[str, int] = MappingProxyType({d.name: i for i, d in enumerate(_ALL)})

#: Structure names of the header index, each available for both bitnesses.
HEADER_NAMES: Tuple[str, ...] = (
    "PEB", "TEB", "PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY", "RTL_USER_PROCESS_PARAMETERS", "KUSER_SHARED_DATA",
    "IMAGE_DOS_HEADER", "IMAGE_NT_HEADERS", "IMAGE_SECTION_HEADER", "IMAGE_IMPORT_DESCRIPTOR",
    "IMAGE_EXPORT_DIRECTORY",
)
_SUFFIXED = frozenset({"PEB", "TEB", "PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY", "RTL_USER_PROCESS_PARAMETERS",
                       "IMAGE_NT_HEADERS"})


def _type_for(name: str, bitness: int) -> str:
    return f"{name}{bitness}" if name in _SUFFIXED else name


#: ``(structure name, bitness)`` -> C type name, e.g. ``("PEB", 64)`` -> ``"PEB64"``.
HEADER_TYPES: Mapping[Tuple[str, int], str] = MappingProxyType(
    {(name, bits): _type_for(name, bits) for name in HEADER_NAMES for bits in BITNESSES})


def definitions(build: str = _builds.DEFAULT_BUILD) -> Mapping[str, Definition]:
    """Every bundled definition as it is in ``build``: :data:`DEFINITIONS` with that build's overrides."""
    return _build_definitions(build)  # one cached table per build, however the build is passed


@functools.lru_cache(maxsize=16)
def _build_definitions(build: str) -> Mapping[str, Definition]:
    changed = _builds.overrides(build)
    merged = dict(DEFINITIONS)
    for name, override in changed.items():
        if name not in DEFINITIONS:
            raise KeyError(f"build {build} overrides {name!r}, which is not bundled")
        merged[name] = Definition(name, override.kind, override.text, override.needs, override.refs)
    return MappingProxyType(merged)


def closure(names: Iterable[str], build: str = _builds.DEFAULT_BUILD) -> Tuple[str, ...]:
    """``names`` plus every type they use (by value or pointer), in definition order.

    A type comes after every type it uses by value, so that a parser that
    needs complete types sees them first.
    """
    table = definitions(build)
    pending = list(names)
    seen: Set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        if name not in table:
            raise KeyError(f"no bundled definition named {name!r}")
        seen.add(name)
        definition = table[name]
        pending.extend(definition.needs)
        pending.extend(definition.refs)
    ordered: List[str] = []
    placed: Set[str] = set()

    def place(name: str, stack: Tuple[str, ...]) -> None:
        if name in placed:
            return
        if name in stack:
            raise ValueError(f"{name!r} contains itself by value ({' -> '.join(stack + (name,))})")
        for need in sorted(table[name].needs, key=_ORDER.__getitem__):
            place(need, stack + (name,))
        placed.add(name)
        ordered.append(name)

    for name in sorted(seen, key=_ORDER.__getitem__):
        place(name, ())
    return tuple(ordered)


def forward_declarations(names: Iterable[str], build: str = _builds.DEFAULT_BUILD) -> str:
    """``struct X;`` / ``union X;`` for the aggregates among ``names`` (enumerations need none)."""
    table = definitions(build)
    return "\n".join(f"{table[n].kind} {n};" for n in names if table[n].kind != "enum")


def bundle(names: Iterable[str], build: str = _builds.DEFAULT_BUILD) -> str:
    """Self-contained header: forward declarations, then the definitions of ``closure(names, build)``.

    Enumerations come first (C has no forward declaration for them); opaque
    types appear only as forward declarations.
    """
    table = definitions(build)
    members = closure(names, build)
    parts = [forward_declarations(members, build)]
    parts.extend(table[n].text for n in members if not table[n].opaque)
    return "\n\n".join(p for p in parts if p) + "\n"


def truncated_definition(name: str, size: int) -> Tuple[str, Optional[str]]:
    """``(type name, definition)`` of the first ``size`` bytes of a bundled struct.

    Structures such as ``IMAGE_LOAD_CONFIG_DIRECTORY64`` exist in shorter
    versions whose length a ``Size`` field gives.  When ``size`` covers the
    whole struct the bundled type itself is returned with ``None``; otherwise a
    struct named ``NAME_<size in hex>`` with the top-level members that fit
    completely, padded to ``size`` bytes (and, as C requires, to a multiple
    of its alignment: an x64 load configuration of 0x94 bytes becomes 0x98).
    """
    from .cparser import Aggregate, parse_declarations, render_declaration
    from .layout import TypeTable

    definition = DEFINITIONS.get(name)
    if definition is None or definition.kind != "struct" or definition.opaque:
        raise KeyError(f"no bundled struct named {name!r}")
    bits = implied_bitness(name) or 64
    table = TypeTable.from_text(bundle([name]))
    layout = table.layout(name, bits)
    if not isinstance(size, int) or size <= 0:
        raise ValueError(f"size must be a positive integer, not {size!r}")
    if size >= layout.size:
        return name, None
    decl = next(d for d in parse_declarations(bundle([name])) if isinstance(d, Aggregate) and d.name == name)
    kept = []
    cursor = 0
    member_iter = iter(layout.members)
    for item in decl.fields:
        # members of an anonymous inline body appear flattened in the layout: consume them together
        names = _field_member_names(item)
        members = [next(member_iter) for _ in names]
        end = max(m.offset + m.size for m in members)
        if end > size:
            break
        kept.append(item)
        cursor = end
    short = f"{name}_{size:X}"
    text = render_declaration(Aggregate("struct", short, tuple(kept)))
    if cursor < size:
        text = text[:-len("};")] + f"    __padding uint8_t _{cursor:x}[{size - cursor}];\n}};"
    return short, text


def _field_member_names(item) -> List[str]:
    if item.name is not None or item.inline is None:
        return [item.name]
    names: List[str] = []
    for inner in item.inline.fields:
        names.extend(_field_member_names(inner))
    return names


def definable(names: Iterable[str], build: str = _builds.DEFAULT_BUILD) -> Tuple[str, ...]:
    """``names`` without the opaque types (those are only declared, never defined)."""
    table = definitions(build)
    return tuple(n for n in names if not table[n].opaque)


def implied_bitness(name: str) -> Optional[int]:
    """32 or 64 for a ``*32``/``*64`` type, ``None`` for one whose layout does not depend on the bitness."""
    return 32 if name.endswith("32") else 64 if name.endswith("64") else None


def layout_names() -> Tuple[str, ...]:
    """Every bundled struct and union whose member offsets can be shown (opaque types excluded), sorted."""
    return tuple(sorted(n for n, d in DEFINITIONS.items() if d.kind != "enum" and not d.opaque))


def enum_names() -> Tuple[str, ...]:
    return tuple(n for n, d in DEFINITIONS.items() if d.kind == "enum")


#: Bitness-neutral names defined as aliases of the native structures (``PEB`` -> ``PEB64`` in a 64-bit view).
ALIAS_BASES: Tuple[str, ...] = (
    "PEB", "TEB", "PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY", "RTL_USER_PROCESS_PARAMETERS", "NT_TIB", "CONTEXT",
    "EXCEPTION_RECORD", "EXCEPTION_POINTERS", "RTL_CRITICAL_SECTION", "KPCR", "KPRCB", "IMAGE_NT_HEADERS",
)


def alias_declarations(bitness: int, skip: Iterable[str] = ()) -> Tuple[Tuple[str, str, str], ...]:
    """``(alias, target, typedef text)``: ``PEB``/``PPEB`` for ``PEB64`` in a 64-bit view, and so on.

    ``skip`` names aliases that must not be defined (for example because the
    view already has a type of that name).
    """
    if bitness not in BITNESSES:
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    skipped = set(skip)
    result: List[Tuple[str, str, str]] = []
    for base in ALIAS_BASES:
        target = f"{base}{bitness}"
        kind = DEFINITIONS[target].kind
        for alias, text in ((base, f"typedef {kind} {target} {base};"),
                            (f"P{base}", f"typedef {kind} {target}* P{base};")):
            if alias not in skipped:
                result.append((alias, target, text))
    return tuple(result)


def header_keys() -> Tuple[Tuple[str, int], ...]:
    return tuple(HEADER_TYPES)


def type_name(name: str, bitness: int) -> str:
    """C type name for a header index entry: ``type_name("TEB", 32) == "TEB32"``."""
    try:
        return HEADER_TYPES[(name, bitness)]
    except KeyError:
        raise KeyError(f"no header named {name!r} for {bitness}-bit") from None


def _headers() -> Dict[Tuple[str, int], str]:
    return {key: bundle([type_name(*key)]) for key in HEADER_TYPES}


#: ``(structure name, bitness)`` -> self-contained C header text.
HEADERS: Mapping[Tuple[str, int], str] = MappingProxyType(_headers())


def definition(name: str) -> Optional[Definition]:
    return DEFINITIONS.get(name)
