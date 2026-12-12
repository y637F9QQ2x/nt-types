"""Definitions that differ from Windows 11 24H2, per build (generated; see :mod:`builds`).

Each entry is ``(name, kind, needs, refs, text)``.  The layouts come from the
public symbols of each build as rendered by the Vergilius Project (CC0; only
layout facts are reproduced, see THIRD_PARTY_NOTICES.md); members
that exist with the same size in the bundled 24H2 definition keep its type
(typed pointers, offset pointers, enumerations), the others get the type the
symbols give.  Every padding byte is spelled out.  The 32-bit loader and
process-parameter structures of Windows 11 22H2 (no 32-bit kernel exists)
follow the 64-bit member list with 32-bit pointers, the rule the 24H2 ones
and every earlier x86 build follow.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, Tuple

OVERRIDES: Mapping[str, Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...], str], ...]] = MappingProxyType({
    '7sp1': (
        ('XSTATE_CONFIGURATION', 'struct',
         ('XSTATE_FEATURE',),
         (), """
struct XSTATE_CONFIGURATION
{
    uint64_t EnabledFeatures;                               // 0x000
    uint32_t Size;                                          // 0x008
    uint32_t OptimizedSave : 1;
    struct XSTATE_FEATURE Features[64];                     // 0x010
};
"""),
        ('KUSER_SHARED_DATA', 'struct',
         ('KSYSTEM_TIME', 'LARGE_INTEGER', 'XSTATE_CONFIGURATION'),
         (), """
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
    uint32_t Reserved2[7];                                  // 0x248
    uint32_t NtProductType;                                 // 0x264
    uint8_t ProductTypeIsValid;                             // 0x268
    __padding uint8_t _269[3];
    uint32_t NtMajorVersion;                                // 0x26c
    uint32_t NtMinorVersion;                                // 0x270
    uint8_t ProcessorFeatures[64];                          // 0x274
    uint32_t Reserved1;                                     // 0x2b4
    uint32_t Reserved3;                                     // 0x2b8
    uint32_t TimeSlip;                                      // 0x2bc
    uint32_t AlternativeArchitecture;                       // 0x2c0
    uint32_t AltArchitecturePad[1];                         // 0x2c4
    union LARGE_INTEGER SystemExpirationDate;               // 0x2c8
    uint32_t SuiteMask;                                     // 0x2d0
    uint8_t KdDebuggerEnabled;                              // 0x2d4
    uint8_t NXSupportPolicy;                                // 0x2d5
    __padding uint8_t _2d6[2];
    uint32_t ActiveConsoleId;                               // 0x2d8
    uint32_t DismountCount;                                 // 0x2dc
    uint32_t ComPlusPackage;                                // 0x2e0
    uint32_t LastSystemRITEventTickCount;                   // 0x2e4
    uint32_t NumberOfPhysicalPages;                         // 0x2e8
    uint8_t SafeBootMode;                                   // 0x2ec
    union
    {
        uint8_t TscQpcData;                                 // 0x2ed
        struct
        {
            uint8_t TscQpcEnabled : 1;
            uint8_t TscQpcSpareFlag : 1;
            uint8_t TscQpcShift : 6;
        };
    };
    uint8_t TscQpcPad[2];                                   // 0x2ee
    union
    {
        uint32_t SharedDataFlags;                           // 0x2f0
        struct
        {
            uint32_t DbgErrorPortPresent : 1;
            uint32_t DbgElevationEnabled : 1;
            uint32_t DbgVirtEnabled : 1;
            uint32_t DbgInstallerDetectEnabled : 1;
            uint32_t DbgSystemDllRelocated : 1;
            uint32_t DbgDynProcessorEnabled : 1;
            uint32_t DbgSEHValidationEnabled : 1;
            uint32_t SpareBits : 25;
        };
    };
    uint32_t DataFlagsPad[1];                               // 0x2f4
    uint64_t TestRetInstruction;                            // 0x2f8
    uint32_t SystemCall;                                    // 0x300
    uint32_t SystemCallReturn;                              // 0x304
    uint64_t SystemCallPad[3];                              // 0x308
    union
    {
        struct
        {
            struct KSYSTEM_TIME TickCount;                  // 0x320
            uint32_t TickCountPad[1];                       // 0x32c
        };
        uint64_t TickCountQuad;                             // 0x320
        uint32_t ReservedTickCountOverlay[3];               // 0x320
    };
    uint32_t Cookie;                                        // 0x330
    uint32_t CookiePad[1];                                  // 0x334
    int64_t ConsoleSessionForegroundProcessId;              // 0x338
    uint32_t Wow64SharedInformation[16];                    // 0x340
    uint16_t UserModeGlobalLogger[16];                      // 0x380
    uint32_t ImageFileExecutionOptions;                     // 0x3a0
    uint32_t LangGenerationCount;                           // 0x3a4
    uint64_t Reserved5;                                     // 0x3a8
    uint64_t InterruptTimeBias;                             // 0x3b0
    uint64_t TscQpcBias;                                    // 0x3b8
    uint32_t ActiveProcessorCount;                          // 0x3c0
    uint16_t ActiveGroupCount;                              // 0x3c4
    uint16_t Reserved4;                                     // 0x3c6
    uint32_t AitSamplingValue;                              // 0x3c8
    uint32_t AppCompatFlag;                                 // 0x3cc
    uint64_t SystemDllNativeRelocation;                     // 0x3d0
    uint32_t SystemDllWowRelocation;                        // 0x3d8
    uint32_t XStatePad[1];                                  // 0x3dc
    struct XSTATE_CONFIGURATION XState;                     // 0x3e0
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS32', 'struct',
         ('CURDIR32', 'RTL_DRIVE_LETTER_CURDIR32', 'UNICODE_STRING32'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY32', 'struct',
         ('LARGE_INTEGER', 'LDR_INIT_ORDER_LINKS32', 'LDR_LOAD_ORDER_LINKS32', 'LDR_MEMORY_ORDER_LINKS32',
          'LIST_ENTRY32', 'UNICODE_STRING32'),
         ('_ACTIVATION_CONTEXT',), """
struct LDR_DATA_TABLE_ENTRY32
{
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderLinks;     // 0x008
    struct LDR_INIT_ORDER_LINKS32 InInitializationOrderLinks;  // 0x010
    void* __ptr32 DllBase;                                  // 0x018
    void* __ptr32 EntryPoint;                               // 0x01c
    uint32_t SizeOfImage;                                   // 0x020
    struct UNICODE_STRING32 FullDllName;                    // 0x024
    struct UNICODE_STRING32 BaseDllName;                    // 0x02c
    uint32_t Flags;                                         // 0x034
    uint16_t LoadCount;                                     // 0x038
    uint16_t TlsIndex;                                      // 0x03a
    union
    {
        struct LIST_ENTRY32 HashLinks;                      // 0x03c
        struct
        {
            void* __ptr32 SectionPointer;                   // 0x03c
            uint32_t CheckSum;                              // 0x040
        };
    };
    union
    {
        uint32_t TimeDateStamp;                             // 0x044
        void* __ptr32 LoadedImports;                        // 0x044
    };
    struct _ACTIVATION_CONTEXT* __ptr32 EntryPointActivationContext;  // 0x048
    void* __ptr32 PatchInformation;                         // 0x04c
    struct LIST_ENTRY32 ForwarderLinks;                     // 0x050
    struct LIST_ENTRY32 ServiceTagLinks;                    // 0x058
    struct LIST_ENTRY32 StaticLinks;                        // 0x060
    void* __ptr32 ContextInformation;                       // 0x068
    uint32_t OriginalBase;                                  // 0x06c
    union LARGE_INTEGER LoadTime;                           // 0x070
};
"""),
        ('PEB32', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY32', 'ULARGE_INTEGER', 'UNICODE_STRING32'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA32', 'RTL_BITMAP32', 'RTL_CRITICAL_SECTION32',
          'RTL_USER_PROCESS_PARAMETERS32'), """
struct PEB32
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsLegacyProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t SpareBits : 3;
        };
    };
    void* __ptr32 Mutant;                                   // 0x004
    void* __ptr32 ImageBaseAddress;                         // 0x008
    struct PEB_LDR_DATA32* __ptr32 Ldr;                     // 0x00c
    struct RTL_USER_PROCESS_PARAMETERS32* __ptr32 ProcessParameters;  // 0x010
    void* __ptr32 SubSystemData;                            // 0x014
    void* __ptr32 ProcessHeap;                              // 0x018
    struct RTL_CRITICAL_SECTION32* __ptr32 FastPebLock;     // 0x01c
    void* __ptr32 AtlThunkSListPtr;                         // 0x020
    void* __ptr32 IFEOKey;                                  // 0x024
    union
    {
        uint32_t CrossProcessFlags;                         // 0x028
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ReservedBits0 : 27;
        };
    };
    union
    {
        void* __ptr32* __ptr32 KernelCallbackTable;         // 0x02c
        void* __ptr32 UserSharedInfoPtr;                    // 0x02c
    };
    uint32_t SystemReserved;                                // 0x030
    uint32_t AtlThunkSListPtr32;                            // 0x034
    struct API_SET_NAMESPACE* __ptr32 ApiSetMap;            // 0x038
    uint32_t TlsExpansionCounter;                           // 0x03c
    struct RTL_BITMAP32* __ptr32 TlsBitmap;                 // 0x040
    uint32_t TlsBitmapBits[2];                              // 0x044
    void* __ptr32 ReadOnlySharedMemoryBase;                 // 0x04c
    uint32_t HotpatchInformation;                           // 0x050
    void* __ptr32* __ptr32 ReadOnlyStaticServerData;        // 0x054
    void* __ptr32 AnsiCodePageData;                         // 0x058
    void* __ptr32 OemCodePageData;                          // 0x05c
    void* __ptr32 UnicodeCaseTableData;                     // 0x060
    uint32_t NumberOfProcessors;                            // 0x064
    uint32_t NtGlobalFlag;                                  // 0x068
    __padding uint8_t _6c[4];
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x070
    uint32_t HeapSegmentReserve;                            // 0x078
    uint32_t HeapSegmentCommit;                             // 0x07c
    uint32_t HeapDeCommitTotalFreeThreshold;                // 0x080
    uint32_t HeapDeCommitFreeBlockThreshold;                // 0x084
    uint32_t NumberOfHeaps;                                 // 0x088
    uint32_t MaximumNumberOfHeaps;                          // 0x08c
    void* __ptr32* __ptr32 ProcessHeaps;                    // 0x090
    void* __ptr32 GdiSharedHandleTable;                     // 0x094
    void* __ptr32 ProcessStarterHelper;                     // 0x098
    uint32_t GdiDCAttributeList;                            // 0x09c
    struct RTL_CRITICAL_SECTION32* __ptr32 LoaderLock;      // 0x0a0
    uint32_t OSMajorVersion;                                // 0x0a4
    uint32_t OSMinorVersion;                                // 0x0a8
    uint16_t OSBuildNumber;                                 // 0x0ac
    uint16_t OSCSDVersion;                                  // 0x0ae
    uint32_t OSPlatformId;                                  // 0x0b0
    uint32_t ImageSubsystem;                                // 0x0b4
    uint32_t ImageSubsystemMajorVersion;                    // 0x0b8
    uint32_t ImageSubsystemMinorVersion;                    // 0x0bc
    uint32_t ActiveProcessAffinityMask;                     // 0x0c0
    uint32_t GdiHandleBuffer[34];                           // 0x0c4
    void* __ptr32 PostProcessInitRoutine;                   // 0x14c
    struct RTL_BITMAP32* __ptr32 TlsExpansionBitmap;        // 0x150
    uint32_t TlsExpansionBitmapBits[32];                    // 0x154
    uint32_t SessionId;                                     // 0x1d4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x1d8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x1e0
    void* __ptr32 pShimData;                                // 0x1e8
    void* __ptr32 AppCompatInfo;                            // 0x1ec
    struct UNICODE_STRING32 CSDVersion;                     // 0x1f0
    void* __ptr32 ActivationContextData;                    // 0x1f8
    void* __ptr32 ProcessAssemblyStorageMap;                // 0x1fc
    void* __ptr32 SystemDefaultActivationContextData;       // 0x200
    void* __ptr32 SystemAssemblyStorageMap;                 // 0x204
    uint32_t MinimumStackCommit;                            // 0x208
    uint32_t FlsCallback;                                   // 0x20c
    struct LIST_ENTRY32 FlsListHead;                        // 0x210
    uint32_t FlsBitmap;                                     // 0x218
    uint32_t FlsBitmapBits[4];                              // 0x21c
    uint32_t FlsHighIndex;                                  // 0x22c
    void* __ptr32 WerRegistrationData;                      // 0x230
    void* __ptr32 WerShipAssertPtr;                         // 0x234
    uint32_t pContextData;                                  // 0x238
    void* __ptr32 pImageHeaderHash;                         // 0x23c
    union
    {
        uint32_t TracingFlags;                              // 0x240
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t SpareTracingBits : 30;
        };
    };
    __padding uint8_t _244[4];
};
"""),
        ('GDI_TEB_BATCH32', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH32
{
    uint32_t Offset;                                        // 0x000
    uint32_t HDC;                                           // 0x004
    uint32_t Buffer[310];                                   // 0x008
};
"""),
        ('TEB32', 'struct',
         ('CLIENT_ID32', 'GDI_TEB_BATCH32', 'GUID', 'LIST_ENTRY32', 'NT_TIB32', 'PROCESSOR_NUMBER',
          'UNICODE_STRING32'),
         ('ACTIVATION_CONTEXT_STACK32', 'PEB32', 'TEB_ACTIVE_FRAME32'), """
struct TEB32
{
    struct NT_TIB32 NtTib;                                  // 0x000
    void* __ptr32 EnvironmentPointer;                       // 0x01c
    struct CLIENT_ID32 ClientId;                            // 0x020
    void* __ptr32 ActiveRpcHandle;                          // 0x028
    void* __ptr32* __ptr32 ThreadLocalStoragePointer;       // 0x02c
    struct PEB32* __ptr32 ProcessEnvironmentBlock;          // 0x030
    uint32_t LastErrorValue;                                // 0x034
    uint32_t CountOfOwnedCriticalSections;                  // 0x038
    void* __ptr32 CsrClientThread;                          // 0x03c
    void* __ptr32 Win32ThreadInfo;                          // 0x040
    uint32_t User32Reserved[26];                            // 0x044
    uint32_t UserReserved[5];                               // 0x0ac
    void* __ptr32 WOW32Reserved;                            // 0x0c0
    uint32_t CurrentLocale;                                 // 0x0c4
    uint32_t FpSoftwareStatusRegister;                      // 0x0c8
    uint32_t SystemReserved1[54];                           // 0x0cc
    int32_t ExceptionCode;                                  // 0x1a4
    struct ACTIVATION_CONTEXT_STACK32* __ptr32 ActivationContextStackPointer;  // 0x1a8
    uint8_t SpareBytes[36];                                 // 0x1ac
    uint32_t TxFsContext;                                   // 0x1d0
    struct GDI_TEB_BATCH32 GdiTebBatch;                     // 0x1d4
    struct CLIENT_ID32 RealClientId;                        // 0x6b4
    void* __ptr32 GdiCachedProcessHandle;                   // 0x6bc
    uint32_t GdiClientPID;                                  // 0x6c0
    uint32_t GdiClientTID;                                  // 0x6c4
    void* __ptr32 GdiThreadLocalInfo;                       // 0x6c8
    uint32_t Win32ClientInfo[62];                           // 0x6cc
    void* __ptr32 glDispatchTable[233];                     // 0x7c4
    uint32_t glReserved1[29];                               // 0xb68
    void* __ptr32 glReserved2;                              // 0xbdc
    void* __ptr32 glSectionInfo;                            // 0xbe0
    void* __ptr32 glSection;                                // 0xbe4
    void* __ptr32 glTable;                                  // 0xbe8
    void* __ptr32 glCurrentRC;                              // 0xbec
    void* __ptr32 glContext;                                // 0xbf0
    uint32_t LastStatusValue;                               // 0xbf4
    struct UNICODE_STRING32 StaticUnicodeString;            // 0xbf8
    wchar16 StaticUnicodeBuffer[261];                       // 0xc00
    __padding uint8_t _e0a[2];
    void* __ptr32 DeallocationStack;                        // 0xe0c
    void* __ptr32 TlsSlots[64];                             // 0xe10
    struct LIST_ENTRY32 TlsLinks;                           // 0xf10
    void* __ptr32 Vdm;                                      // 0xf18
    void* __ptr32 ReservedForNtRpc;                         // 0xf1c
    void* __ptr32 DbgSsReserved[2];                         // 0xf20
    uint32_t HardErrorMode;                                 // 0xf28
    void* __ptr32 Instrumentation[9];                       // 0xf2c
    struct GUID ActivityId;                                 // 0xf50
    void* __ptr32 SubProcessTag;                            // 0xf60
    uint32_t EtwLocalData;                                  // 0xf64
    void* __ptr32 EtwTraceData;                             // 0xf68
    void* __ptr32 WinSockData;                              // 0xf6c
    uint32_t GdiBatchCount;                                 // 0xf70
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0xf74
        uint32_t IdealProcessorValue;                       // 0xf74
        struct
        {
            uint8_t ReservedPad0;                           // 0xf74
            uint8_t ReservedPad1;                           // 0xf75
            uint8_t ReservedPad2;                           // 0xf76
            uint8_t IdealProcessor;                         // 0xf77
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0xf78
    void* __ptr32 ReservedForPerf;                          // 0xf7c
    void* __ptr32 ReservedForOle;                           // 0xf80
    uint32_t WaitingOnLoaderLock;                           // 0xf84
    void* __ptr32 SavedPriorityState;                       // 0xf88
    uint32_t SoftPatchPtr1;                                 // 0xf8c
    void* __ptr32 ThreadPoolData;                           // 0xf90
    void* __ptr32* __ptr32 TlsExpansionSlots;               // 0xf94
    uint32_t MuiGeneration;                                 // 0xf98
    uint32_t IsImpersonating;                               // 0xf9c
    void* __ptr32 NlsCache;                                 // 0xfa0
    void* __ptr32 pShimData;                                // 0xfa4
    uint32_t HeapVirtualAffinity;                           // 0xfa8
    void* __ptr32 CurrentTransactionHandle;                 // 0xfac
    struct TEB_ACTIVE_FRAME32* __ptr32 ActiveFrame;         // 0xfb0
    void* __ptr32 FlsData;                                  // 0xfb4
    void* __ptr32 PreferredLanguages;                       // 0xfb8
    void* __ptr32 UserPrefLanguages;                        // 0xfbc
    void* __ptr32 MergedPrefLanguages;                      // 0xfc0
    uint32_t MuiImpersonation;                              // 0xfc4
    union
    {
        uint16_t CrossTebFlags;                             // 0xfc8
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0xfca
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
            uint16_t SpareSameTebBits : 5;
        };
    };
    void* __ptr32 TxnScopeEnterCallback;                    // 0xfcc
    void* __ptr32 TxnScopeExitCallback;                     // 0xfd0
    void* __ptr32 TxnScopeContext;                          // 0xfd4
    uint32_t LockCount;                                     // 0xfd8
    uint32_t SpareUlong0;                                   // 0xfdc
    void* __ptr32 ResourceRetValue;                         // 0xfe0
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS64', 'struct',
         ('CURDIR64', 'RTL_DRIVE_LETTER_CURDIR64', 'UNICODE_STRING64'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY64', 'struct',
         ('LARGE_INTEGER', 'LDR_INIT_ORDER_LINKS64', 'LDR_LOAD_ORDER_LINKS64', 'LDR_MEMORY_ORDER_LINKS64',
          'LIST_ENTRY64', 'UNICODE_STRING64'),
         ('_ACTIVATION_CONTEXT',), """
struct LDR_DATA_TABLE_ENTRY64
{
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderLinks;     // 0x010
    struct LDR_INIT_ORDER_LINKS64 InInitializationOrderLinks;  // 0x020
    void* __ptr64 DllBase;                                  // 0x030
    void* __ptr64 EntryPoint;                               // 0x038
    uint32_t SizeOfImage;                                   // 0x040
    __padding uint8_t _44[4];
    struct UNICODE_STRING64 FullDllName;                    // 0x048
    struct UNICODE_STRING64 BaseDllName;                    // 0x058
    uint32_t Flags;                                         // 0x068
    uint16_t LoadCount;                                     // 0x06c
    uint16_t TlsIndex;                                      // 0x06e
    union
    {
        struct LIST_ENTRY64 HashLinks;                      // 0x070
        struct
        {
            void* __ptr64 SectionPointer;                   // 0x070
            uint32_t CheckSum;                              // 0x078
        };
    };
    union
    {
        uint32_t TimeDateStamp;                             // 0x080
        void* __ptr64 LoadedImports;                        // 0x080
    };
    struct _ACTIVATION_CONTEXT* __ptr64 EntryPointActivationContext;  // 0x088
    void* __ptr64 PatchInformation;                         // 0x090
    struct LIST_ENTRY64 ForwarderLinks;                     // 0x098
    struct LIST_ENTRY64 ServiceTagLinks;                    // 0x0a8
    struct LIST_ENTRY64 StaticLinks;                        // 0x0b8
    void* __ptr64 ContextInformation;                       // 0x0c8
    uint64_t OriginalBase;                                  // 0x0d0
    union LARGE_INTEGER LoadTime;                           // 0x0d8
};
"""),
        ('PEB64', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY64', 'ULARGE_INTEGER', 'UNICODE_STRING64'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA64', 'RTL_BITMAP64', 'RTL_CRITICAL_SECTION64',
          'RTL_USER_PROCESS_PARAMETERS64'), """
struct PEB64
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsLegacyProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t SpareBits : 3;
        };
    };
    __padding uint8_t _4[4];
    void* __ptr64 Mutant;                                   // 0x008
    void* __ptr64 ImageBaseAddress;                         // 0x010
    struct PEB_LDR_DATA64* __ptr64 Ldr;                     // 0x018
    struct RTL_USER_PROCESS_PARAMETERS64* __ptr64 ProcessParameters;  // 0x020
    void* __ptr64 SubSystemData;                            // 0x028
    void* __ptr64 ProcessHeap;                              // 0x030
    struct RTL_CRITICAL_SECTION64* __ptr64 FastPebLock;     // 0x038
    void* __ptr64 AtlThunkSListPtr;                         // 0x040
    void* __ptr64 IFEOKey;                                  // 0x048
    union
    {
        uint32_t CrossProcessFlags;                         // 0x050
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ReservedBits0 : 27;
        };
    };
    __padding uint8_t _54[4];
    union
    {
        void* __ptr64* __ptr64 KernelCallbackTable;         // 0x058
        void* __ptr64 UserSharedInfoPtr;                    // 0x058
    };
    uint32_t SystemReserved;                                // 0x060
    uint32_t AtlThunkSListPtr32;                            // 0x064
    struct API_SET_NAMESPACE* __ptr64 ApiSetMap;            // 0x068
    uint32_t TlsExpansionCounter;                           // 0x070
    __padding uint8_t _74[4];
    struct RTL_BITMAP64* __ptr64 TlsBitmap;                 // 0x078
    uint32_t TlsBitmapBits[2];                              // 0x080
    void* __ptr64 ReadOnlySharedMemoryBase;                 // 0x088
    void* __ptr64 HotpatchInformation;                      // 0x090
    void* __ptr64* __ptr64 ReadOnlyStaticServerData;        // 0x098
    void* __ptr64 AnsiCodePageData;                         // 0x0a0
    void* __ptr64 OemCodePageData;                          // 0x0a8
    void* __ptr64 UnicodeCaseTableData;                     // 0x0b0
    uint32_t NumberOfProcessors;                            // 0x0b8
    uint32_t NtGlobalFlag;                                  // 0x0bc
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x0c0
    uint64_t HeapSegmentReserve;                            // 0x0c8
    uint64_t HeapSegmentCommit;                             // 0x0d0
    uint64_t HeapDeCommitTotalFreeThreshold;                // 0x0d8
    uint64_t HeapDeCommitFreeBlockThreshold;                // 0x0e0
    uint32_t NumberOfHeaps;                                 // 0x0e8
    uint32_t MaximumNumberOfHeaps;                          // 0x0ec
    void* __ptr64* __ptr64 ProcessHeaps;                    // 0x0f0
    void* __ptr64 GdiSharedHandleTable;                     // 0x0f8
    void* __ptr64 ProcessStarterHelper;                     // 0x100
    uint32_t GdiDCAttributeList;                            // 0x108
    __padding uint8_t _10c[4];
    struct RTL_CRITICAL_SECTION64* __ptr64 LoaderLock;      // 0x110
    uint32_t OSMajorVersion;                                // 0x118
    uint32_t OSMinorVersion;                                // 0x11c
    uint16_t OSBuildNumber;                                 // 0x120
    uint16_t OSCSDVersion;                                  // 0x122
    uint32_t OSPlatformId;                                  // 0x124
    uint32_t ImageSubsystem;                                // 0x128
    uint32_t ImageSubsystemMajorVersion;                    // 0x12c
    uint32_t ImageSubsystemMinorVersion;                    // 0x130
    __padding uint8_t _134[4];
    uint64_t ActiveProcessAffinityMask;                     // 0x138
    uint32_t GdiHandleBuffer[60];                           // 0x140
    void* __ptr64 PostProcessInitRoutine;                   // 0x230
    struct RTL_BITMAP64* __ptr64 TlsExpansionBitmap;        // 0x238
    uint32_t TlsExpansionBitmapBits[32];                    // 0x240
    uint32_t SessionId;                                     // 0x2c0
    __padding uint8_t _2c4[4];
    union ULARGE_INTEGER AppCompatFlags;                    // 0x2c8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x2d0
    void* __ptr64 pShimData;                                // 0x2d8
    void* __ptr64 AppCompatInfo;                            // 0x2e0
    struct UNICODE_STRING64 CSDVersion;                     // 0x2e8
    void* __ptr64 ActivationContextData;                    // 0x2f8
    void* __ptr64 ProcessAssemblyStorageMap;                // 0x300
    void* __ptr64 SystemDefaultActivationContextData;       // 0x308
    void* __ptr64 SystemAssemblyStorageMap;                 // 0x310
    uint64_t MinimumStackCommit;                            // 0x318
    void* __ptr64 FlsCallback;                              // 0x320
    struct LIST_ENTRY64 FlsListHead;                        // 0x328
    void* __ptr64 FlsBitmap;                                // 0x338
    uint32_t FlsBitmapBits[4];                              // 0x340
    uint32_t FlsHighIndex;                                  // 0x350
    __padding uint8_t _354[4];
    void* __ptr64 WerRegistrationData;                      // 0x358
    void* __ptr64 WerShipAssertPtr;                         // 0x360
    void* __ptr64 pContextData;                             // 0x368
    void* __ptr64 pImageHeaderHash;                         // 0x370
    union
    {
        uint32_t TracingFlags;                              // 0x378
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t SpareTracingBits : 30;
        };
    };
    __padding uint8_t _37c[4];
};
"""),
        ('GDI_TEB_BATCH64', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH64
{
    uint32_t Offset;                                        // 0x000
    __padding uint8_t _4[4];
    uint64_t HDC;                                           // 0x008
    uint32_t Buffer[310];                                   // 0x010
};
"""),
        ('TEB64', 'struct',
         ('CLIENT_ID64', 'GDI_TEB_BATCH64', 'GUID', 'LIST_ENTRY64', 'NT_TIB64', 'PROCESSOR_NUMBER',
          'UNICODE_STRING64'),
         ('ACTIVATION_CONTEXT_STACK64', 'PEB64', 'TEB_ACTIVE_FRAME64'), """
struct TEB64
{
    struct NT_TIB64 NtTib;                                  // 0x000
    void* __ptr64 EnvironmentPointer;                       // 0x038
    struct CLIENT_ID64 ClientId;                            // 0x040
    void* __ptr64 ActiveRpcHandle;                          // 0x050
    void* __ptr64* __ptr64 ThreadLocalStoragePointer;       // 0x058
    struct PEB64* __ptr64 ProcessEnvironmentBlock;          // 0x060
    uint32_t LastErrorValue;                                // 0x068
    uint32_t CountOfOwnedCriticalSections;                  // 0x06c
    void* __ptr64 CsrClientThread;                          // 0x070
    void* __ptr64 Win32ThreadInfo;                          // 0x078
    uint32_t User32Reserved[26];                            // 0x080
    uint32_t UserReserved[5];                               // 0x0e8
    __padding uint8_t _fc[4];
    void* __ptr64 WOW32Reserved;                            // 0x100
    uint32_t CurrentLocale;                                 // 0x108
    uint32_t FpSoftwareStatusRegister;                      // 0x10c
    void* __ptr64 SystemReserved1[54];                      // 0x110
    int32_t ExceptionCode;                                  // 0x2c0
    __padding uint8_t _2c4[4];
    struct ACTIVATION_CONTEXT_STACK64* __ptr64 ActivationContextStackPointer;  // 0x2c8
    uint8_t SpareBytes[24];                                 // 0x2d0
    uint32_t TxFsContext;                                   // 0x2e8
    __padding uint8_t _2ec[4];
    struct GDI_TEB_BATCH64 GdiTebBatch;                     // 0x2f0
    struct CLIENT_ID64 RealClientId;                        // 0x7d8
    void* __ptr64 GdiCachedProcessHandle;                   // 0x7e8
    uint32_t GdiClientPID;                                  // 0x7f0
    uint32_t GdiClientTID;                                  // 0x7f4
    void* __ptr64 GdiThreadLocalInfo;                       // 0x7f8
    uint64_t Win32ClientInfo[62];                           // 0x800
    void* __ptr64 glDispatchTable[233];                     // 0x9f0
    uint64_t glReserved1[29];                               // 0x1138
    void* __ptr64 glReserved2;                              // 0x1220
    void* __ptr64 glSectionInfo;                            // 0x1228
    void* __ptr64 glSection;                                // 0x1230
    void* __ptr64 glTable;                                  // 0x1238
    void* __ptr64 glCurrentRC;                              // 0x1240
    void* __ptr64 glContext;                                // 0x1248
    uint32_t LastStatusValue;                               // 0x1250
    __padding uint8_t _1254[4];
    struct UNICODE_STRING64 StaticUnicodeString;            // 0x1258
    wchar16 StaticUnicodeBuffer[261];                       // 0x1268
    __padding uint8_t _1472[6];
    void* __ptr64 DeallocationStack;                        // 0x1478
    void* __ptr64 TlsSlots[64];                             // 0x1480
    struct LIST_ENTRY64 TlsLinks;                           // 0x1680
    void* __ptr64 Vdm;                                      // 0x1690
    void* __ptr64 ReservedForNtRpc;                         // 0x1698
    void* __ptr64 DbgSsReserved[2];                         // 0x16a0
    uint32_t HardErrorMode;                                 // 0x16b0
    __padding uint8_t _16b4[4];
    void* __ptr64 Instrumentation[11];                      // 0x16b8
    struct GUID ActivityId;                                 // 0x1710
    void* __ptr64 SubProcessTag;                            // 0x1720
    void* __ptr64 EtwLocalData;                             // 0x1728
    void* __ptr64 EtwTraceData;                             // 0x1730
    void* __ptr64 WinSockData;                              // 0x1738
    uint32_t GdiBatchCount;                                 // 0x1740
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0x1744
        uint32_t IdealProcessorValue;                       // 0x1744
        struct
        {
            uint8_t ReservedPad0;                           // 0x1744
            uint8_t ReservedPad1;                           // 0x1745
            uint8_t ReservedPad2;                           // 0x1746
            uint8_t IdealProcessor;                         // 0x1747
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0x1748
    __padding uint8_t _174c[4];
    void* __ptr64 ReservedForPerf;                          // 0x1750
    void* __ptr64 ReservedForOle;                           // 0x1758
    uint32_t WaitingOnLoaderLock;                           // 0x1760
    __padding uint8_t _1764[4];
    void* __ptr64 SavedPriorityState;                       // 0x1768
    uint64_t SoftPatchPtr1;                                 // 0x1770
    void* __ptr64 ThreadPoolData;                           // 0x1778
    void* __ptr64* __ptr64 TlsExpansionSlots;               // 0x1780
    void* __ptr64 DeallocationBStore;                       // 0x1788
    void* __ptr64 BStoreLimit;                              // 0x1790
    uint32_t MuiGeneration;                                 // 0x1798
    uint32_t IsImpersonating;                               // 0x179c
    void* __ptr64 NlsCache;                                 // 0x17a0
    void* __ptr64 pShimData;                                // 0x17a8
    uint32_t HeapVirtualAffinity;                           // 0x17b0
    __padding uint8_t _17b4[4];
    void* __ptr64 CurrentTransactionHandle;                 // 0x17b8
    struct TEB_ACTIVE_FRAME64* __ptr64 ActiveFrame;         // 0x17c0
    void* __ptr64 FlsData;                                  // 0x17c8
    void* __ptr64 PreferredLanguages;                       // 0x17d0
    void* __ptr64 UserPrefLanguages;                        // 0x17d8
    void* __ptr64 MergedPrefLanguages;                      // 0x17e0
    uint32_t MuiImpersonation;                              // 0x17e8
    union
    {
        uint16_t CrossTebFlags;                             // 0x17ec
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0x17ee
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
            uint16_t SpareSameTebBits : 5;
        };
    };
    void* __ptr64 TxnScopeEnterCallback;                    // 0x17f0
    void* __ptr64 TxnScopeExitCallback;                     // 0x17f8
    void* __ptr64 TxnScopeContext;                          // 0x1800
    uint32_t LockCount;                                     // 0x1808
    uint32_t SpareUlong0;                                   // 0x180c
    void* __ptr64 ResourceRetValue;                         // 0x1810
};
"""),
        ('KPRCB64', 'struct',
         (),
         ('_KTHREAD',), """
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
    uint8_t PrcbPad00[3];                                   // 0x021
    uint32_t Number;                                        // 0x024
    uint64_t RspBase;                                       // 0x028
    uint64_t PrcbLock;                                      // 0x030
    uint64_t PrcbPad01;                                     // 0x038
    __padding uint8_t _40[19648];
};
"""),
        ('KPRCB32', 'struct',
         (),
         ('_KTHREAD',), """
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
            uint8_t CpuStepping;                            // 0x016
            uint8_t CpuModel;                               // 0x017
        };
    };
    __padding uint8_t _18[13840];
};
"""),
        ('KPCR32', 'struct',
         ('KPRCB32', 'NT_TIB32'),
         ('EXCEPTION_REGISTRATION_RECORD32',), """
struct KPCR32
{
    union
    {
        struct NT_TIB32 NtTib;                              // 0x000
        struct
        {
            struct EXCEPTION_REGISTRATION_RECORD32* __ptr32 Used_ExceptionList;  // 0x000
            void* __ptr32 Used_StackBase;                   // 0x004
            void* __ptr32 Spare2;                           // 0x008
            void* __ptr32 TssCopy;                          // 0x00c
            uint32_t ContextSwitches;                       // 0x010
            uint32_t SetMemberCopy;                         // 0x014
            void* __ptr32 Used_Self;                        // 0x018
        };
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
};
"""),
    ),
    '8.1': (
        ('XSTATE_CONFIGURATION', 'struct',
         ('XSTATE_FEATURE',),
         (), """
struct XSTATE_CONFIGURATION
{
    uint64_t EnabledFeatures;                               // 0x000
    uint64_t EnabledVolatileFeatures;                       // 0x008
    uint32_t Size;                                          // 0x010
    uint32_t OptimizedSave : 1;
    struct XSTATE_FEATURE Features[64];                     // 0x018
};
"""),
        ('KUSER_SHARED_DATA', 'struct',
         ('KSYSTEM_TIME', 'LARGE_INTEGER', 'XSTATE_CONFIGURATION'),
         (), """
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
    uint32_t Reserved2;                                     // 0x260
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
    uint32_t AltArchitecturePad[1];                         // 0x2c4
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
    uint8_t Reserved6[2];                                   // 0x2d6
    uint32_t ActiveConsoleId;                               // 0x2d8
    uint32_t DismountCount;                                 // 0x2dc
    uint32_t ComPlusPackage;                                // 0x2e0
    uint32_t LastSystemRITEventTickCount;                   // 0x2e4
    uint32_t NumberOfPhysicalPages;                         // 0x2e8
    uint8_t SafeBootMode;                                   // 0x2ec
    uint8_t Reserved12[3];                                  // 0x2ed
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
            uint32_t SpareBits : 24;
        };
    };
    uint32_t DataFlagsPad[1];                               // 0x2f4
    uint64_t TestRetInstruction;                            // 0x2f8
    int64_t QpcFrequency;                                   // 0x300
    uint64_t SystemCallPad[3];                              // 0x308
    union
    {
        struct
        {
            struct KSYSTEM_TIME TickCount;                  // 0x320
            uint32_t TickCountPad[1];                       // 0x32c
        };
        uint64_t TickCountQuad;                             // 0x320
        uint32_t ReservedTickCountOverlay[3];               // 0x320
    };
    uint32_t Cookie;                                        // 0x330
    uint32_t CookiePad[1];                                  // 0x334
    int64_t ConsoleSessionForegroundProcessId;              // 0x338
    uint64_t TimeUpdateLock;                                // 0x340
    uint64_t BaselineSystemTimeQpc;                         // 0x348
    uint64_t BaselineInterruptTimeQpc;                      // 0x350
    uint64_t QpcSystemTimeIncrement;                        // 0x358
    uint64_t QpcInterruptTimeIncrement;                     // 0x360
    uint32_t QpcSystemTimeIncrement32;                      // 0x368
    uint32_t QpcInterruptTimeIncrement32;                   // 0x36c
    uint8_t QpcSystemTimeIncrementShift;                    // 0x370
    uint8_t QpcInterruptTimeIncrementShift;                 // 0x371
    uint16_t UnparkedProcessorCount;                        // 0x372
    uint8_t Reserved8[12];                                  // 0x374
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
            uint8_t QpcShift;                               // 0x3c7
        };
    };
    union LARGE_INTEGER TimeZoneBiasEffectiveStart;         // 0x3c8
    union LARGE_INTEGER TimeZoneBiasEffectiveEnd;           // 0x3d0
    struct XSTATE_CONFIGURATION XState;                     // 0x3d8
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS32', 'struct',
         ('CURDIR32', 'RTL_DRIVE_LETTER_CURDIR32', 'UNICODE_STRING32'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY32', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS32', 'LDR_LOAD_ORDER_LINKS32',
          'LDR_MEMORY_ORDER_LINKS32', 'LIST_ENTRY32', 'RTL_BALANCED_NODE32', 'UNICODE_STRING32'),
         ('LDR_DDAG_NODE32', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY32
{
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderLinks;     // 0x008
    union
    {
        struct LDR_INIT_ORDER_LINKS32 InInitializationOrderLinks;  // 0x010
        struct LIST_ENTRY32 InProgressLinks;                // 0x010
    };
    void* __ptr32 DllBase;                                  // 0x018
    void* __ptr32 EntryPoint;                               // 0x01c
    uint32_t SizeOfImage;                                   // 0x020
    struct UNICODE_STRING32 FullDllName;                    // 0x024
    struct UNICODE_STRING32 BaseDllName;                    // 0x02c
    union
    {
        uint8_t FlagGroup[4];                               // 0x034
        uint32_t Flags;                                     // 0x034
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t ReservedFlags2 : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ReservedFlags5 : 3;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                             // 0x038
    uint16_t TlsIndex;                                      // 0x03a
    struct LIST_ENTRY32 HashLinks;                          // 0x03c
    uint32_t TimeDateStamp;                                 // 0x044
    struct _ACTIVATION_CONTEXT* __ptr32 EntryPointActivationContext;  // 0x048
    void* __ptr32 Lock;                                     // 0x04c
    struct LDR_DDAG_NODE32* __ptr32 DdagNode;               // 0x050
    struct LIST_ENTRY32 NodeModuleLink;                     // 0x054
    void* __ptr32 SnapContext;                              // 0x05c
    void* __ptr32 ParentDllBase;                            // 0x060
    void* __ptr32 SwitchBackContext;                        // 0x064
    struct RTL_BALANCED_NODE32 BaseAddressIndexNode;        // 0x068
    struct RTL_BALANCED_NODE32 MappingInfoIndexNode;        // 0x074
    uint32_t OriginalBase;                                  // 0x080
    __padding uint8_t _84[4];
    union LARGE_INTEGER LoadTime;                           // 0x088
    uint32_t BaseNameHashValue;                             // 0x090
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x094
    uint32_t ImplicitPathOptions;                           // 0x098
    __padding uint8_t _9c[4];
};
"""),
        ('PEB32', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY32', 'ULARGE_INTEGER', 'UNICODE_STRING32'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA32', 'RTL_BITMAP32', 'RTL_CRITICAL_SECTION32',
          'RTL_USER_PROCESS_PARAMETERS32'), """
struct PEB32
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t IsPackagedProcess : 1;
            uint8_t IsAppContainer : 1;
            uint8_t IsProtectedProcessLight : 1;
            uint8_t SpareBits : 1;
        };
    };
    void* __ptr32 Mutant;                                   // 0x004
    void* __ptr32 ImageBaseAddress;                         // 0x008
    struct PEB_LDR_DATA32* __ptr32 Ldr;                     // 0x00c
    struct RTL_USER_PROCESS_PARAMETERS32* __ptr32 ProcessParameters;  // 0x010
    void* __ptr32 SubSystemData;                            // 0x014
    void* __ptr32 ProcessHeap;                              // 0x018
    struct RTL_CRITICAL_SECTION32* __ptr32 FastPebLock;     // 0x01c
    void* __ptr32 AtlThunkSListPtr;                         // 0x020
    void* __ptr32 IFEOKey;                                  // 0x024
    union
    {
        uint32_t CrossProcessFlags;                         // 0x028
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ReservedBits0 : 27;
        };
    };
    union
    {
        void* __ptr32* __ptr32 KernelCallbackTable;         // 0x02c
        void* __ptr32 UserSharedInfoPtr;                    // 0x02c
    };
    uint32_t SystemReserved;                                // 0x030
    uint32_t AtlThunkSListPtr32;                            // 0x034
    struct API_SET_NAMESPACE* __ptr32 ApiSetMap;            // 0x038
    uint32_t TlsExpansionCounter;                           // 0x03c
    struct RTL_BITMAP32* __ptr32 TlsBitmap;                 // 0x040
    uint32_t TlsBitmapBits[2];                              // 0x044
    void* __ptr32 ReadOnlySharedMemoryBase;                 // 0x04c
    uint32_t SparePvoid0;                                   // 0x050
    void* __ptr32* __ptr32 ReadOnlyStaticServerData;        // 0x054
    void* __ptr32 AnsiCodePageData;                         // 0x058
    void* __ptr32 OemCodePageData;                          // 0x05c
    void* __ptr32 UnicodeCaseTableData;                     // 0x060
    uint32_t NumberOfProcessors;                            // 0x064
    uint32_t NtGlobalFlag;                                  // 0x068
    __padding uint8_t _6c[4];
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x070
    uint32_t HeapSegmentReserve;                            // 0x078
    uint32_t HeapSegmentCommit;                             // 0x07c
    uint32_t HeapDeCommitTotalFreeThreshold;                // 0x080
    uint32_t HeapDeCommitFreeBlockThreshold;                // 0x084
    uint32_t NumberOfHeaps;                                 // 0x088
    uint32_t MaximumNumberOfHeaps;                          // 0x08c
    void* __ptr32* __ptr32 ProcessHeaps;                    // 0x090
    void* __ptr32 GdiSharedHandleTable;                     // 0x094
    void* __ptr32 ProcessStarterHelper;                     // 0x098
    uint32_t GdiDCAttributeList;                            // 0x09c
    struct RTL_CRITICAL_SECTION32* __ptr32 LoaderLock;      // 0x0a0
    uint32_t OSMajorVersion;                                // 0x0a4
    uint32_t OSMinorVersion;                                // 0x0a8
    uint16_t OSBuildNumber;                                 // 0x0ac
    uint16_t OSCSDVersion;                                  // 0x0ae
    uint32_t OSPlatformId;                                  // 0x0b0
    uint32_t ImageSubsystem;                                // 0x0b4
    uint32_t ImageSubsystemMajorVersion;                    // 0x0b8
    uint32_t ImageSubsystemMinorVersion;                    // 0x0bc
    uint32_t ActiveProcessAffinityMask;                     // 0x0c0
    uint32_t GdiHandleBuffer[34];                           // 0x0c4
    void* __ptr32 PostProcessInitRoutine;                   // 0x14c
    struct RTL_BITMAP32* __ptr32 TlsExpansionBitmap;        // 0x150
    uint32_t TlsExpansionBitmapBits[32];                    // 0x154
    uint32_t SessionId;                                     // 0x1d4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x1d8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x1e0
    void* __ptr32 pShimData;                                // 0x1e8
    void* __ptr32 AppCompatInfo;                            // 0x1ec
    struct UNICODE_STRING32 CSDVersion;                     // 0x1f0
    void* __ptr32 ActivationContextData;                    // 0x1f8
    void* __ptr32 ProcessAssemblyStorageMap;                // 0x1fc
    void* __ptr32 SystemDefaultActivationContextData;       // 0x200
    void* __ptr32 SystemAssemblyStorageMap;                 // 0x204
    uint32_t MinimumStackCommit;                            // 0x208
    uint32_t FlsCallback;                                   // 0x20c
    struct LIST_ENTRY32 FlsListHead;                        // 0x210
    uint32_t FlsBitmap;                                     // 0x218
    uint32_t FlsBitmapBits[4];                              // 0x21c
    uint32_t FlsHighIndex;                                  // 0x22c
    void* __ptr32 WerRegistrationData;                      // 0x230
    void* __ptr32 WerShipAssertPtr;                         // 0x234
    uint32_t pUnused;                                       // 0x238
    void* __ptr32 pImageHeaderHash;                         // 0x23c
    union
    {
        uint32_t TracingFlags;                              // 0x240
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    __padding uint8_t _244[4];
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x248
};
"""),
        ('GDI_TEB_BATCH32', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH32
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    uint32_t HDC;                                           // 0x004
    uint32_t Buffer[310];                                   // 0x008
};
"""),
        ('TEB32', 'struct',
         ('CLIENT_ID32', 'GDI_TEB_BATCH32', 'GUID', 'LIST_ENTRY32', 'NT_TIB32', 'PROCESSOR_NUMBER',
          'UNICODE_STRING32'),
         ('ACTIVATION_CONTEXT_STACK32', 'PEB32', 'TEB_ACTIVE_FRAME32'), """
struct TEB32
{
    struct NT_TIB32 NtTib;                                  // 0x000
    void* __ptr32 EnvironmentPointer;                       // 0x01c
    struct CLIENT_ID32 ClientId;                            // 0x020
    void* __ptr32 ActiveRpcHandle;                          // 0x028
    void* __ptr32* __ptr32 ThreadLocalStoragePointer;       // 0x02c
    struct PEB32* __ptr32 ProcessEnvironmentBlock;          // 0x030
    uint32_t LastErrorValue;                                // 0x034
    uint32_t CountOfOwnedCriticalSections;                  // 0x038
    void* __ptr32 CsrClientThread;                          // 0x03c
    void* __ptr32 Win32ThreadInfo;                          // 0x040
    uint32_t User32Reserved[26];                            // 0x044
    uint32_t UserReserved[5];                               // 0x0ac
    void* __ptr32 WOW32Reserved;                            // 0x0c0
    uint32_t CurrentLocale;                                 // 0x0c4
    uint32_t FpSoftwareStatusRegister;                      // 0x0c8
    uint32_t SystemReserved1[54];                           // 0x0cc
    int32_t ExceptionCode;                                  // 0x1a4
    struct ACTIVATION_CONTEXT_STACK32* __ptr32 ActivationContextStackPointer;  // 0x1a8
    uint8_t SpareBytes[36];                                 // 0x1ac
    uint32_t TxFsContext;                                   // 0x1d0
    struct GDI_TEB_BATCH32 GdiTebBatch;                     // 0x1d4
    struct CLIENT_ID32 RealClientId;                        // 0x6b4
    void* __ptr32 GdiCachedProcessHandle;                   // 0x6bc
    uint32_t GdiClientPID;                                  // 0x6c0
    uint32_t GdiClientTID;                                  // 0x6c4
    void* __ptr32 GdiThreadLocalInfo;                       // 0x6c8
    uint32_t Win32ClientInfo[62];                           // 0x6cc
    void* __ptr32 glDispatchTable[233];                     // 0x7c4
    uint32_t glReserved1[29];                               // 0xb68
    void* __ptr32 glReserved2;                              // 0xbdc
    void* __ptr32 glSectionInfo;                            // 0xbe0
    void* __ptr32 glSection;                                // 0xbe4
    void* __ptr32 glTable;                                  // 0xbe8
    void* __ptr32 glCurrentRC;                              // 0xbec
    void* __ptr32 glContext;                                // 0xbf0
    uint32_t LastStatusValue;                               // 0xbf4
    struct UNICODE_STRING32 StaticUnicodeString;            // 0xbf8
    wchar16 StaticUnicodeBuffer[261];                       // 0xc00
    __padding uint8_t _e0a[2];
    void* __ptr32 DeallocationStack;                        // 0xe0c
    void* __ptr32 TlsSlots[64];                             // 0xe10
    struct LIST_ENTRY32 TlsLinks;                           // 0xf10
    void* __ptr32 Vdm;                                      // 0xf18
    void* __ptr32 ReservedForNtRpc;                         // 0xf1c
    void* __ptr32 DbgSsReserved[2];                         // 0xf20
    uint32_t HardErrorMode;                                 // 0xf28
    void* __ptr32 Instrumentation[9];                       // 0xf2c
    struct GUID ActivityId;                                 // 0xf50
    void* __ptr32 SubProcessTag;                            // 0xf60
    void* __ptr32 PerflibData;                              // 0xf64
    void* __ptr32 EtwTraceData;                             // 0xf68
    void* __ptr32 WinSockData;                              // 0xf6c
    uint32_t GdiBatchCount;                                 // 0xf70
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0xf74
        uint32_t IdealProcessorValue;                       // 0xf74
        struct
        {
            uint8_t ReservedPad0;                           // 0xf74
            uint8_t ReservedPad1;                           // 0xf75
            uint8_t ReservedPad2;                           // 0xf76
            uint8_t IdealProcessor;                         // 0xf77
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0xf78
    void* __ptr32 ReservedForPerf;                          // 0xf7c
    void* __ptr32 ReservedForOle;                           // 0xf80
    uint32_t WaitingOnLoaderLock;                           // 0xf84
    void* __ptr32 SavedPriorityState;                       // 0xf88
    uint32_t ReservedForCodeCoverage;                       // 0xf8c
    void* __ptr32 ThreadPoolData;                           // 0xf90
    void* __ptr32* __ptr32 TlsExpansionSlots;               // 0xf94
    uint32_t MuiGeneration;                                 // 0xf98
    uint32_t IsImpersonating;                               // 0xf9c
    void* __ptr32 NlsCache;                                 // 0xfa0
    void* __ptr32 pShimData;                                // 0xfa4
    uint16_t HeapVirtualAffinity;                           // 0xfa8
    uint16_t LowFragHeapDataSlot;                           // 0xfaa
    void* __ptr32 CurrentTransactionHandle;                 // 0xfac
    struct TEB_ACTIVE_FRAME32* __ptr32 ActiveFrame;         // 0xfb0
    void* __ptr32 FlsData;                                  // 0xfb4
    void* __ptr32 PreferredLanguages;                       // 0xfb8
    void* __ptr32 UserPrefLanguages;                        // 0xfbc
    void* __ptr32 MergedPrefLanguages;                      // 0xfc0
    uint32_t MuiImpersonation;                              // 0xfc4
    union
    {
        uint16_t CrossTebFlags;                             // 0xfc8
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0xfca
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
            uint16_t SpareSameTebBits : 4;
        };
    };
    void* __ptr32 TxnScopeEnterCallback;                    // 0xfcc
    void* __ptr32 TxnScopeExitCallback;                     // 0xfd0
    void* __ptr32 TxnScopeContext;                          // 0xfd4
    uint32_t LockCount;                                     // 0xfd8
    uint32_t SpareUlong0;                                   // 0xfdc
    void* __ptr32 ResourceRetValue;                         // 0xfe0
    void* __ptr32 ReservedForWdf;                           // 0xfe4
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS64', 'struct',
         ('CURDIR64', 'RTL_DRIVE_LETTER_CURDIR64', 'UNICODE_STRING64'),
         (), """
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
    __padding uint8_t _40c[4];
};
"""),
        ('LDR_DATA_TABLE_ENTRY64', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS64', 'LDR_LOAD_ORDER_LINKS64',
          'LDR_MEMORY_ORDER_LINKS64', 'LIST_ENTRY64', 'RTL_BALANCED_NODE64', 'UNICODE_STRING64'),
         ('LDR_DDAG_NODE64', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY64
{
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderLinks;     // 0x010
    union
    {
        struct LDR_INIT_ORDER_LINKS64 InInitializationOrderLinks;  // 0x020
        struct LIST_ENTRY64 InProgressLinks;                // 0x020
    };
    void* __ptr64 DllBase;                                  // 0x030
    void* __ptr64 EntryPoint;                               // 0x038
    uint32_t SizeOfImage;                                   // 0x040
    __padding uint8_t _44[4];
    struct UNICODE_STRING64 FullDllName;                    // 0x048
    struct UNICODE_STRING64 BaseDllName;                    // 0x058
    union
    {
        uint8_t FlagGroup[4];                               // 0x068
        uint32_t Flags;                                     // 0x068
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t ReservedFlags2 : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ReservedFlags5 : 3;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                             // 0x06c
    uint16_t TlsIndex;                                      // 0x06e
    struct LIST_ENTRY64 HashLinks;                          // 0x070
    uint32_t TimeDateStamp;                                 // 0x080
    __padding uint8_t _84[4];
    struct _ACTIVATION_CONTEXT* __ptr64 EntryPointActivationContext;  // 0x088
    void* __ptr64 Lock;                                     // 0x090
    struct LDR_DDAG_NODE64* __ptr64 DdagNode;               // 0x098
    struct LIST_ENTRY64 NodeModuleLink;                     // 0x0a0
    void* __ptr64 SnapContext;                              // 0x0b0
    void* __ptr64 ParentDllBase;                            // 0x0b8
    void* __ptr64 SwitchBackContext;                        // 0x0c0
    struct RTL_BALANCED_NODE64 BaseAddressIndexNode;        // 0x0c8
    struct RTL_BALANCED_NODE64 MappingInfoIndexNode;        // 0x0e0
    uint64_t OriginalBase;                                  // 0x0f8
    union LARGE_INTEGER LoadTime;                           // 0x100
    uint32_t BaseNameHashValue;                             // 0x108
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x10c
    uint32_t ImplicitPathOptions;                           // 0x110
    __padding uint8_t _114[4];
};
"""),
        ('PEB64', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY64', 'ULARGE_INTEGER', 'UNICODE_STRING64'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA64', 'RTL_BITMAP64', 'RTL_CRITICAL_SECTION64',
          'RTL_USER_PROCESS_PARAMETERS64'), """
struct PEB64
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t IsPackagedProcess : 1;
            uint8_t IsAppContainer : 1;
            uint8_t IsProtectedProcessLight : 1;
            uint8_t SpareBits : 1;
        };
    };
    uint8_t Padding0[4];                                    // 0x004
    void* __ptr64 Mutant;                                   // 0x008
    void* __ptr64 ImageBaseAddress;                         // 0x010
    struct PEB_LDR_DATA64* __ptr64 Ldr;                     // 0x018
    struct RTL_USER_PROCESS_PARAMETERS64* __ptr64 ProcessParameters;  // 0x020
    void* __ptr64 SubSystemData;                            // 0x028
    void* __ptr64 ProcessHeap;                              // 0x030
    struct RTL_CRITICAL_SECTION64* __ptr64 FastPebLock;     // 0x038
    void* __ptr64 AtlThunkSListPtr;                         // 0x040
    void* __ptr64 IFEOKey;                                  // 0x048
    union
    {
        uint32_t CrossProcessFlags;                         // 0x050
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ReservedBits0 : 27;
        };
    };
    uint8_t Padding1[4];                                    // 0x054
    union
    {
        void* __ptr64* __ptr64 KernelCallbackTable;         // 0x058
        void* __ptr64 UserSharedInfoPtr;                    // 0x058
    };
    uint32_t SystemReserved;                                // 0x060
    uint32_t AtlThunkSListPtr32;                            // 0x064
    struct API_SET_NAMESPACE* __ptr64 ApiSetMap;            // 0x068
    uint32_t TlsExpansionCounter;                           // 0x070
    uint8_t Padding2[4];                                    // 0x074
    struct RTL_BITMAP64* __ptr64 TlsBitmap;                 // 0x078
    uint32_t TlsBitmapBits[2];                              // 0x080
    void* __ptr64 ReadOnlySharedMemoryBase;                 // 0x088
    void* __ptr64 SparePvoid0;                              // 0x090
    void* __ptr64* __ptr64 ReadOnlyStaticServerData;        // 0x098
    void* __ptr64 AnsiCodePageData;                         // 0x0a0
    void* __ptr64 OemCodePageData;                          // 0x0a8
    void* __ptr64 UnicodeCaseTableData;                     // 0x0b0
    uint32_t NumberOfProcessors;                            // 0x0b8
    uint32_t NtGlobalFlag;                                  // 0x0bc
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x0c0
    uint64_t HeapSegmentReserve;                            // 0x0c8
    uint64_t HeapSegmentCommit;                             // 0x0d0
    uint64_t HeapDeCommitTotalFreeThreshold;                // 0x0d8
    uint64_t HeapDeCommitFreeBlockThreshold;                // 0x0e0
    uint32_t NumberOfHeaps;                                 // 0x0e8
    uint32_t MaximumNumberOfHeaps;                          // 0x0ec
    void* __ptr64* __ptr64 ProcessHeaps;                    // 0x0f0
    void* __ptr64 GdiSharedHandleTable;                     // 0x0f8
    void* __ptr64 ProcessStarterHelper;                     // 0x100
    uint32_t GdiDCAttributeList;                            // 0x108
    uint8_t Padding3[4];                                    // 0x10c
    struct RTL_CRITICAL_SECTION64* __ptr64 LoaderLock;      // 0x110
    uint32_t OSMajorVersion;                                // 0x118
    uint32_t OSMinorVersion;                                // 0x11c
    uint16_t OSBuildNumber;                                 // 0x120
    uint16_t OSCSDVersion;                                  // 0x122
    uint32_t OSPlatformId;                                  // 0x124
    uint32_t ImageSubsystem;                                // 0x128
    uint32_t ImageSubsystemMajorVersion;                    // 0x12c
    uint32_t ImageSubsystemMinorVersion;                    // 0x130
    uint8_t Padding4[4];                                    // 0x134
    uint64_t ActiveProcessAffinityMask;                     // 0x138
    uint32_t GdiHandleBuffer[60];                           // 0x140
    void* __ptr64 PostProcessInitRoutine;                   // 0x230
    struct RTL_BITMAP64* __ptr64 TlsExpansionBitmap;        // 0x238
    uint32_t TlsExpansionBitmapBits[32];                    // 0x240
    uint32_t SessionId;                                     // 0x2c0
    uint8_t Padding5[4];                                    // 0x2c4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x2c8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x2d0
    void* __ptr64 pShimData;                                // 0x2d8
    void* __ptr64 AppCompatInfo;                            // 0x2e0
    struct UNICODE_STRING64 CSDVersion;                     // 0x2e8
    void* __ptr64 ActivationContextData;                    // 0x2f8
    void* __ptr64 ProcessAssemblyStorageMap;                // 0x300
    void* __ptr64 SystemDefaultActivationContextData;       // 0x308
    void* __ptr64 SystemAssemblyStorageMap;                 // 0x310
    uint64_t MinimumStackCommit;                            // 0x318
    void* __ptr64 FlsCallback;                              // 0x320
    struct LIST_ENTRY64 FlsListHead;                        // 0x328
    void* __ptr64 FlsBitmap;                                // 0x338
    uint32_t FlsBitmapBits[4];                              // 0x340
    uint32_t FlsHighIndex;                                  // 0x350
    __padding uint8_t _354[4];
    void* __ptr64 WerRegistrationData;                      // 0x358
    void* __ptr64 WerShipAssertPtr;                         // 0x360
    void* __ptr64 pUnused;                                  // 0x368
    void* __ptr64 pImageHeaderHash;                         // 0x370
    union
    {
        uint32_t TracingFlags;                              // 0x378
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    uint8_t Padding6[4];                                    // 0x37c
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x380
};
"""),
        ('GDI_TEB_BATCH64', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH64
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    __padding uint8_t _4[4];
    uint64_t HDC;                                           // 0x008
    uint32_t Buffer[310];                                   // 0x010
};
"""),
        ('TEB64', 'struct',
         ('CLIENT_ID64', 'GDI_TEB_BATCH64', 'GUID', 'LIST_ENTRY64', 'NT_TIB64', 'PROCESSOR_NUMBER',
          'UNICODE_STRING64'),
         ('ACTIVATION_CONTEXT_STACK64', 'PEB64', 'TEB_ACTIVE_FRAME64'), """
struct TEB64
{
    struct NT_TIB64 NtTib;                                  // 0x000
    void* __ptr64 EnvironmentPointer;                       // 0x038
    struct CLIENT_ID64 ClientId;                            // 0x040
    void* __ptr64 ActiveRpcHandle;                          // 0x050
    void* __ptr64* __ptr64 ThreadLocalStoragePointer;       // 0x058
    struct PEB64* __ptr64 ProcessEnvironmentBlock;          // 0x060
    uint32_t LastErrorValue;                                // 0x068
    uint32_t CountOfOwnedCriticalSections;                  // 0x06c
    void* __ptr64 CsrClientThread;                          // 0x070
    void* __ptr64 Win32ThreadInfo;                          // 0x078
    uint32_t User32Reserved[26];                            // 0x080
    uint32_t UserReserved[5];                               // 0x0e8
    __padding uint8_t _fc[4];
    void* __ptr64 WOW32Reserved;                            // 0x100
    uint32_t CurrentLocale;                                 // 0x108
    uint32_t FpSoftwareStatusRegister;                      // 0x10c
    void* __ptr64 SystemReserved1[54];                      // 0x110
    int32_t ExceptionCode;                                  // 0x2c0
    uint8_t Padding0[4];                                    // 0x2c4
    struct ACTIVATION_CONTEXT_STACK64* __ptr64 ActivationContextStackPointer;  // 0x2c8
    uint8_t SpareBytes[24];                                 // 0x2d0
    uint32_t TxFsContext;                                   // 0x2e8
    uint8_t Padding1[4];                                    // 0x2ec
    struct GDI_TEB_BATCH64 GdiTebBatch;                     // 0x2f0
    struct CLIENT_ID64 RealClientId;                        // 0x7d8
    void* __ptr64 GdiCachedProcessHandle;                   // 0x7e8
    uint32_t GdiClientPID;                                  // 0x7f0
    uint32_t GdiClientTID;                                  // 0x7f4
    void* __ptr64 GdiThreadLocalInfo;                       // 0x7f8
    uint64_t Win32ClientInfo[62];                           // 0x800
    void* __ptr64 glDispatchTable[233];                     // 0x9f0
    uint64_t glReserved1[29];                               // 0x1138
    void* __ptr64 glReserved2;                              // 0x1220
    void* __ptr64 glSectionInfo;                            // 0x1228
    void* __ptr64 glSection;                                // 0x1230
    void* __ptr64 glTable;                                  // 0x1238
    void* __ptr64 glCurrentRC;                              // 0x1240
    void* __ptr64 glContext;                                // 0x1248
    uint32_t LastStatusValue;                               // 0x1250
    uint8_t Padding2[4];                                    // 0x1254
    struct UNICODE_STRING64 StaticUnicodeString;            // 0x1258
    wchar16 StaticUnicodeBuffer[261];                       // 0x1268
    uint8_t Padding3[6];                                    // 0x1472
    void* __ptr64 DeallocationStack;                        // 0x1478
    void* __ptr64 TlsSlots[64];                             // 0x1480
    struct LIST_ENTRY64 TlsLinks;                           // 0x1680
    void* __ptr64 Vdm;                                      // 0x1690
    void* __ptr64 ReservedForNtRpc;                         // 0x1698
    void* __ptr64 DbgSsReserved[2];                         // 0x16a0
    uint32_t HardErrorMode;                                 // 0x16b0
    uint8_t Padding4[4];                                    // 0x16b4
    void* __ptr64 Instrumentation[11];                      // 0x16b8
    struct GUID ActivityId;                                 // 0x1710
    void* __ptr64 SubProcessTag;                            // 0x1720
    void* __ptr64 PerflibData;                              // 0x1728
    void* __ptr64 EtwTraceData;                             // 0x1730
    void* __ptr64 WinSockData;                              // 0x1738
    uint32_t GdiBatchCount;                                 // 0x1740
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0x1744
        uint32_t IdealProcessorValue;                       // 0x1744
        struct
        {
            uint8_t ReservedPad0;                           // 0x1744
            uint8_t ReservedPad1;                           // 0x1745
            uint8_t ReservedPad2;                           // 0x1746
            uint8_t IdealProcessor;                         // 0x1747
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0x1748
    uint8_t Padding5[4];                                    // 0x174c
    void* __ptr64 ReservedForPerf;                          // 0x1750
    void* __ptr64 ReservedForOle;                           // 0x1758
    uint32_t WaitingOnLoaderLock;                           // 0x1760
    uint8_t Padding6[4];                                    // 0x1764
    void* __ptr64 SavedPriorityState;                       // 0x1768
    uint64_t ReservedForCodeCoverage;                       // 0x1770
    void* __ptr64 ThreadPoolData;                           // 0x1778
    void* __ptr64* __ptr64 TlsExpansionSlots;               // 0x1780
    void* __ptr64 DeallocationBStore;                       // 0x1788
    void* __ptr64 BStoreLimit;                              // 0x1790
    uint32_t MuiGeneration;                                 // 0x1798
    uint32_t IsImpersonating;                               // 0x179c
    void* __ptr64 NlsCache;                                 // 0x17a0
    void* __ptr64 pShimData;                                // 0x17a8
    uint16_t HeapVirtualAffinity;                           // 0x17b0
    uint16_t LowFragHeapDataSlot;                           // 0x17b2
    uint8_t Padding7[4];                                    // 0x17b4
    void* __ptr64 CurrentTransactionHandle;                 // 0x17b8
    struct TEB_ACTIVE_FRAME64* __ptr64 ActiveFrame;         // 0x17c0
    void* __ptr64 FlsData;                                  // 0x17c8
    void* __ptr64 PreferredLanguages;                       // 0x17d0
    void* __ptr64 UserPrefLanguages;                        // 0x17d8
    void* __ptr64 MergedPrefLanguages;                      // 0x17e0
    uint32_t MuiImpersonation;                              // 0x17e8
    union
    {
        uint16_t CrossTebFlags;                             // 0x17ec
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0x17ee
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
            uint16_t SpareSameTebBits : 4;
        };
    };
    void* __ptr64 TxnScopeEnterCallback;                    // 0x17f0
    void* __ptr64 TxnScopeExitCallback;                     // 0x17f8
    void* __ptr64 TxnScopeContext;                          // 0x1800
    uint32_t LockCount;                                     // 0x1808
    uint32_t SpareUlong0;                                   // 0x180c
    void* __ptr64 ResourceRetValue;                         // 0x1810
    void* __ptr64 ReservedForWdf;                           // 0x1818
};
"""),
        ('KPRCB64', 'struct',
         (),
         ('_KTHREAD',), """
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
    uint8_t PrcbPad00[1];                                   // 0x023
    uint32_t Number;                                        // 0x024
    uint64_t RspBase;                                       // 0x028
    uint64_t PrcbLock;                                      // 0x030
    void* __ptr64 PriorityState;                            // 0x038
    __padding uint8_t _40[23872];
};
"""),
        ('KPRCB32', 'struct',
         (),
         ('_KTHREAD',), """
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
            uint8_t CpuStepping;                            // 0x016
            uint8_t CpuModel;                               // 0x017
        };
    };
    __padding uint8_t _18[18080];
};
"""),
    ),
    '1507': (
        ('XSTATE_CONFIGURATION', 'struct',
         ('XSTATE_FEATURE',),
         (), """
struct XSTATE_CONFIGURATION
{
    uint64_t EnabledFeatures;                               // 0x000
    uint64_t EnabledVolatileFeatures;                       // 0x008
    uint32_t Size;                                          // 0x010
    uint32_t OptimizedSave : 1;
    uint32_t CompactionEnabled : 1;
    struct XSTATE_FEATURE Features[64];                     // 0x018
    uint64_t EnabledSupervisorFeatures;                     // 0x218
    uint64_t AlignedFeatures;                               // 0x220
    uint32_t AllFeatureSize;                                // 0x228
    uint32_t AllFeatures[64];                               // 0x22c
    __padding uint8_t _32c[4];
};
"""),
        ('KUSER_SHARED_DATA', 'struct',
         ('KSYSTEM_TIME', 'LARGE_INTEGER', 'XSTATE_CONFIGURATION'),
         (), """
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
    uint8_t Reserved6[2];                                   // 0x2d6
    uint32_t ActiveConsoleId;                               // 0x2d8
    uint32_t DismountCount;                                 // 0x2dc
    uint32_t ComPlusPackage;                                // 0x2e0
    uint32_t LastSystemRITEventTickCount;                   // 0x2e4
    uint32_t NumberOfPhysicalPages;                         // 0x2e8
    uint8_t SafeBootMode;                                   // 0x2ec
    uint8_t Reserved12[3];                                  // 0x2ed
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
            uint32_t SpareBits : 23;
        };
    };
    uint32_t DataFlagsPad[1];                               // 0x2f4
    uint64_t TestRetInstruction;                            // 0x2f8
    int64_t QpcFrequency;                                   // 0x300
    uint64_t SystemCallPad[3];                              // 0x308
    union
    {
        struct
        {
            struct KSYSTEM_TIME TickCount;                  // 0x320
            uint32_t TickCountPad[1];                       // 0x32c
        };
        uint64_t TickCountQuad;                             // 0x320
        uint32_t ReservedTickCountOverlay[3];               // 0x320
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
    uint8_t Reserved8[20];                                  // 0x36c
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
            uint8_t QpcShift;                               // 0x3c7
        };
    };
    union LARGE_INTEGER TimeZoneBiasEffectiveStart;         // 0x3c8
    union LARGE_INTEGER TimeZoneBiasEffectiveEnd;           // 0x3d0
    struct XSTATE_CONFIGURATION XState;                     // 0x3d8
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS32', 'struct',
         ('CURDIR32', 'RTL_DRIVE_LETTER_CURDIR32', 'UNICODE_STRING32'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY32', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS32', 'LDR_LOAD_ORDER_LINKS32',
          'LDR_MEMORY_ORDER_LINKS32', 'LIST_ENTRY32', 'RTL_BALANCED_NODE32', 'UNICODE_STRING32'),
         ('LDR_DDAG_NODE32', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY32
{
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderLinks;     // 0x008
    struct LDR_INIT_ORDER_LINKS32 InInitializationOrderLinks;  // 0x010
    void* __ptr32 DllBase;                                  // 0x018
    void* __ptr32 EntryPoint;                               // 0x01c
    uint32_t SizeOfImage;                                   // 0x020
    struct UNICODE_STRING32 FullDllName;                    // 0x024
    struct UNICODE_STRING32 BaseDllName;                    // 0x02c
    union
    {
        uint8_t FlagGroup[4];                               // 0x034
        uint32_t Flags;                                     // 0x034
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ReservedFlags5 : 3;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                             // 0x038
    uint16_t TlsIndex;                                      // 0x03a
    struct LIST_ENTRY32 HashLinks;                          // 0x03c
    uint32_t TimeDateStamp;                                 // 0x044
    struct _ACTIVATION_CONTEXT* __ptr32 EntryPointActivationContext;  // 0x048
    void* __ptr32 Lock;                                     // 0x04c
    struct LDR_DDAG_NODE32* __ptr32 DdagNode;               // 0x050
    struct LIST_ENTRY32 NodeModuleLink;                     // 0x054
    void* __ptr32 LoadContext;                              // 0x05c
    void* __ptr32 ParentDllBase;                            // 0x060
    void* __ptr32 SwitchBackContext;                        // 0x064
    struct RTL_BALANCED_NODE32 BaseAddressIndexNode;        // 0x068
    struct RTL_BALANCED_NODE32 MappingInfoIndexNode;        // 0x074
    uint32_t OriginalBase;                                  // 0x080
    __padding uint8_t _84[4];
    union LARGE_INTEGER LoadTime;                           // 0x088
    uint32_t BaseNameHashValue;                             // 0x090
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x094
    uint32_t ImplicitPathOptions;                           // 0x098
    uint32_t ReferenceCount;                                // 0x09c
};
"""),
        ('PEB32', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY32', 'ULARGE_INTEGER', 'UNICODE_STRING32'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA32', 'RTL_BITMAP32', 'RTL_CRITICAL_SECTION32',
          'RTL_USER_PROCESS_PARAMETERS32'), """
struct PEB32
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t IsPackagedProcess : 1;
            uint8_t IsAppContainer : 1;
            uint8_t IsProtectedProcessLight : 1;
            uint8_t SpareBits : 1;
        };
    };
    void* __ptr32 Mutant;                                   // 0x004
    void* __ptr32 ImageBaseAddress;                         // 0x008
    struct PEB_LDR_DATA32* __ptr32 Ldr;                     // 0x00c
    struct RTL_USER_PROCESS_PARAMETERS32* __ptr32 ProcessParameters;  // 0x010
    void* __ptr32 SubSystemData;                            // 0x014
    void* __ptr32 ProcessHeap;                              // 0x018
    struct RTL_CRITICAL_SECTION32* __ptr32 FastPebLock;     // 0x01c
    void* __ptr32 AtlThunkSListPtr;                         // 0x020
    void* __ptr32 IFEOKey;                                  // 0x024
    union
    {
        uint32_t CrossProcessFlags;                         // 0x028
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ReservedBits0 : 27;
        };
    };
    union
    {
        void* __ptr32* __ptr32 KernelCallbackTable;         // 0x02c
        void* __ptr32 UserSharedInfoPtr;                    // 0x02c
    };
    uint32_t SystemReserved;                                // 0x030
    uint32_t AtlThunkSListPtr32;                            // 0x034
    struct API_SET_NAMESPACE* __ptr32 ApiSetMap;            // 0x038
    uint32_t TlsExpansionCounter;                           // 0x03c
    struct RTL_BITMAP32* __ptr32 TlsBitmap;                 // 0x040
    uint32_t TlsBitmapBits[2];                              // 0x044
    void* __ptr32 ReadOnlySharedMemoryBase;                 // 0x04c
    uint32_t SparePvoid0;                                   // 0x050
    void* __ptr32* __ptr32 ReadOnlyStaticServerData;        // 0x054
    void* __ptr32 AnsiCodePageData;                         // 0x058
    void* __ptr32 OemCodePageData;                          // 0x05c
    void* __ptr32 UnicodeCaseTableData;                     // 0x060
    uint32_t NumberOfProcessors;                            // 0x064
    uint32_t NtGlobalFlag;                                  // 0x068
    __padding uint8_t _6c[4];
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x070
    uint32_t HeapSegmentReserve;                            // 0x078
    uint32_t HeapSegmentCommit;                             // 0x07c
    uint32_t HeapDeCommitTotalFreeThreshold;                // 0x080
    uint32_t HeapDeCommitFreeBlockThreshold;                // 0x084
    uint32_t NumberOfHeaps;                                 // 0x088
    uint32_t MaximumNumberOfHeaps;                          // 0x08c
    void* __ptr32* __ptr32 ProcessHeaps;                    // 0x090
    void* __ptr32 GdiSharedHandleTable;                     // 0x094
    void* __ptr32 ProcessStarterHelper;                     // 0x098
    uint32_t GdiDCAttributeList;                            // 0x09c
    struct RTL_CRITICAL_SECTION32* __ptr32 LoaderLock;      // 0x0a0
    uint32_t OSMajorVersion;                                // 0x0a4
    uint32_t OSMinorVersion;                                // 0x0a8
    uint16_t OSBuildNumber;                                 // 0x0ac
    uint16_t OSCSDVersion;                                  // 0x0ae
    uint32_t OSPlatformId;                                  // 0x0b0
    uint32_t ImageSubsystem;                                // 0x0b4
    uint32_t ImageSubsystemMajorVersion;                    // 0x0b8
    uint32_t ImageSubsystemMinorVersion;                    // 0x0bc
    uint32_t ActiveProcessAffinityMask;                     // 0x0c0
    uint32_t GdiHandleBuffer[34];                           // 0x0c4
    void* __ptr32 PostProcessInitRoutine;                   // 0x14c
    struct RTL_BITMAP32* __ptr32 TlsExpansionBitmap;        // 0x150
    uint32_t TlsExpansionBitmapBits[32];                    // 0x154
    uint32_t SessionId;                                     // 0x1d4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x1d8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x1e0
    void* __ptr32 pShimData;                                // 0x1e8
    void* __ptr32 AppCompatInfo;                            // 0x1ec
    struct UNICODE_STRING32 CSDVersion;                     // 0x1f0
    void* __ptr32 ActivationContextData;                    // 0x1f8
    void* __ptr32 ProcessAssemblyStorageMap;                // 0x1fc
    void* __ptr32 SystemDefaultActivationContextData;       // 0x200
    void* __ptr32 SystemAssemblyStorageMap;                 // 0x204
    uint32_t MinimumStackCommit;                            // 0x208
    uint32_t FlsCallback;                                   // 0x20c
    struct LIST_ENTRY32 FlsListHead;                        // 0x210
    uint32_t FlsBitmap;                                     // 0x218
    uint32_t FlsBitmapBits[4];                              // 0x21c
    uint32_t FlsHighIndex;                                  // 0x22c
    void* __ptr32 WerRegistrationData;                      // 0x230
    void* __ptr32 WerShipAssertPtr;                         // 0x234
    uint32_t pUnused;                                       // 0x238
    void* __ptr32 pImageHeaderHash;                         // 0x23c
    union
    {
        uint32_t TracingFlags;                              // 0x240
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    __padding uint8_t _244[4];
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x248
};
"""),
        ('GDI_TEB_BATCH32', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH32
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    uint32_t HDC;                                           // 0x004
    uint32_t Buffer[310];                                   // 0x008
};
"""),
        ('TEB32', 'struct',
         ('CLIENT_ID32', 'GDI_TEB_BATCH32', 'GUID', 'LIST_ENTRY32', 'NT_TIB32', 'PROCESSOR_NUMBER',
          'UNICODE_STRING32'),
         ('ACTIVATION_CONTEXT_STACK32', 'PEB32', 'TEB_ACTIVE_FRAME32'), """
struct TEB32
{
    struct NT_TIB32 NtTib;                                  // 0x000
    void* __ptr32 EnvironmentPointer;                       // 0x01c
    struct CLIENT_ID32 ClientId;                            // 0x020
    void* __ptr32 ActiveRpcHandle;                          // 0x028
    void* __ptr32* __ptr32 ThreadLocalStoragePointer;       // 0x02c
    struct PEB32* __ptr32 ProcessEnvironmentBlock;          // 0x030
    uint32_t LastErrorValue;                                // 0x034
    uint32_t CountOfOwnedCriticalSections;                  // 0x038
    void* __ptr32 CsrClientThread;                          // 0x03c
    void* __ptr32 Win32ThreadInfo;                          // 0x040
    uint32_t User32Reserved[26];                            // 0x044
    uint32_t UserReserved[5];                               // 0x0ac
    void* __ptr32 WOW32Reserved;                            // 0x0c0
    uint32_t CurrentLocale;                                 // 0x0c4
    uint32_t FpSoftwareStatusRegister;                      // 0x0c8
    void* __ptr32 ReservedForDebuggerInstrumentation[16];   // 0x0cc
    uint32_t SystemReserved1[38];                           // 0x10c
    int32_t ExceptionCode;                                  // 0x1a4
    struct ACTIVATION_CONTEXT_STACK32* __ptr32 ActivationContextStackPointer;  // 0x1a8
    uint32_t InstrumentationCallbackSp;                     // 0x1ac
    uint32_t InstrumentationCallbackPreviousPc;             // 0x1b0
    uint32_t InstrumentationCallbackPreviousSp;             // 0x1b4
    uint8_t InstrumentationCallbackDisabled;                // 0x1b8
    uint8_t SpareBytes[23];                                 // 0x1b9
    uint32_t TxFsContext;                                   // 0x1d0
    struct GDI_TEB_BATCH32 GdiTebBatch;                     // 0x1d4
    struct CLIENT_ID32 RealClientId;                        // 0x6b4
    void* __ptr32 GdiCachedProcessHandle;                   // 0x6bc
    uint32_t GdiClientPID;                                  // 0x6c0
    uint32_t GdiClientTID;                                  // 0x6c4
    void* __ptr32 GdiThreadLocalInfo;                       // 0x6c8
    uint32_t Win32ClientInfo[62];                           // 0x6cc
    void* __ptr32 glDispatchTable[233];                     // 0x7c4
    uint32_t glReserved1[29];                               // 0xb68
    void* __ptr32 glReserved2;                              // 0xbdc
    void* __ptr32 glSectionInfo;                            // 0xbe0
    void* __ptr32 glSection;                                // 0xbe4
    void* __ptr32 glTable;                                  // 0xbe8
    void* __ptr32 glCurrentRC;                              // 0xbec
    void* __ptr32 glContext;                                // 0xbf0
    uint32_t LastStatusValue;                               // 0xbf4
    struct UNICODE_STRING32 StaticUnicodeString;            // 0xbf8
    wchar16 StaticUnicodeBuffer[261];                       // 0xc00
    __padding uint8_t _e0a[2];
    void* __ptr32 DeallocationStack;                        // 0xe0c
    void* __ptr32 TlsSlots[64];                             // 0xe10
    struct LIST_ENTRY32 TlsLinks;                           // 0xf10
    void* __ptr32 Vdm;                                      // 0xf18
    void* __ptr32 ReservedForNtRpc;                         // 0xf1c
    void* __ptr32 DbgSsReserved[2];                         // 0xf20
    uint32_t HardErrorMode;                                 // 0xf28
    void* __ptr32 Instrumentation[9];                       // 0xf2c
    struct GUID ActivityId;                                 // 0xf50
    void* __ptr32 SubProcessTag;                            // 0xf60
    void* __ptr32 PerflibData;                              // 0xf64
    void* __ptr32 EtwTraceData;                             // 0xf68
    void* __ptr32 WinSockData;                              // 0xf6c
    uint32_t GdiBatchCount;                                 // 0xf70
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0xf74
        uint32_t IdealProcessorValue;                       // 0xf74
        struct
        {
            uint8_t ReservedPad0;                           // 0xf74
            uint8_t ReservedPad1;                           // 0xf75
            uint8_t ReservedPad2;                           // 0xf76
            uint8_t IdealProcessor;                         // 0xf77
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0xf78
    void* __ptr32 ReservedForPerf;                          // 0xf7c
    void* __ptr32 ReservedForOle;                           // 0xf80
    uint32_t WaitingOnLoaderLock;                           // 0xf84
    void* __ptr32 SavedPriorityState;                       // 0xf88
    uint32_t ReservedForCodeCoverage;                       // 0xf8c
    void* __ptr32 ThreadPoolData;                           // 0xf90
    void* __ptr32* __ptr32 TlsExpansionSlots;               // 0xf94
    uint32_t MuiGeneration;                                 // 0xf98
    uint32_t IsImpersonating;                               // 0xf9c
    void* __ptr32 NlsCache;                                 // 0xfa0
    void* __ptr32 pShimData;                                // 0xfa4
    uint16_t HeapVirtualAffinity;                           // 0xfa8
    uint16_t LowFragHeapDataSlot;                           // 0xfaa
    void* __ptr32 CurrentTransactionHandle;                 // 0xfac
    struct TEB_ACTIVE_FRAME32* __ptr32 ActiveFrame;         // 0xfb0
    void* __ptr32 FlsData;                                  // 0xfb4
    void* __ptr32 PreferredLanguages;                       // 0xfb8
    void* __ptr32 UserPrefLanguages;                        // 0xfbc
    void* __ptr32 MergedPrefLanguages;                      // 0xfc0
    uint32_t MuiImpersonation;                              // 0xfc4
    union
    {
        uint16_t CrossTebFlags;                             // 0xfc8
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0xfca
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
            uint16_t SpareSameTebBits : 2;
        };
    };
    void* __ptr32 TxnScopeEnterCallback;                    // 0xfcc
    void* __ptr32 TxnScopeExitCallback;                     // 0xfd0
    void* __ptr32 TxnScopeContext;                          // 0xfd4
    uint32_t LockCount;                                     // 0xfd8
    int32_t WowTebOffset;                                   // 0xfdc
    void* __ptr32 ResourceRetValue;                         // 0xfe0
    void* __ptr32 ReservedForWdf;                           // 0xfe4
    uint64_t ReservedForCrt;                                // 0xfe8
    struct GUID EffectiveContainerId;                       // 0xff0
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS64', 'struct',
         ('CURDIR64', 'RTL_DRIVE_LETTER_CURDIR64', 'UNICODE_STRING64'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY64', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS64', 'LDR_LOAD_ORDER_LINKS64',
          'LDR_MEMORY_ORDER_LINKS64', 'LIST_ENTRY64', 'RTL_BALANCED_NODE64', 'UNICODE_STRING64'),
         ('LDR_DDAG_NODE64', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY64
{
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderLinks;     // 0x010
    struct LDR_INIT_ORDER_LINKS64 InInitializationOrderLinks;  // 0x020
    void* __ptr64 DllBase;                                  // 0x030
    void* __ptr64 EntryPoint;                               // 0x038
    uint32_t SizeOfImage;                                   // 0x040
    __padding uint8_t _44[4];
    struct UNICODE_STRING64 FullDllName;                    // 0x048
    struct UNICODE_STRING64 BaseDllName;                    // 0x058
    union
    {
        uint8_t FlagGroup[4];                               // 0x068
        uint32_t Flags;                                     // 0x068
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ReservedFlags5 : 3;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                             // 0x06c
    uint16_t TlsIndex;                                      // 0x06e
    struct LIST_ENTRY64 HashLinks;                          // 0x070
    uint32_t TimeDateStamp;                                 // 0x080
    __padding uint8_t _84[4];
    struct _ACTIVATION_CONTEXT* __ptr64 EntryPointActivationContext;  // 0x088
    void* __ptr64 Lock;                                     // 0x090
    struct LDR_DDAG_NODE64* __ptr64 DdagNode;               // 0x098
    struct LIST_ENTRY64 NodeModuleLink;                     // 0x0a0
    void* __ptr64 LoadContext;                              // 0x0b0
    void* __ptr64 ParentDllBase;                            // 0x0b8
    void* __ptr64 SwitchBackContext;                        // 0x0c0
    struct RTL_BALANCED_NODE64 BaseAddressIndexNode;        // 0x0c8
    struct RTL_BALANCED_NODE64 MappingInfoIndexNode;        // 0x0e0
    uint64_t OriginalBase;                                  // 0x0f8
    union LARGE_INTEGER LoadTime;                           // 0x100
    uint32_t BaseNameHashValue;                             // 0x108
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x10c
    uint32_t ImplicitPathOptions;                           // 0x110
    uint32_t ReferenceCount;                                // 0x114
};
"""),
        ('PEB64', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY64', 'ULARGE_INTEGER', 'UNICODE_STRING64'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA64', 'RTL_BITMAP64', 'RTL_CRITICAL_SECTION64',
          'RTL_USER_PROCESS_PARAMETERS64'), """
struct PEB64
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
        struct
        {
            uint8_t ImageUsesLargePages : 1;
            uint8_t IsProtectedProcess : 1;
            uint8_t IsImageDynamicallyRelocated : 1;
            uint8_t SkipPatchingUser32Forwarders : 1;
            uint8_t IsPackagedProcess : 1;
            uint8_t IsAppContainer : 1;
            uint8_t IsProtectedProcessLight : 1;
            uint8_t SpareBits : 1;
        };
    };
    uint8_t Padding0[4];                                    // 0x004
    void* __ptr64 Mutant;                                   // 0x008
    void* __ptr64 ImageBaseAddress;                         // 0x010
    struct PEB_LDR_DATA64* __ptr64 Ldr;                     // 0x018
    struct RTL_USER_PROCESS_PARAMETERS64* __ptr64 ProcessParameters;  // 0x020
    void* __ptr64 SubSystemData;                            // 0x028
    void* __ptr64 ProcessHeap;                              // 0x030
    struct RTL_CRITICAL_SECTION64* __ptr64 FastPebLock;     // 0x038
    void* __ptr64 AtlThunkSListPtr;                         // 0x040
    void* __ptr64 IFEOKey;                                  // 0x048
    union
    {
        uint32_t CrossProcessFlags;                         // 0x050
        struct
        {
            uint32_t ProcessInJob : 1;
            uint32_t ProcessInitializing : 1;
            uint32_t ProcessUsingVEH : 1;
            uint32_t ProcessUsingVCH : 1;
            uint32_t ProcessUsingFTH : 1;
            uint32_t ReservedBits0 : 27;
        };
    };
    uint8_t Padding1[4];                                    // 0x054
    union
    {
        void* __ptr64* __ptr64 KernelCallbackTable;         // 0x058
        void* __ptr64 UserSharedInfoPtr;                    // 0x058
    };
    uint32_t SystemReserved;                                // 0x060
    uint32_t AtlThunkSListPtr32;                            // 0x064
    struct API_SET_NAMESPACE* __ptr64 ApiSetMap;            // 0x068
    uint32_t TlsExpansionCounter;                           // 0x070
    uint8_t Padding2[4];                                    // 0x074
    struct RTL_BITMAP64* __ptr64 TlsBitmap;                 // 0x078
    uint32_t TlsBitmapBits[2];                              // 0x080
    void* __ptr64 ReadOnlySharedMemoryBase;                 // 0x088
    void* __ptr64 SparePvoid0;                              // 0x090
    void* __ptr64* __ptr64 ReadOnlyStaticServerData;        // 0x098
    void* __ptr64 AnsiCodePageData;                         // 0x0a0
    void* __ptr64 OemCodePageData;                          // 0x0a8
    void* __ptr64 UnicodeCaseTableData;                     // 0x0b0
    uint32_t NumberOfProcessors;                            // 0x0b8
    uint32_t NtGlobalFlag;                                  // 0x0bc
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x0c0
    uint64_t HeapSegmentReserve;                            // 0x0c8
    uint64_t HeapSegmentCommit;                             // 0x0d0
    uint64_t HeapDeCommitTotalFreeThreshold;                // 0x0d8
    uint64_t HeapDeCommitFreeBlockThreshold;                // 0x0e0
    uint32_t NumberOfHeaps;                                 // 0x0e8
    uint32_t MaximumNumberOfHeaps;                          // 0x0ec
    void* __ptr64* __ptr64 ProcessHeaps;                    // 0x0f0
    void* __ptr64 GdiSharedHandleTable;                     // 0x0f8
    void* __ptr64 ProcessStarterHelper;                     // 0x100
    uint32_t GdiDCAttributeList;                            // 0x108
    uint8_t Padding3[4];                                    // 0x10c
    struct RTL_CRITICAL_SECTION64* __ptr64 LoaderLock;      // 0x110
    uint32_t OSMajorVersion;                                // 0x118
    uint32_t OSMinorVersion;                                // 0x11c
    uint16_t OSBuildNumber;                                 // 0x120
    uint16_t OSCSDVersion;                                  // 0x122
    uint32_t OSPlatformId;                                  // 0x124
    uint32_t ImageSubsystem;                                // 0x128
    uint32_t ImageSubsystemMajorVersion;                    // 0x12c
    uint32_t ImageSubsystemMinorVersion;                    // 0x130
    uint8_t Padding4[4];                                    // 0x134
    uint64_t ActiveProcessAffinityMask;                     // 0x138
    uint32_t GdiHandleBuffer[60];                           // 0x140
    void* __ptr64 PostProcessInitRoutine;                   // 0x230
    struct RTL_BITMAP64* __ptr64 TlsExpansionBitmap;        // 0x238
    uint32_t TlsExpansionBitmapBits[32];                    // 0x240
    uint32_t SessionId;                                     // 0x2c0
    uint8_t Padding5[4];                                    // 0x2c4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x2c8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x2d0
    void* __ptr64 pShimData;                                // 0x2d8
    void* __ptr64 AppCompatInfo;                            // 0x2e0
    struct UNICODE_STRING64 CSDVersion;                     // 0x2e8
    void* __ptr64 ActivationContextData;                    // 0x2f8
    void* __ptr64 ProcessAssemblyStorageMap;                // 0x300
    void* __ptr64 SystemDefaultActivationContextData;       // 0x308
    void* __ptr64 SystemAssemblyStorageMap;                 // 0x310
    uint64_t MinimumStackCommit;                            // 0x318
    void* __ptr64 FlsCallback;                              // 0x320
    struct LIST_ENTRY64 FlsListHead;                        // 0x328
    void* __ptr64 FlsBitmap;                                // 0x338
    uint32_t FlsBitmapBits[4];                              // 0x340
    uint32_t FlsHighIndex;                                  // 0x350
    __padding uint8_t _354[4];
    void* __ptr64 WerRegistrationData;                      // 0x358
    void* __ptr64 WerShipAssertPtr;                         // 0x360
    void* __ptr64 pUnused;                                  // 0x368
    void* __ptr64 pImageHeaderHash;                         // 0x370
    union
    {
        uint32_t TracingFlags;                              // 0x378
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    uint8_t Padding6[4];                                    // 0x37c
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x380
};
"""),
        ('GDI_TEB_BATCH64', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH64
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    __padding uint8_t _4[4];
    uint64_t HDC;                                           // 0x008
    uint32_t Buffer[310];                                   // 0x010
};
"""),
        ('TEB64', 'struct',
         ('CLIENT_ID64', 'GDI_TEB_BATCH64', 'GUID', 'LIST_ENTRY64', 'NT_TIB64', 'PROCESSOR_NUMBER',
          'UNICODE_STRING64'),
         ('ACTIVATION_CONTEXT_STACK64', 'PEB64', 'TEB_ACTIVE_FRAME64'), """
struct TEB64
{
    struct NT_TIB64 NtTib;                                  // 0x000
    void* __ptr64 EnvironmentPointer;                       // 0x038
    struct CLIENT_ID64 ClientId;                            // 0x040
    void* __ptr64 ActiveRpcHandle;                          // 0x050
    void* __ptr64* __ptr64 ThreadLocalStoragePointer;       // 0x058
    struct PEB64* __ptr64 ProcessEnvironmentBlock;          // 0x060
    uint32_t LastErrorValue;                                // 0x068
    uint32_t CountOfOwnedCriticalSections;                  // 0x06c
    void* __ptr64 CsrClientThread;                          // 0x070
    void* __ptr64 Win32ThreadInfo;                          // 0x078
    uint32_t User32Reserved[26];                            // 0x080
    uint32_t UserReserved[5];                               // 0x0e8
    __padding uint8_t _fc[4];
    void* __ptr64 WOW32Reserved;                            // 0x100
    uint32_t CurrentLocale;                                 // 0x108
    uint32_t FpSoftwareStatusRegister;                      // 0x10c
    void* __ptr64 ReservedForDebuggerInstrumentation[16];   // 0x110
    void* __ptr64 SystemReserved1[38];                      // 0x190
    int32_t ExceptionCode;                                  // 0x2c0
    uint8_t Padding0[4];                                    // 0x2c4
    struct ACTIVATION_CONTEXT_STACK64* __ptr64 ActivationContextStackPointer;  // 0x2c8
    uint64_t InstrumentationCallbackSp;                     // 0x2d0
    uint64_t InstrumentationCallbackPreviousPc;             // 0x2d8
    uint64_t InstrumentationCallbackPreviousSp;             // 0x2e0
    uint32_t TxFsContext;                                   // 0x2e8
    uint8_t InstrumentationCallbackDisabled;                // 0x2ec
    uint8_t Padding1[3];                                    // 0x2ed
    struct GDI_TEB_BATCH64 GdiTebBatch;                     // 0x2f0
    struct CLIENT_ID64 RealClientId;                        // 0x7d8
    void* __ptr64 GdiCachedProcessHandle;                   // 0x7e8
    uint32_t GdiClientPID;                                  // 0x7f0
    uint32_t GdiClientTID;                                  // 0x7f4
    void* __ptr64 GdiThreadLocalInfo;                       // 0x7f8
    uint64_t Win32ClientInfo[62];                           // 0x800
    void* __ptr64 glDispatchTable[233];                     // 0x9f0
    uint64_t glReserved1[29];                               // 0x1138
    void* __ptr64 glReserved2;                              // 0x1220
    void* __ptr64 glSectionInfo;                            // 0x1228
    void* __ptr64 glSection;                                // 0x1230
    void* __ptr64 glTable;                                  // 0x1238
    void* __ptr64 glCurrentRC;                              // 0x1240
    void* __ptr64 glContext;                                // 0x1248
    uint32_t LastStatusValue;                               // 0x1250
    uint8_t Padding2[4];                                    // 0x1254
    struct UNICODE_STRING64 StaticUnicodeString;            // 0x1258
    wchar16 StaticUnicodeBuffer[261];                       // 0x1268
    uint8_t Padding3[6];                                    // 0x1472
    void* __ptr64 DeallocationStack;                        // 0x1478
    void* __ptr64 TlsSlots[64];                             // 0x1480
    struct LIST_ENTRY64 TlsLinks;                           // 0x1680
    void* __ptr64 Vdm;                                      // 0x1690
    void* __ptr64 ReservedForNtRpc;                         // 0x1698
    void* __ptr64 DbgSsReserved[2];                         // 0x16a0
    uint32_t HardErrorMode;                                 // 0x16b0
    uint8_t Padding4[4];                                    // 0x16b4
    void* __ptr64 Instrumentation[11];                      // 0x16b8
    struct GUID ActivityId;                                 // 0x1710
    void* __ptr64 SubProcessTag;                            // 0x1720
    void* __ptr64 PerflibData;                              // 0x1728
    void* __ptr64 EtwTraceData;                             // 0x1730
    void* __ptr64 WinSockData;                              // 0x1738
    uint32_t GdiBatchCount;                                 // 0x1740
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0x1744
        uint32_t IdealProcessorValue;                       // 0x1744
        struct
        {
            uint8_t ReservedPad0;                           // 0x1744
            uint8_t ReservedPad1;                           // 0x1745
            uint8_t ReservedPad2;                           // 0x1746
            uint8_t IdealProcessor;                         // 0x1747
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0x1748
    uint8_t Padding5[4];                                    // 0x174c
    void* __ptr64 ReservedForPerf;                          // 0x1750
    void* __ptr64 ReservedForOle;                           // 0x1758
    uint32_t WaitingOnLoaderLock;                           // 0x1760
    uint8_t Padding6[4];                                    // 0x1764
    void* __ptr64 SavedPriorityState;                       // 0x1768
    uint64_t ReservedForCodeCoverage;                       // 0x1770
    void* __ptr64 ThreadPoolData;                           // 0x1778
    void* __ptr64* __ptr64 TlsExpansionSlots;               // 0x1780
    void* __ptr64 DeallocationBStore;                       // 0x1788
    void* __ptr64 BStoreLimit;                              // 0x1790
    uint32_t MuiGeneration;                                 // 0x1798
    uint32_t IsImpersonating;                               // 0x179c
    void* __ptr64 NlsCache;                                 // 0x17a0
    void* __ptr64 pShimData;                                // 0x17a8
    uint16_t HeapVirtualAffinity;                           // 0x17b0
    uint16_t LowFragHeapDataSlot;                           // 0x17b2
    uint8_t Padding7[4];                                    // 0x17b4
    void* __ptr64 CurrentTransactionHandle;                 // 0x17b8
    struct TEB_ACTIVE_FRAME64* __ptr64 ActiveFrame;         // 0x17c0
    void* __ptr64 FlsData;                                  // 0x17c8
    void* __ptr64 PreferredLanguages;                       // 0x17d0
    void* __ptr64 UserPrefLanguages;                        // 0x17d8
    void* __ptr64 MergedPrefLanguages;                      // 0x17e0
    uint32_t MuiImpersonation;                              // 0x17e8
    union
    {
        uint16_t CrossTebFlags;                             // 0x17ec
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0x17ee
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
            uint16_t SpareSameTebBits : 2;
        };
    };
    void* __ptr64 TxnScopeEnterCallback;                    // 0x17f0
    void* __ptr64 TxnScopeExitCallback;                     // 0x17f8
    void* __ptr64 TxnScopeContext;                          // 0x1800
    uint32_t LockCount;                                     // 0x1808
    int32_t WowTebOffset;                                   // 0x180c
    void* __ptr64 ResourceRetValue;                         // 0x1810
    void* __ptr64 ReservedForWdf;                           // 0x1818
    uint64_t ReservedForCrt;                                // 0x1820
    struct GUID EffectiveContainerId;                       // 0x1828
};
"""),
        ('KPRCB64', 'struct',
         (),
         ('_KTHREAD',), """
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
    __padding uint8_t _40[26816];
};
"""),
        ('KPRCB32', 'struct',
         (),
         ('_KTHREAD',), """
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
            uint8_t CpuStepping;                            // 0x016
            uint8_t CpuModel;                               // 0x017
        };
    };
    __padding uint8_t _18[18664];
};
"""),
    ),
    '1809': (
        ('XSTATE_CONFIGURATION', 'struct',
         ('XSTATE_FEATURE',),
         (), """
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
        };
    };
    struct XSTATE_FEATURE Features[64];                     // 0x018
    uint64_t EnabledSupervisorFeatures;                     // 0x218
    uint64_t AlignedFeatures;                               // 0x220
    uint32_t AllFeatureSize;                                // 0x228
    uint32_t AllFeatures[64];                               // 0x22c
    __padding uint8_t _32c[4];
    uint64_t EnabledUserVisibleSupervisorFeatures;          // 0x330
};
"""),
        ('KUSER_SHARED_DATA', 'struct',
         ('KSYSTEM_TIME', 'LARGE_INTEGER', 'XSTATE_CONFIGURATION'),
         (), """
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
    uint8_t Reserved6[2];                                   // 0x2d6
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
    uint32_t SystemCallPad0;                                // 0x30c
    uint64_t SystemCallPad[2];                              // 0x310
    union
    {
        struct
        {
            struct KSYSTEM_TIME TickCount;                  // 0x320
            uint32_t TickCountPad[1];                       // 0x32c
        };
        uint64_t TickCountQuad;                             // 0x320
        uint32_t ReservedTickCountOverlay[3];               // 0x320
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
            uint8_t QpcShift;                               // 0x3c7
        };
    };
    union LARGE_INTEGER TimeZoneBiasEffectiveStart;         // 0x3c8
    union LARGE_INTEGER TimeZoneBiasEffectiveEnd;           // 0x3d0
    struct XSTATE_CONFIGURATION XState;                     // 0x3d8
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS32', 'struct',
         ('CURDIR32', 'RTL_DRIVE_LETTER_CURDIR32', 'UNICODE_STRING32'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY32', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS32', 'LDR_LOAD_ORDER_LINKS32',
          'LDR_MEMORY_ORDER_LINKS32', 'LIST_ENTRY32', 'RTL_BALANCED_NODE32', 'UNICODE_STRING32'),
         ('LDR_DDAG_NODE32', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY32
{
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderLinks;     // 0x008
    struct LDR_INIT_ORDER_LINKS32 InInitializationOrderLinks;  // 0x010
    void* __ptr32 DllBase;                                  // 0x018
    void* __ptr32 EntryPoint;                               // 0x01c
    uint32_t SizeOfImage;                                   // 0x020
    struct UNICODE_STRING32 FullDllName;                    // 0x024
    struct UNICODE_STRING32 BaseDllName;                    // 0x02c
    union
    {
        uint8_t FlagGroup[4];                               // 0x034
        uint32_t Flags;                                     // 0x034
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ChpeImage : 1;
            uint32_t ReservedFlags5 : 2;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                             // 0x038
    uint16_t TlsIndex;                                      // 0x03a
    struct LIST_ENTRY32 HashLinks;                          // 0x03c
    uint32_t TimeDateStamp;                                 // 0x044
    struct _ACTIVATION_CONTEXT* __ptr32 EntryPointActivationContext;  // 0x048
    void* __ptr32 Lock;                                     // 0x04c
    struct LDR_DDAG_NODE32* __ptr32 DdagNode;               // 0x050
    struct LIST_ENTRY32 NodeModuleLink;                     // 0x054
    void* __ptr32 LoadContext;                              // 0x05c
    void* __ptr32 ParentDllBase;                            // 0x060
    void* __ptr32 SwitchBackContext;                        // 0x064
    struct RTL_BALANCED_NODE32 BaseAddressIndexNode;        // 0x068
    struct RTL_BALANCED_NODE32 MappingInfoIndexNode;        // 0x074
    uint32_t OriginalBase;                                  // 0x080
    __padding uint8_t _84[4];
    union LARGE_INTEGER LoadTime;                           // 0x088
    uint32_t BaseNameHashValue;                             // 0x090
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x094
    uint32_t ImplicitPathOptions;                           // 0x098
    uint32_t ReferenceCount;                                // 0x09c
    uint32_t DependentLoadFlags;                            // 0x0a0
    uint8_t SigningLevel;                                   // 0x0a4
    __padding uint8_t _a5[3];
};
"""),
        ('PEB32', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY32', 'ULARGE_INTEGER', 'UNICODE_STRING32'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA32', 'RTL_BITMAP32', 'RTL_CRITICAL_SECTION32',
          'RTL_USER_PROCESS_PARAMETERS32'), """
struct PEB32
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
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
    void* __ptr32 Mutant;                                   // 0x004
    void* __ptr32 ImageBaseAddress;                         // 0x008
    struct PEB_LDR_DATA32* __ptr32 Ldr;                     // 0x00c
    struct RTL_USER_PROCESS_PARAMETERS32* __ptr32 ProcessParameters;  // 0x010
    void* __ptr32 SubSystemData;                            // 0x014
    void* __ptr32 ProcessHeap;                              // 0x018
    struct RTL_CRITICAL_SECTION32* __ptr32 FastPebLock;     // 0x01c
    void* __ptr32 AtlThunkSListPtr;                         // 0x020
    void* __ptr32 IFEOKey;                                  // 0x024
    union
    {
        uint32_t CrossProcessFlags;                         // 0x028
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
        void* __ptr32* __ptr32 KernelCallbackTable;         // 0x02c
        void* __ptr32 UserSharedInfoPtr;                    // 0x02c
    };
    uint32_t SystemReserved;                                // 0x030
    uint32_t AtlThunkSListPtr32;                            // 0x034
    struct API_SET_NAMESPACE* __ptr32 ApiSetMap;            // 0x038
    uint32_t TlsExpansionCounter;                           // 0x03c
    struct RTL_BITMAP32* __ptr32 TlsBitmap;                 // 0x040
    uint32_t TlsBitmapBits[2];                              // 0x044
    void* __ptr32 ReadOnlySharedMemoryBase;                 // 0x04c
    void* __ptr32 SharedData;                               // 0x050
    void* __ptr32* __ptr32 ReadOnlyStaticServerData;        // 0x054
    void* __ptr32 AnsiCodePageData;                         // 0x058
    void* __ptr32 OemCodePageData;                          // 0x05c
    void* __ptr32 UnicodeCaseTableData;                     // 0x060
    uint32_t NumberOfProcessors;                            // 0x064
    uint32_t NtGlobalFlag;                                  // 0x068
    __padding uint8_t _6c[4];
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x070
    uint32_t HeapSegmentReserve;                            // 0x078
    uint32_t HeapSegmentCommit;                             // 0x07c
    uint32_t HeapDeCommitTotalFreeThreshold;                // 0x080
    uint32_t HeapDeCommitFreeBlockThreshold;                // 0x084
    uint32_t NumberOfHeaps;                                 // 0x088
    uint32_t MaximumNumberOfHeaps;                          // 0x08c
    void* __ptr32* __ptr32 ProcessHeaps;                    // 0x090
    void* __ptr32 GdiSharedHandleTable;                     // 0x094
    void* __ptr32 ProcessStarterHelper;                     // 0x098
    uint32_t GdiDCAttributeList;                            // 0x09c
    struct RTL_CRITICAL_SECTION32* __ptr32 LoaderLock;      // 0x0a0
    uint32_t OSMajorVersion;                                // 0x0a4
    uint32_t OSMinorVersion;                                // 0x0a8
    uint16_t OSBuildNumber;                                 // 0x0ac
    uint16_t OSCSDVersion;                                  // 0x0ae
    uint32_t OSPlatformId;                                  // 0x0b0
    uint32_t ImageSubsystem;                                // 0x0b4
    uint32_t ImageSubsystemMajorVersion;                    // 0x0b8
    uint32_t ImageSubsystemMinorVersion;                    // 0x0bc
    uint32_t ActiveProcessAffinityMask;                     // 0x0c0
    uint32_t GdiHandleBuffer[34];                           // 0x0c4
    void* __ptr32 PostProcessInitRoutine;                   // 0x14c
    struct RTL_BITMAP32* __ptr32 TlsExpansionBitmap;        // 0x150
    uint32_t TlsExpansionBitmapBits[32];                    // 0x154
    uint32_t SessionId;                                     // 0x1d4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x1d8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x1e0
    void* __ptr32 pShimData;                                // 0x1e8
    void* __ptr32 AppCompatInfo;                            // 0x1ec
    struct UNICODE_STRING32 CSDVersion;                     // 0x1f0
    void* __ptr32 ActivationContextData;                    // 0x1f8
    void* __ptr32 ProcessAssemblyStorageMap;                // 0x1fc
    void* __ptr32 SystemDefaultActivationContextData;       // 0x200
    void* __ptr32 SystemAssemblyStorageMap;                 // 0x204
    uint32_t MinimumStackCommit;                            // 0x208
    uint32_t FlsCallback;                                   // 0x20c
    struct LIST_ENTRY32 FlsListHead;                        // 0x210
    uint32_t FlsBitmap;                                     // 0x218
    uint32_t FlsBitmapBits[4];                              // 0x21c
    uint32_t FlsHighIndex;                                  // 0x22c
    void* __ptr32 WerRegistrationData;                      // 0x230
    void* __ptr32 WerShipAssertPtr;                         // 0x234
    uint32_t pUnused;                                       // 0x238
    void* __ptr32 pImageHeaderHash;                         // 0x23c
    union
    {
        uint32_t TracingFlags;                              // 0x240
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    __padding uint8_t _244[4];
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x248
    uint32_t TppWorkerpListLock;                            // 0x250
    struct LIST_ENTRY32 TppWorkerpList;                     // 0x254
    void* __ptr32 WaitOnAddressHashTable[128];              // 0x25c
    void* __ptr32 TelemetryCoverageHeader;                  // 0x45c
    uint32_t CloudFileFlags;                                // 0x460
    uint32_t CloudFileDiagFlags;                            // 0x464
    char PlaceholderCompatibilityMode;                      // 0x468
    char PlaceholderCompatibilityModeReserved[7];           // 0x469
    void* __ptr32 LeapSecondData;                           // 0x470
    union
    {
        uint32_t LeapSecondFlags;                           // 0x474
        struct
        {
            uint32_t SixtySecondEnabled : 1;
            uint32_t Reserved : 31;
        };
    };
    uint32_t NtGlobalFlag2;                                 // 0x478
    __padding uint8_t _47c[4];
};
"""),
        ('GDI_TEB_BATCH32', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH32
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    uint32_t HDC;                                           // 0x004
    uint32_t Buffer[310];                                   // 0x008
};
"""),
        ('TEB32', 'struct',
         ('ACTIVATION_CONTEXT_STACK32', 'CLIENT_ID32', 'GDI_TEB_BATCH32', 'GUID', 'LIST_ENTRY32', 'NT_TIB32',
          'PROCESSOR_NUMBER', 'UNICODE_STRING32'),
         ('PEB32', 'TEB_ACTIVE_FRAME32'), """
struct TEB32
{
    struct NT_TIB32 NtTib;                                  // 0x000
    void* __ptr32 EnvironmentPointer;                       // 0x01c
    struct CLIENT_ID32 ClientId;                            // 0x020
    void* __ptr32 ActiveRpcHandle;                          // 0x028
    void* __ptr32* __ptr32 ThreadLocalStoragePointer;       // 0x02c
    struct PEB32* __ptr32 ProcessEnvironmentBlock;          // 0x030
    uint32_t LastErrorValue;                                // 0x034
    uint32_t CountOfOwnedCriticalSections;                  // 0x038
    void* __ptr32 CsrClientThread;                          // 0x03c
    void* __ptr32 Win32ThreadInfo;                          // 0x040
    uint32_t User32Reserved[26];                            // 0x044
    uint32_t UserReserved[5];                               // 0x0ac
    void* __ptr32 WOW32Reserved;                            // 0x0c0
    uint32_t CurrentLocale;                                 // 0x0c4
    uint32_t FpSoftwareStatusRegister;                      // 0x0c8
    void* __ptr32 ReservedForDebuggerInstrumentation[16];   // 0x0cc
    uint32_t SystemReserved1[26];                           // 0x10c
    char PlaceholderCompatibilityMode;                      // 0x174
    uint8_t PlaceholderHydrationAlwaysExplicit;             // 0x175
    char PlaceholderReserved[10];                           // 0x176
    uint32_t ProxiedProcessId;                              // 0x180
    struct ACTIVATION_CONTEXT_STACK32 _ActivationStack;     // 0x184
    uint8_t WorkingOnBehalfTicket[8];                       // 0x19c
    int32_t ExceptionCode;                                  // 0x1a4
    struct ACTIVATION_CONTEXT_STACK32* __ptr32 ActivationContextStackPointer;  // 0x1a8
    uint32_t InstrumentationCallbackSp;                     // 0x1ac
    uint32_t InstrumentationCallbackPreviousPc;             // 0x1b0
    uint32_t InstrumentationCallbackPreviousSp;             // 0x1b4
    uint8_t InstrumentationCallbackDisabled;                // 0x1b8
    uint8_t SpareBytes[23];                                 // 0x1b9
    uint32_t TxFsContext;                                   // 0x1d0
    struct GDI_TEB_BATCH32 GdiTebBatch;                     // 0x1d4
    struct CLIENT_ID32 RealClientId;                        // 0x6b4
    void* __ptr32 GdiCachedProcessHandle;                   // 0x6bc
    uint32_t GdiClientPID;                                  // 0x6c0
    uint32_t GdiClientTID;                                  // 0x6c4
    void* __ptr32 GdiThreadLocalInfo;                       // 0x6c8
    uint32_t Win32ClientInfo[62];                           // 0x6cc
    void* __ptr32 glDispatchTable[233];                     // 0x7c4
    uint32_t glReserved1[29];                               // 0xb68
    void* __ptr32 glReserved2;                              // 0xbdc
    void* __ptr32 glSectionInfo;                            // 0xbe0
    void* __ptr32 glSection;                                // 0xbe4
    void* __ptr32 glTable;                                  // 0xbe8
    void* __ptr32 glCurrentRC;                              // 0xbec
    void* __ptr32 glContext;                                // 0xbf0
    uint32_t LastStatusValue;                               // 0xbf4
    struct UNICODE_STRING32 StaticUnicodeString;            // 0xbf8
    wchar16 StaticUnicodeBuffer[261];                       // 0xc00
    __padding uint8_t _e0a[2];
    void* __ptr32 DeallocationStack;                        // 0xe0c
    void* __ptr32 TlsSlots[64];                             // 0xe10
    struct LIST_ENTRY32 TlsLinks;                           // 0xf10
    void* __ptr32 Vdm;                                      // 0xf18
    void* __ptr32 ReservedForNtRpc;                         // 0xf1c
    void* __ptr32 DbgSsReserved[2];                         // 0xf20
    uint32_t HardErrorMode;                                 // 0xf28
    void* __ptr32 Instrumentation[9];                       // 0xf2c
    struct GUID ActivityId;                                 // 0xf50
    void* __ptr32 SubProcessTag;                            // 0xf60
    void* __ptr32 PerflibData;                              // 0xf64
    void* __ptr32 EtwTraceData;                             // 0xf68
    void* __ptr32 WinSockData;                              // 0xf6c
    uint32_t GdiBatchCount;                                 // 0xf70
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0xf74
        uint32_t IdealProcessorValue;                       // 0xf74
        struct
        {
            uint8_t ReservedPad0;                           // 0xf74
            uint8_t ReservedPad1;                           // 0xf75
            uint8_t ReservedPad2;                           // 0xf76
            uint8_t IdealProcessor;                         // 0xf77
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0xf78
    void* __ptr32 ReservedForPerf;                          // 0xf7c
    void* __ptr32 ReservedForOle;                           // 0xf80
    uint32_t WaitingOnLoaderLock;                           // 0xf84
    void* __ptr32 SavedPriorityState;                       // 0xf88
    uint32_t ReservedForCodeCoverage;                       // 0xf8c
    void* __ptr32 ThreadPoolData;                           // 0xf90
    void* __ptr32* __ptr32 TlsExpansionSlots;               // 0xf94
    uint32_t MuiGeneration;                                 // 0xf98
    uint32_t IsImpersonating;                               // 0xf9c
    void* __ptr32 NlsCache;                                 // 0xfa0
    void* __ptr32 pShimData;                                // 0xfa4
    uint32_t HeapData;                                      // 0xfa8
    void* __ptr32 CurrentTransactionHandle;                 // 0xfac
    struct TEB_ACTIVE_FRAME32* __ptr32 ActiveFrame;         // 0xfb0
    void* __ptr32 FlsData;                                  // 0xfb4
    void* __ptr32 PreferredLanguages;                       // 0xfb8
    void* __ptr32 UserPrefLanguages;                        // 0xfbc
    void* __ptr32 MergedPrefLanguages;                      // 0xfc0
    uint32_t MuiImpersonation;                              // 0xfc4
    union
    {
        uint16_t CrossTebFlags;                             // 0xfc8
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0xfca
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
            uint16_t SpareSameTebBits : 1;
        };
    };
    void* __ptr32 TxnScopeEnterCallback;                    // 0xfcc
    void* __ptr32 TxnScopeExitCallback;                     // 0xfd0
    void* __ptr32 TxnScopeContext;                          // 0xfd4
    uint32_t LockCount;                                     // 0xfd8
    int32_t WowTebOffset;                                   // 0xfdc
    void* __ptr32 ResourceRetValue;                         // 0xfe0
    void* __ptr32 ReservedForWdf;                           // 0xfe4
    uint64_t ReservedForCrt;                                // 0xfe8
    struct GUID EffectiveContainerId;                       // 0xff0
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS64', 'struct',
         ('CURDIR64', 'RTL_DRIVE_LETTER_CURDIR64', 'UNICODE_STRING64'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY64', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS64', 'LDR_LOAD_ORDER_LINKS64',
          'LDR_MEMORY_ORDER_LINKS64', 'LIST_ENTRY64', 'RTL_BALANCED_NODE64', 'UNICODE_STRING64'),
         ('LDR_DDAG_NODE64', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY64
{
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderLinks;     // 0x010
    struct LDR_INIT_ORDER_LINKS64 InInitializationOrderLinks;  // 0x020
    void* __ptr64 DllBase;                                  // 0x030
    void* __ptr64 EntryPoint;                               // 0x038
    uint32_t SizeOfImage;                                   // 0x040
    __padding uint8_t _44[4];
    struct UNICODE_STRING64 FullDllName;                    // 0x048
    struct UNICODE_STRING64 BaseDllName;                    // 0x058
    union
    {
        uint8_t FlagGroup[4];                               // 0x068
        uint32_t Flags;                                     // 0x068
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
            uint32_t CorImage : 1;
            uint32_t DontRelocate : 1;
            uint32_t CorILOnly : 1;
            uint32_t ChpeImage : 1;
            uint32_t ReservedFlags5 : 2;
            uint32_t Redirected : 1;
            uint32_t ReservedFlags6 : 2;
            uint32_t CompatDatabaseProcessed : 1;
        };
    };
    uint16_t ObsoleteLoadCount;                             // 0x06c
    uint16_t TlsIndex;                                      // 0x06e
    struct LIST_ENTRY64 HashLinks;                          // 0x070
    uint32_t TimeDateStamp;                                 // 0x080
    __padding uint8_t _84[4];
    struct _ACTIVATION_CONTEXT* __ptr64 EntryPointActivationContext;  // 0x088
    void* __ptr64 Lock;                                     // 0x090
    struct LDR_DDAG_NODE64* __ptr64 DdagNode;               // 0x098
    struct LIST_ENTRY64 NodeModuleLink;                     // 0x0a0
    void* __ptr64 LoadContext;                              // 0x0b0
    void* __ptr64 ParentDllBase;                            // 0x0b8
    void* __ptr64 SwitchBackContext;                        // 0x0c0
    struct RTL_BALANCED_NODE64 BaseAddressIndexNode;        // 0x0c8
    struct RTL_BALANCED_NODE64 MappingInfoIndexNode;        // 0x0e0
    uint64_t OriginalBase;                                  // 0x0f8
    union LARGE_INTEGER LoadTime;                           // 0x100
    uint32_t BaseNameHashValue;                             // 0x108
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x10c
    uint32_t ImplicitPathOptions;                           // 0x110
    uint32_t ReferenceCount;                                // 0x114
    uint32_t DependentLoadFlags;                            // 0x118
    uint8_t SigningLevel;                                   // 0x11c
    __padding uint8_t _11d[3];
};
"""),
        ('PEB64', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY64', 'ULARGE_INTEGER', 'UNICODE_STRING64'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA64', 'RTL_BITMAP64', 'RTL_CRITICAL_SECTION64',
          'RTL_USER_PROCESS_PARAMETERS64'), """
struct PEB64
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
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
    uint8_t Padding0[4];                                    // 0x004
    void* __ptr64 Mutant;                                   // 0x008
    void* __ptr64 ImageBaseAddress;                         // 0x010
    struct PEB_LDR_DATA64* __ptr64 Ldr;                     // 0x018
    struct RTL_USER_PROCESS_PARAMETERS64* __ptr64 ProcessParameters;  // 0x020
    void* __ptr64 SubSystemData;                            // 0x028
    void* __ptr64 ProcessHeap;                              // 0x030
    struct RTL_CRITICAL_SECTION64* __ptr64 FastPebLock;     // 0x038
    void* __ptr64 AtlThunkSListPtr;                         // 0x040
    void* __ptr64 IFEOKey;                                  // 0x048
    union
    {
        uint32_t CrossProcessFlags;                         // 0x050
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
    uint8_t Padding1[4];                                    // 0x054
    union
    {
        void* __ptr64* __ptr64 KernelCallbackTable;         // 0x058
        void* __ptr64 UserSharedInfoPtr;                    // 0x058
    };
    uint32_t SystemReserved;                                // 0x060
    uint32_t AtlThunkSListPtr32;                            // 0x064
    struct API_SET_NAMESPACE* __ptr64 ApiSetMap;            // 0x068
    uint32_t TlsExpansionCounter;                           // 0x070
    uint8_t Padding2[4];                                    // 0x074
    struct RTL_BITMAP64* __ptr64 TlsBitmap;                 // 0x078
    uint32_t TlsBitmapBits[2];                              // 0x080
    void* __ptr64 ReadOnlySharedMemoryBase;                 // 0x088
    void* __ptr64 SharedData;                               // 0x090
    void* __ptr64* __ptr64 ReadOnlyStaticServerData;        // 0x098
    void* __ptr64 AnsiCodePageData;                         // 0x0a0
    void* __ptr64 OemCodePageData;                          // 0x0a8
    void* __ptr64 UnicodeCaseTableData;                     // 0x0b0
    uint32_t NumberOfProcessors;                            // 0x0b8
    uint32_t NtGlobalFlag;                                  // 0x0bc
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x0c0
    uint64_t HeapSegmentReserve;                            // 0x0c8
    uint64_t HeapSegmentCommit;                             // 0x0d0
    uint64_t HeapDeCommitTotalFreeThreshold;                // 0x0d8
    uint64_t HeapDeCommitFreeBlockThreshold;                // 0x0e0
    uint32_t NumberOfHeaps;                                 // 0x0e8
    uint32_t MaximumNumberOfHeaps;                          // 0x0ec
    void* __ptr64* __ptr64 ProcessHeaps;                    // 0x0f0
    void* __ptr64 GdiSharedHandleTable;                     // 0x0f8
    void* __ptr64 ProcessStarterHelper;                     // 0x100
    uint32_t GdiDCAttributeList;                            // 0x108
    uint8_t Padding3[4];                                    // 0x10c
    struct RTL_CRITICAL_SECTION64* __ptr64 LoaderLock;      // 0x110
    uint32_t OSMajorVersion;                                // 0x118
    uint32_t OSMinorVersion;                                // 0x11c
    uint16_t OSBuildNumber;                                 // 0x120
    uint16_t OSCSDVersion;                                  // 0x122
    uint32_t OSPlatformId;                                  // 0x124
    uint32_t ImageSubsystem;                                // 0x128
    uint32_t ImageSubsystemMajorVersion;                    // 0x12c
    uint32_t ImageSubsystemMinorVersion;                    // 0x130
    uint8_t Padding4[4];                                    // 0x134
    uint64_t ActiveProcessAffinityMask;                     // 0x138
    uint32_t GdiHandleBuffer[60];                           // 0x140
    void* __ptr64 PostProcessInitRoutine;                   // 0x230
    struct RTL_BITMAP64* __ptr64 TlsExpansionBitmap;        // 0x238
    uint32_t TlsExpansionBitmapBits[32];                    // 0x240
    uint32_t SessionId;                                     // 0x2c0
    uint8_t Padding5[4];                                    // 0x2c4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x2c8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x2d0
    void* __ptr64 pShimData;                                // 0x2d8
    void* __ptr64 AppCompatInfo;                            // 0x2e0
    struct UNICODE_STRING64 CSDVersion;                     // 0x2e8
    void* __ptr64 ActivationContextData;                    // 0x2f8
    void* __ptr64 ProcessAssemblyStorageMap;                // 0x300
    void* __ptr64 SystemDefaultActivationContextData;       // 0x308
    void* __ptr64 SystemAssemblyStorageMap;                 // 0x310
    uint64_t MinimumStackCommit;                            // 0x318
    void* __ptr64 FlsCallback;                              // 0x320
    struct LIST_ENTRY64 FlsListHead;                        // 0x328
    void* __ptr64 FlsBitmap;                                // 0x338
    uint32_t FlsBitmapBits[4];                              // 0x340
    uint32_t FlsHighIndex;                                  // 0x350
    __padding uint8_t _354[4];
    void* __ptr64 WerRegistrationData;                      // 0x358
    void* __ptr64 WerShipAssertPtr;                         // 0x360
    void* __ptr64 pUnused;                                  // 0x368
    void* __ptr64 pImageHeaderHash;                         // 0x370
    union
    {
        uint32_t TracingFlags;                              // 0x378
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    uint8_t Padding6[4];                                    // 0x37c
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x380
    uint64_t TppWorkerpListLock;                            // 0x388
    struct LIST_ENTRY64 TppWorkerpList;                     // 0x390
    void* __ptr64 WaitOnAddressHashTable[128];              // 0x3a0
    void* __ptr64 TelemetryCoverageHeader;                  // 0x7a0
    uint32_t CloudFileFlags;                                // 0x7a8
    uint32_t CloudFileDiagFlags;                            // 0x7ac
    char PlaceholderCompatibilityMode;                      // 0x7b0
    char PlaceholderCompatibilityModeReserved[7];           // 0x7b1
    void* __ptr64 LeapSecondData;                           // 0x7b8
    union
    {
        uint32_t LeapSecondFlags;                           // 0x7c0
        struct
        {
            uint32_t SixtySecondEnabled : 1;
            uint32_t Reserved : 31;
        };
    };
    uint32_t NtGlobalFlag2;                                 // 0x7c4
};
"""),
        ('GDI_TEB_BATCH64', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH64
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    __padding uint8_t _4[4];
    uint64_t HDC;                                           // 0x008
    uint32_t Buffer[310];                                   // 0x010
};
"""),
        ('TEB64', 'struct',
         ('ACTIVATION_CONTEXT_STACK64', 'CLIENT_ID64', 'GDI_TEB_BATCH64', 'GUID', 'LIST_ENTRY64', 'NT_TIB64',
          'PROCESSOR_NUMBER', 'UNICODE_STRING64'),
         ('PEB64', 'TEB_ACTIVE_FRAME64'), """
struct TEB64
{
    struct NT_TIB64 NtTib;                                  // 0x000
    void* __ptr64 EnvironmentPointer;                       // 0x038
    struct CLIENT_ID64 ClientId;                            // 0x040
    void* __ptr64 ActiveRpcHandle;                          // 0x050
    void* __ptr64* __ptr64 ThreadLocalStoragePointer;       // 0x058
    struct PEB64* __ptr64 ProcessEnvironmentBlock;          // 0x060
    uint32_t LastErrorValue;                                // 0x068
    uint32_t CountOfOwnedCriticalSections;                  // 0x06c
    void* __ptr64 CsrClientThread;                          // 0x070
    void* __ptr64 Win32ThreadInfo;                          // 0x078
    uint32_t User32Reserved[26];                            // 0x080
    uint32_t UserReserved[5];                               // 0x0e8
    __padding uint8_t _fc[4];
    void* __ptr64 WOW32Reserved;                            // 0x100
    uint32_t CurrentLocale;                                 // 0x108
    uint32_t FpSoftwareStatusRegister;                      // 0x10c
    void* __ptr64 ReservedForDebuggerInstrumentation[16];   // 0x110
    void* __ptr64 SystemReserved1[30];                      // 0x190
    char PlaceholderCompatibilityMode;                      // 0x280
    uint8_t PlaceholderHydrationAlwaysExplicit;             // 0x281
    char PlaceholderReserved[10];                           // 0x282
    uint32_t ProxiedProcessId;                              // 0x28c
    struct ACTIVATION_CONTEXT_STACK64 _ActivationStack;     // 0x290
    uint8_t WorkingOnBehalfTicket[8];                       // 0x2b8
    int32_t ExceptionCode;                                  // 0x2c0
    uint8_t Padding0[4];                                    // 0x2c4
    struct ACTIVATION_CONTEXT_STACK64* __ptr64 ActivationContextStackPointer;  // 0x2c8
    uint64_t InstrumentationCallbackSp;                     // 0x2d0
    uint64_t InstrumentationCallbackPreviousPc;             // 0x2d8
    uint64_t InstrumentationCallbackPreviousSp;             // 0x2e0
    uint32_t TxFsContext;                                   // 0x2e8
    uint8_t InstrumentationCallbackDisabled;                // 0x2ec
    uint8_t UnalignedLoadStoreExceptions;                   // 0x2ed
    uint8_t Padding1[2];                                    // 0x2ee
    struct GDI_TEB_BATCH64 GdiTebBatch;                     // 0x2f0
    struct CLIENT_ID64 RealClientId;                        // 0x7d8
    void* __ptr64 GdiCachedProcessHandle;                   // 0x7e8
    uint32_t GdiClientPID;                                  // 0x7f0
    uint32_t GdiClientTID;                                  // 0x7f4
    void* __ptr64 GdiThreadLocalInfo;                       // 0x7f8
    uint64_t Win32ClientInfo[62];                           // 0x800
    void* __ptr64 glDispatchTable[233];                     // 0x9f0
    uint64_t glReserved1[29];                               // 0x1138
    void* __ptr64 glReserved2;                              // 0x1220
    void* __ptr64 glSectionInfo;                            // 0x1228
    void* __ptr64 glSection;                                // 0x1230
    void* __ptr64 glTable;                                  // 0x1238
    void* __ptr64 glCurrentRC;                              // 0x1240
    void* __ptr64 glContext;                                // 0x1248
    uint32_t LastStatusValue;                               // 0x1250
    uint8_t Padding2[4];                                    // 0x1254
    struct UNICODE_STRING64 StaticUnicodeString;            // 0x1258
    wchar16 StaticUnicodeBuffer[261];                       // 0x1268
    uint8_t Padding3[6];                                    // 0x1472
    void* __ptr64 DeallocationStack;                        // 0x1478
    void* __ptr64 TlsSlots[64];                             // 0x1480
    struct LIST_ENTRY64 TlsLinks;                           // 0x1680
    void* __ptr64 Vdm;                                      // 0x1690
    void* __ptr64 ReservedForNtRpc;                         // 0x1698
    void* __ptr64 DbgSsReserved[2];                         // 0x16a0
    uint32_t HardErrorMode;                                 // 0x16b0
    uint8_t Padding4[4];                                    // 0x16b4
    void* __ptr64 Instrumentation[11];                      // 0x16b8
    struct GUID ActivityId;                                 // 0x1710
    void* __ptr64 SubProcessTag;                            // 0x1720
    void* __ptr64 PerflibData;                              // 0x1728
    void* __ptr64 EtwTraceData;                             // 0x1730
    void* __ptr64 WinSockData;                              // 0x1738
    uint32_t GdiBatchCount;                                 // 0x1740
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0x1744
        uint32_t IdealProcessorValue;                       // 0x1744
        struct
        {
            uint8_t ReservedPad0;                           // 0x1744
            uint8_t ReservedPad1;                           // 0x1745
            uint8_t ReservedPad2;                           // 0x1746
            uint8_t IdealProcessor;                         // 0x1747
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0x1748
    uint8_t Padding5[4];                                    // 0x174c
    void* __ptr64 ReservedForPerf;                          // 0x1750
    void* __ptr64 ReservedForOle;                           // 0x1758
    uint32_t WaitingOnLoaderLock;                           // 0x1760
    uint8_t Padding6[4];                                    // 0x1764
    void* __ptr64 SavedPriorityState;                       // 0x1768
    uint64_t ReservedForCodeCoverage;                       // 0x1770
    void* __ptr64 ThreadPoolData;                           // 0x1778
    void* __ptr64* __ptr64 TlsExpansionSlots;               // 0x1780
    void* __ptr64 DeallocationBStore;                       // 0x1788
    void* __ptr64 BStoreLimit;                              // 0x1790
    uint32_t MuiGeneration;                                 // 0x1798
    uint32_t IsImpersonating;                               // 0x179c
    void* __ptr64 NlsCache;                                 // 0x17a0
    void* __ptr64 pShimData;                                // 0x17a8
    uint32_t HeapData;                                      // 0x17b0
    uint8_t Padding7[4];                                    // 0x17b4
    void* __ptr64 CurrentTransactionHandle;                 // 0x17b8
    struct TEB_ACTIVE_FRAME64* __ptr64 ActiveFrame;         // 0x17c0
    void* __ptr64 FlsData;                                  // 0x17c8
    void* __ptr64 PreferredLanguages;                       // 0x17d0
    void* __ptr64 UserPrefLanguages;                        // 0x17d8
    void* __ptr64 MergedPrefLanguages;                      // 0x17e0
    uint32_t MuiImpersonation;                              // 0x17e8
    union
    {
        uint16_t CrossTebFlags;                             // 0x17ec
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0x17ee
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
            uint16_t SpareSameTebBits : 1;
        };
    };
    void* __ptr64 TxnScopeEnterCallback;                    // 0x17f0
    void* __ptr64 TxnScopeExitCallback;                     // 0x17f8
    void* __ptr64 TxnScopeContext;                          // 0x1800
    uint32_t LockCount;                                     // 0x1808
    int32_t WowTebOffset;                                   // 0x180c
    void* __ptr64 ResourceRetValue;                         // 0x1810
    void* __ptr64 ReservedForWdf;                           // 0x1818
    uint64_t ReservedForCrt;                                // 0x1820
    struct GUID EffectiveContainerId;                       // 0x1828
};
"""),
        ('KPRCB64', 'struct',
         (),
         ('_KTHREAD',), """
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
            uint8_t CpuStepping;                            // 0x042
            uint8_t CpuModel;                               // 0x043
        };
    };
    uint32_t MHz;                                           // 0x044
    uint64_t HalReserved[8];                                // 0x048
    uint16_t MinorVersion;                                  // 0x088
    uint16_t MajorVersion;                                  // 0x08a
    uint8_t BuildType;                                      // 0x08c
    uint8_t CpuVendor;                                      // 0x08d
    uint8_t CoresPerPhysicalProcessor;                      // 0x08e
    uint8_t LogicalProcessorsPerCore;                       // 0x08f
    uint64_t PrcbPad04[6];                                  // 0x090
    void* __ptr64 ParentNode;                               // 0x0c0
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
        int32_t PrcbFlags;
        uint32_t BamQosLevel : 2;
        uint32_t PendingQosUpdate : 2;
        uint32_t CacheIsolationEnabled : 1;
        uint32_t PrcbFlagsReserved : 27;
    } PrcbFlags;
    union
    {
        struct
        {
            uint64_t TrappedSecurityDomain;                 // 0x0f0
            union
            {
                uint8_t BpbState;                           // 0x0f8
                struct
                {
                    uint8_t BpbCpuIdle : 1;
                    uint8_t BpbFlushRsbOnTrap : 1;
                    uint8_t BpbIbpbOnReturn : 1;
                    uint8_t BpbIbpbOnTrap : 1;
                    uint8_t BpbIbpbOnRetpolineExit : 1;
                    uint8_t BpbStateReserved : 3;
                };
            };
            union
            {
                uint8_t BpbFeatures;                        // 0x0f9
                struct
                {
                    uint8_t BpbClearOnIdle : 1;
                    uint8_t BpbEnabled : 1;
                    uint8_t BpbSmep : 1;
                    uint8_t BpbFeaturesReserved : 5;
                };
            };
            uint8_t BpbCurrentSpecCtrl;                     // 0x0fa
            uint8_t BpbKernelSpecCtrl;                      // 0x0fb
            uint8_t BpbNmiSpecCtrl;                         // 0x0fc
            uint8_t BpbUserSpecCtrl;                        // 0x0fd
            int16_t PairRegister;                           // 0x0fe
        };
        uint64_t PrcbPad11[2];                              // 0x0f0
    };
    __padding uint8_t _100[32192];
};
"""),
        ('KPRCB32', 'struct',
         (),
         ('_KTHREAD',), """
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
            uint8_t CpuStepping;                            // 0x016
            uint8_t CpuModel;                               // 0x017
        };
    };
    __padding uint8_t _18[24296];
};
"""),
    ),
    '22h2': (
        ('XSTATE_CONFIGURATION', 'struct',
         ('XSTATE_FEATURE',),
         (), """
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
    uint32_t Spare;                                         // 0x344
};
"""),
        ('KUSER_SHARED_DATA', 'struct',
         ('KSYSTEM_TIME', 'LARGE_INTEGER', 'XSTATE_CONFIGURATION'),
         (), """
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
    uint64_t SystemCallPad[2];                              // 0x310
    union
    {
        struct
        {
            struct KSYSTEM_TIME TickCount;                  // 0x320
            uint32_t TickCountPad[1];                       // 0x32c
        };
        uint64_t TickCountQuad;                             // 0x320
        uint32_t ReservedTickCountOverlay[3];               // 0x320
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
            uint8_t QpcShift;                               // 0x3c7
        };
    };
    union LARGE_INTEGER TimeZoneBiasEffectiveStart;         // 0x3c8
    union LARGE_INTEGER TimeZoneBiasEffectiveEnd;           // 0x3d0
    struct XSTATE_CONFIGURATION XState;                     // 0x3d8
    struct KSYSTEM_TIME FeatureConfigurationChangeStamp;    // 0x720
    uint32_t Spare;                                         // 0x72c
    uint64_t UserPointerAuthMask;                           // 0x730
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS32', 'struct',
         ('CURDIR32', 'RTL_DRIVE_LETTER_CURDIR32', 'UNICODE_STRING32'),
         (), """
struct RTL_USER_PROCESS_PARAMETERS32
{
    uint32_t MaximumLength;
    uint32_t Length;
    uint32_t Flags;
    uint32_t DebugFlags;
    void* __ptr32 ConsoleHandle;
    uint32_t ConsoleFlags;
    void* __ptr32 StandardInput;
    void* __ptr32 StandardOutput;
    void* __ptr32 StandardError;
    struct CURDIR32 CurrentDirectory;
    struct UNICODE_STRING32 DllPath;
    struct UNICODE_STRING32 ImagePathName;
    struct UNICODE_STRING32 CommandLine;
    void* __ptr32 Environment;
    uint32_t StartingX;
    uint32_t StartingY;
    uint32_t CountX;
    uint32_t CountY;
    uint32_t CountCharsX;
    uint32_t CountCharsY;
    uint32_t FillAttribute;
    uint32_t WindowFlags;
    uint32_t ShowWindowFlags;
    struct UNICODE_STRING32 WindowTitle;
    struct UNICODE_STRING32 DesktopInfo;
    struct UNICODE_STRING32 ShellInfo;
    struct UNICODE_STRING32 RuntimeData;
    struct RTL_DRIVE_LETTER_CURDIR32 CurrentDirectores[32];
    uint32_t EnvironmentSize;
    uint32_t EnvironmentVersion;
    void* __ptr32 PackageDependencyData;
    uint32_t ProcessGroupId;
    uint32_t LoaderThreads;
    struct UNICODE_STRING32 RedirectionDllName;
    struct UNICODE_STRING32 HeapPartitionName;
    uint64_t* __ptr32 DefaultThreadpoolCpuSetMasks;
    uint32_t DefaultThreadpoolCpuSetMaskCount;
    uint32_t DefaultThreadpoolThreadMaximum;
    uint32_t HeapMemoryTypeMask;
};
"""),
        ('LDR_DATA_TABLE_ENTRY32', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS32', 'LDR_LOAD_ORDER_LINKS32',
          'LDR_MEMORY_ORDER_LINKS32', 'LIST_ENTRY32', 'RTL_BALANCED_NODE32', 'UNICODE_STRING32'),
         ('LDR_DDAG_NODE32', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY32
{
    struct LDR_LOAD_ORDER_LINKS32 InLoadOrderLinks;
    struct LDR_MEMORY_ORDER_LINKS32 InMemoryOrderLinks;
    struct LDR_INIT_ORDER_LINKS32 InInitializationOrderLinks;
    void* __ptr32 DllBase;
    void* __ptr32 EntryPoint;
    uint32_t SizeOfImage;
    struct UNICODE_STRING32 FullDllName;
    struct UNICODE_STRING32 BaseDllName;
    union
    {
        uint8_t FlagGroup[4];
        uint32_t Flags;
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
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
    uint16_t ObsoleteLoadCount;
    uint16_t TlsIndex;
    struct LIST_ENTRY32 HashLinks;
    uint32_t TimeDateStamp;
    struct _ACTIVATION_CONTEXT* __ptr32 EntryPointActivationContext;
    void* __ptr32 Lock;
    struct LDR_DDAG_NODE32* __ptr32 DdagNode;
    struct LIST_ENTRY32 NodeModuleLink;
    void* __ptr32 LoadContext;
    void* __ptr32 ParentDllBase;
    void* __ptr32 SwitchBackContext;
    struct RTL_BALANCED_NODE32 BaseAddressIndexNode;
    struct RTL_BALANCED_NODE32 MappingInfoIndexNode;
    uint32_t OriginalBase;
    __padding uint8_t _84[4];
    union LARGE_INTEGER LoadTime;
    uint32_t BaseNameHashValue;
    enum LDR_DLL_LOAD_REASON LoadReason;
    uint32_t ImplicitPathOptions;
    uint32_t ReferenceCount;
    uint32_t DependentLoadFlags;
    uint8_t SigningLevel;
    __padding uint8_t _a5[3];
    uint32_t CheckSum;
    void* __ptr32 ActivePatchImageBase;
    int32_t HotPatchState;
    __padding uint8_t _b4[4];
};
"""),
        ('PEB32', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY32', 'ULARGE_INTEGER', 'UNICODE_STRING32'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA32', 'RTL_BITMAP32', 'RTL_CRITICAL_SECTION32',
          'RTL_USER_PROCESS_PARAMETERS32'), """
struct PEB32
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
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
    void* __ptr32 Mutant;                                   // 0x004
    void* __ptr32 ImageBaseAddress;                         // 0x008
    struct PEB_LDR_DATA32* __ptr32 Ldr;                     // 0x00c
    struct RTL_USER_PROCESS_PARAMETERS32* __ptr32 ProcessParameters;  // 0x010
    void* __ptr32 SubSystemData;                            // 0x014
    void* __ptr32 ProcessHeap;                              // 0x018
    struct RTL_CRITICAL_SECTION32* __ptr32 FastPebLock;     // 0x01c
    void* __ptr32 AtlThunkSListPtr;                         // 0x020
    void* __ptr32 IFEOKey;                                  // 0x024
    union
    {
        uint32_t CrossProcessFlags;                         // 0x028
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
        void* __ptr32* __ptr32 KernelCallbackTable;         // 0x02c
        void* __ptr32 UserSharedInfoPtr;                    // 0x02c
    };
    uint32_t SystemReserved;                                // 0x030
    uint32_t AtlThunkSListPtr32;                            // 0x034
    struct API_SET_NAMESPACE* __ptr32 ApiSetMap;            // 0x038
    uint32_t TlsExpansionCounter;                           // 0x03c
    struct RTL_BITMAP32* __ptr32 TlsBitmap;                 // 0x040
    uint32_t TlsBitmapBits[2];                              // 0x044
    void* __ptr32 ReadOnlySharedMemoryBase;                 // 0x04c
    void* __ptr32 SharedData;                               // 0x050
    void* __ptr32* __ptr32 ReadOnlyStaticServerData;        // 0x054
    void* __ptr32 AnsiCodePageData;                         // 0x058
    void* __ptr32 OemCodePageData;                          // 0x05c
    void* __ptr32 UnicodeCaseTableData;                     // 0x060
    uint32_t NumberOfProcessors;                            // 0x064
    uint32_t NtGlobalFlag;                                  // 0x068
    __padding uint8_t _6c[4];
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x070
    uint32_t HeapSegmentReserve;                            // 0x078
    uint32_t HeapSegmentCommit;                             // 0x07c
    uint32_t HeapDeCommitTotalFreeThreshold;                // 0x080
    uint32_t HeapDeCommitFreeBlockThreshold;                // 0x084
    uint32_t NumberOfHeaps;                                 // 0x088
    uint32_t MaximumNumberOfHeaps;                          // 0x08c
    void* __ptr32* __ptr32 ProcessHeaps;                    // 0x090
    void* __ptr32 GdiSharedHandleTable;                     // 0x094
    void* __ptr32 ProcessStarterHelper;                     // 0x098
    uint32_t GdiDCAttributeList;                            // 0x09c
    struct RTL_CRITICAL_SECTION32* __ptr32 LoaderLock;      // 0x0a0
    uint32_t OSMajorVersion;                                // 0x0a4
    uint32_t OSMinorVersion;                                // 0x0a8
    uint16_t OSBuildNumber;                                 // 0x0ac
    uint16_t OSCSDVersion;                                  // 0x0ae
    uint32_t OSPlatformId;                                  // 0x0b0
    uint32_t ImageSubsystem;                                // 0x0b4
    uint32_t ImageSubsystemMajorVersion;                    // 0x0b8
    uint32_t ImageSubsystemMinorVersion;                    // 0x0bc
    uint32_t ActiveProcessAffinityMask;                     // 0x0c0
    uint32_t GdiHandleBuffer[34];                           // 0x0c4
    void* __ptr32 PostProcessInitRoutine;                   // 0x14c
    struct RTL_BITMAP32* __ptr32 TlsExpansionBitmap;        // 0x150
    uint32_t TlsExpansionBitmapBits[32];                    // 0x154
    uint32_t SessionId;                                     // 0x1d4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x1d8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x1e0
    void* __ptr32 pShimData;                                // 0x1e8
    void* __ptr32 AppCompatInfo;                            // 0x1ec
    struct UNICODE_STRING32 CSDVersion;                     // 0x1f0
    void* __ptr32 ActivationContextData;                    // 0x1f8
    void* __ptr32 ProcessAssemblyStorageMap;                // 0x1fc
    void* __ptr32 SystemDefaultActivationContextData;       // 0x200
    void* __ptr32 SystemAssemblyStorageMap;                 // 0x204
    uint32_t MinimumStackCommit;                            // 0x208
    void* __ptr32 SparePointers[2];                         // 0x20c
    void* __ptr32 PatchLoaderData;                          // 0x214
    void* __ptr32 ChpeV2ProcessInfo;                        // 0x218
    uint32_t AppModelFeatureState;                          // 0x21c
    uint32_t SpareUlongs[2];                                // 0x220
    uint16_t ActiveCodePage;                                // 0x228
    uint16_t OemCodePage;                                   // 0x22a
    uint16_t UseCaseMapping;                                // 0x22c
    uint16_t UnusedNlsField;                                // 0x22e
    void* __ptr32 WerRegistrationData;                      // 0x230
    void* __ptr32 WerShipAssertPtr;                         // 0x234
    void* __ptr32 Spare;                                    // 0x238
    void* __ptr32 pImageHeaderHash;                         // 0x23c
    union
    {
        uint32_t TracingFlags;                              // 0x240
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    __padding uint8_t _244[4];
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x248
    uint32_t TppWorkerpListLock;                            // 0x250
    struct LIST_ENTRY32 TppWorkerpList;                     // 0x254
    void* __ptr32 WaitOnAddressHashTable[128];              // 0x25c
    void* __ptr32 TelemetryCoverageHeader;                  // 0x45c
    uint32_t CloudFileFlags;                                // 0x460
    uint32_t CloudFileDiagFlags;                            // 0x464
    char PlaceholderCompatibilityMode;                      // 0x468
    char PlaceholderCompatibilityModeReserved[7];           // 0x469
    void* __ptr32 LeapSecondData;                           // 0x470
    union
    {
        uint32_t LeapSecondFlags;                           // 0x474
        struct
        {
            uint32_t SixtySecondEnabled : 1;
            uint32_t Reserved : 31;
        };
    };
    uint32_t NtGlobalFlag2;                                 // 0x478
    __padding uint8_t _47c[4];
    uint64_t ExtendedFeatureDisableMask;                    // 0x480
};
"""),
        ('GDI_TEB_BATCH32', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH32
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    uint32_t HDC;                                           // 0x004
    uint32_t Buffer[310];                                   // 0x008
};
"""),
        ('TEB32', 'struct',
         ('ACTIVATION_CONTEXT_STACK32', 'CLIENT_ID32', 'GDI_TEB_BATCH32', 'GUID', 'LIST_ENTRY32', 'NT_TIB32',
          'PROCESSOR_NUMBER', 'UNICODE_STRING32'),
         ('PEB32', 'TEB_ACTIVE_FRAME32'), """
struct TEB32
{
    struct NT_TIB32 NtTib;                                  // 0x000
    void* __ptr32 EnvironmentPointer;                       // 0x01c
    struct CLIENT_ID32 ClientId;                            // 0x020
    void* __ptr32 ActiveRpcHandle;                          // 0x028
    void* __ptr32* __ptr32 ThreadLocalStoragePointer;       // 0x02c
    struct PEB32* __ptr32 ProcessEnvironmentBlock;          // 0x030
    uint32_t LastErrorValue;                                // 0x034
    uint32_t CountOfOwnedCriticalSections;                  // 0x038
    void* __ptr32 CsrClientThread;                          // 0x03c
    void* __ptr32 Win32ThreadInfo;                          // 0x040
    uint32_t User32Reserved[26];                            // 0x044
    uint32_t UserReserved[5];                               // 0x0ac
    void* __ptr32 WOW32Reserved;                            // 0x0c0
    uint32_t CurrentLocale;                                 // 0x0c4
    uint32_t FpSoftwareStatusRegister;                      // 0x0c8
    void* __ptr32 ReservedForDebuggerInstrumentation[16];   // 0x0cc
    uint32_t SystemReserved1[26];                           // 0x10c
    char PlaceholderCompatibilityMode;                      // 0x174
    uint8_t PlaceholderHydrationAlwaysExplicit;             // 0x175
    char PlaceholderReserved[10];                           // 0x176
    uint32_t ProxiedProcessId;                              // 0x180
    struct ACTIVATION_CONTEXT_STACK32 _ActivationStack;     // 0x184
    uint8_t WorkingOnBehalfTicket[8];                       // 0x19c
    int32_t ExceptionCode;                                  // 0x1a4
    struct ACTIVATION_CONTEXT_STACK32* __ptr32 ActivationContextStackPointer;  // 0x1a8
    uint32_t InstrumentationCallbackSp;                     // 0x1ac
    uint32_t InstrumentationCallbackPreviousPc;             // 0x1b0
    uint32_t InstrumentationCallbackPreviousSp;             // 0x1b4
    uint8_t InstrumentationCallbackDisabled;                // 0x1b8
    uint8_t SpareBytes[23];                                 // 0x1b9
    uint32_t TxFsContext;                                   // 0x1d0
    struct GDI_TEB_BATCH32 GdiTebBatch;                     // 0x1d4
    struct CLIENT_ID32 RealClientId;                        // 0x6b4
    void* __ptr32 GdiCachedProcessHandle;                   // 0x6bc
    uint32_t GdiClientPID;                                  // 0x6c0
    uint32_t GdiClientTID;                                  // 0x6c4
    void* __ptr32 GdiThreadLocalInfo;                       // 0x6c8
    uint32_t Win32ClientInfo[62];                           // 0x6cc
    void* __ptr32 glDispatchTable[233];                     // 0x7c4
    uint32_t glReserved1[29];                               // 0xb68
    void* __ptr32 glReserved2;                              // 0xbdc
    void* __ptr32 glSectionInfo;                            // 0xbe0
    void* __ptr32 glSection;                                // 0xbe4
    void* __ptr32 glTable;                                  // 0xbe8
    void* __ptr32 glCurrentRC;                              // 0xbec
    void* __ptr32 glContext;                                // 0xbf0
    uint32_t LastStatusValue;                               // 0xbf4
    struct UNICODE_STRING32 StaticUnicodeString;            // 0xbf8
    wchar16 StaticUnicodeBuffer[261];                       // 0xc00
    __padding uint8_t _e0a[2];
    void* __ptr32 DeallocationStack;                        // 0xe0c
    void* __ptr32 TlsSlots[64];                             // 0xe10
    struct LIST_ENTRY32 TlsLinks;                           // 0xf10
    void* __ptr32 Vdm;                                      // 0xf18
    void* __ptr32 ReservedForNtRpc;                         // 0xf1c
    void* __ptr32 DbgSsReserved[2];                         // 0xf20
    uint32_t HardErrorMode;                                 // 0xf28
    void* __ptr32 Instrumentation[9];                       // 0xf2c
    struct GUID ActivityId;                                 // 0xf50
    void* __ptr32 SubProcessTag;                            // 0xf60
    void* __ptr32 PerflibData;                              // 0xf64
    void* __ptr32 EtwTraceData;                             // 0xf68
    void* __ptr32 WinSockData;                              // 0xf6c
    uint32_t GdiBatchCount;                                 // 0xf70
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0xf74
        uint32_t IdealProcessorValue;                       // 0xf74
        struct
        {
            uint8_t ReservedPad0;                           // 0xf74
            uint8_t ReservedPad1;                           // 0xf75
            uint8_t ReservedPad2;                           // 0xf76
            uint8_t IdealProcessor;                         // 0xf77
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0xf78
    void* __ptr32 ReservedForPerf;                          // 0xf7c
    void* __ptr32 ReservedForOle;                           // 0xf80
    uint32_t WaitingOnLoaderLock;                           // 0xf84
    void* __ptr32 SavedPriorityState;                       // 0xf88
    uint32_t ReservedForCodeCoverage;                       // 0xf8c
    void* __ptr32 ThreadPoolData;                           // 0xf90
    void* __ptr32* __ptr32 TlsExpansionSlots;               // 0xf94
    uint32_t MuiGeneration;                                 // 0xf98
    uint32_t IsImpersonating;                               // 0xf9c
    void* __ptr32 NlsCache;                                 // 0xfa0
    void* __ptr32 pShimData;                                // 0xfa4
    uint32_t HeapData;                                      // 0xfa8
    void* __ptr32 CurrentTransactionHandle;                 // 0xfac
    struct TEB_ACTIVE_FRAME32* __ptr32 ActiveFrame;         // 0xfb0
    void* __ptr32 FlsData;                                  // 0xfb4
    void* __ptr32 PreferredLanguages;                       // 0xfb8
    void* __ptr32 UserPrefLanguages;                        // 0xfbc
    void* __ptr32 MergedPrefLanguages;                      // 0xfc0
    uint32_t MuiImpersonation;                              // 0xfc4
    union
    {
        uint16_t CrossTebFlags;                             // 0xfc8
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0xfca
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
    void* __ptr32 TxnScopeEnterCallback;                    // 0xfcc
    void* __ptr32 TxnScopeExitCallback;                     // 0xfd0
    void* __ptr32 TxnScopeContext;                          // 0xfd4
    uint32_t LockCount;                                     // 0xfd8
    int32_t WowTebOffset;                                   // 0xfdc
    void* __ptr32 ResourceRetValue;                         // 0xfe0
    void* __ptr32 ReservedForWdf;                           // 0xfe4
    uint64_t ReservedForCrt;                                // 0xfe8
    struct GUID EffectiveContainerId;                       // 0xff0
    uint64_t LastSleepCounter;                              // 0x1000
    uint32_t SpinCallCount;                                 // 0x1008
    __padding uint8_t _100c[4];
    uint64_t ExtendedFeatureDisableMask;                    // 0x1010
};
"""),
        ('RTL_USER_PROCESS_PARAMETERS64', 'struct',
         ('CURDIR64', 'RTL_DRIVE_LETTER_CURDIR64', 'UNICODE_STRING64'),
         (), """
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
};
"""),
        ('LDR_DATA_TABLE_ENTRY64', 'struct',
         ('LARGE_INTEGER', 'LDR_DLL_LOAD_REASON', 'LDR_INIT_ORDER_LINKS64', 'LDR_LOAD_ORDER_LINKS64',
          'LDR_MEMORY_ORDER_LINKS64', 'LIST_ENTRY64', 'RTL_BALANCED_NODE64', 'UNICODE_STRING64'),
         ('LDR_DDAG_NODE64', '_ACTIVATION_CONTEXT'), """
struct LDR_DATA_TABLE_ENTRY64
{
    struct LDR_LOAD_ORDER_LINKS64 InLoadOrderLinks;         // 0x000
    struct LDR_MEMORY_ORDER_LINKS64 InMemoryOrderLinks;     // 0x010
    struct LDR_INIT_ORDER_LINKS64 InInitializationOrderLinks;  // 0x020
    void* __ptr64 DllBase;                                  // 0x030
    void* __ptr64 EntryPoint;                               // 0x038
    uint32_t SizeOfImage;                                   // 0x040
    __padding uint8_t _44[4];
    struct UNICODE_STRING64 FullDllName;                    // 0x048
    struct UNICODE_STRING64 BaseDllName;                    // 0x058
    union
    {
        uint8_t FlagGroup[4];                               // 0x068
        uint32_t Flags;                                     // 0x068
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
            uint32_t ReservedFlags1 : 2;
            uint32_t LoadInProgress : 1;
            uint32_t LoadConfigProcessed : 1;
            uint32_t EntryProcessed : 1;
            uint32_t ProtectDelayLoad : 1;
            uint32_t ReservedFlags3 : 2;
            uint32_t DontCallForThreads : 1;
            uint32_t ProcessAttachCalled : 1;
            uint32_t ProcessAttachFailed : 1;
            uint32_t CorDeferredValidate : 1;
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
    uint16_t ObsoleteLoadCount;                             // 0x06c
    uint16_t TlsIndex;                                      // 0x06e
    struct LIST_ENTRY64 HashLinks;                          // 0x070
    uint32_t TimeDateStamp;                                 // 0x080
    __padding uint8_t _84[4];
    struct _ACTIVATION_CONTEXT* __ptr64 EntryPointActivationContext;  // 0x088
    void* __ptr64 Lock;                                     // 0x090
    struct LDR_DDAG_NODE64* __ptr64 DdagNode;               // 0x098
    struct LIST_ENTRY64 NodeModuleLink;                     // 0x0a0
    void* __ptr64 LoadContext;                              // 0x0b0
    void* __ptr64 ParentDllBase;                            // 0x0b8
    void* __ptr64 SwitchBackContext;                        // 0x0c0
    struct RTL_BALANCED_NODE64 BaseAddressIndexNode;        // 0x0c8
    struct RTL_BALANCED_NODE64 MappingInfoIndexNode;        // 0x0e0
    uint64_t OriginalBase;                                  // 0x0f8
    union LARGE_INTEGER LoadTime;                           // 0x100
    uint32_t BaseNameHashValue;                             // 0x108
    enum LDR_DLL_LOAD_REASON LoadReason;                    // 0x10c
    uint32_t ImplicitPathOptions;                           // 0x110
    uint32_t ReferenceCount;                                // 0x114
    uint32_t DependentLoadFlags;                            // 0x118
    uint8_t SigningLevel;                                   // 0x11c
    __padding uint8_t _11d[3];
    uint32_t CheckSum;                                      // 0x120
    __padding uint8_t _124[4];
    void* __ptr64 ActivePatchImageBase;                     // 0x128
    int32_t HotPatchState;                                  // 0x130
    __padding uint8_t _134[4];
};
"""),
        ('PEB64', 'struct',
         ('LARGE_INTEGER', 'LIST_ENTRY64', 'ULARGE_INTEGER', 'UNICODE_STRING64'),
         ('API_SET_NAMESPACE', 'PEB_LDR_DATA64', 'RTL_BITMAP64', 'RTL_CRITICAL_SECTION64',
          'RTL_USER_PROCESS_PARAMETERS64'), """
struct PEB64
{
    uint8_t InheritedAddressSpace;                          // 0x000
    uint8_t ReadImageFileExecOptions;                       // 0x001
    uint8_t BeingDebugged;                                  // 0x002
    union
    {
        uint8_t BitField;                                   // 0x003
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
    uint8_t Padding0[4];                                    // 0x004
    void* __ptr64 Mutant;                                   // 0x008
    void* __ptr64 ImageBaseAddress;                         // 0x010
    struct PEB_LDR_DATA64* __ptr64 Ldr;                     // 0x018
    struct RTL_USER_PROCESS_PARAMETERS64* __ptr64 ProcessParameters;  // 0x020
    void* __ptr64 SubSystemData;                            // 0x028
    void* __ptr64 ProcessHeap;                              // 0x030
    struct RTL_CRITICAL_SECTION64* __ptr64 FastPebLock;     // 0x038
    void* __ptr64 AtlThunkSListPtr;                         // 0x040
    void* __ptr64 IFEOKey;                                  // 0x048
    union
    {
        uint32_t CrossProcessFlags;                         // 0x050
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
    uint8_t Padding1[4];                                    // 0x054
    union
    {
        void* __ptr64* __ptr64 KernelCallbackTable;         // 0x058
        void* __ptr64 UserSharedInfoPtr;                    // 0x058
    };
    uint32_t SystemReserved;                                // 0x060
    uint32_t AtlThunkSListPtr32;                            // 0x064
    struct API_SET_NAMESPACE* __ptr64 ApiSetMap;            // 0x068
    uint32_t TlsExpansionCounter;                           // 0x070
    uint8_t Padding2[4];                                    // 0x074
    struct RTL_BITMAP64* __ptr64 TlsBitmap;                 // 0x078
    uint32_t TlsBitmapBits[2];                              // 0x080
    void* __ptr64 ReadOnlySharedMemoryBase;                 // 0x088
    void* __ptr64 SharedData;                               // 0x090
    void* __ptr64* __ptr64 ReadOnlyStaticServerData;        // 0x098
    void* __ptr64 AnsiCodePageData;                         // 0x0a0
    void* __ptr64 OemCodePageData;                          // 0x0a8
    void* __ptr64 UnicodeCaseTableData;                     // 0x0b0
    uint32_t NumberOfProcessors;                            // 0x0b8
    uint32_t NtGlobalFlag;                                  // 0x0bc
    union LARGE_INTEGER CriticalSectionTimeout;             // 0x0c0
    uint64_t HeapSegmentReserve;                            // 0x0c8
    uint64_t HeapSegmentCommit;                             // 0x0d0
    uint64_t HeapDeCommitTotalFreeThreshold;                // 0x0d8
    uint64_t HeapDeCommitFreeBlockThreshold;                // 0x0e0
    uint32_t NumberOfHeaps;                                 // 0x0e8
    uint32_t MaximumNumberOfHeaps;                          // 0x0ec
    void* __ptr64* __ptr64 ProcessHeaps;                    // 0x0f0
    void* __ptr64 GdiSharedHandleTable;                     // 0x0f8
    void* __ptr64 ProcessStarterHelper;                     // 0x100
    uint32_t GdiDCAttributeList;                            // 0x108
    uint8_t Padding3[4];                                    // 0x10c
    struct RTL_CRITICAL_SECTION64* __ptr64 LoaderLock;      // 0x110
    uint32_t OSMajorVersion;                                // 0x118
    uint32_t OSMinorVersion;                                // 0x11c
    uint16_t OSBuildNumber;                                 // 0x120
    uint16_t OSCSDVersion;                                  // 0x122
    uint32_t OSPlatformId;                                  // 0x124
    uint32_t ImageSubsystem;                                // 0x128
    uint32_t ImageSubsystemMajorVersion;                    // 0x12c
    uint32_t ImageSubsystemMinorVersion;                    // 0x130
    uint8_t Padding4[4];                                    // 0x134
    uint64_t ActiveProcessAffinityMask;                     // 0x138
    uint32_t GdiHandleBuffer[60];                           // 0x140
    void* __ptr64 PostProcessInitRoutine;                   // 0x230
    struct RTL_BITMAP64* __ptr64 TlsExpansionBitmap;        // 0x238
    uint32_t TlsExpansionBitmapBits[32];                    // 0x240
    uint32_t SessionId;                                     // 0x2c0
    uint8_t Padding5[4];                                    // 0x2c4
    union ULARGE_INTEGER AppCompatFlags;                    // 0x2c8
    union ULARGE_INTEGER AppCompatFlagsUser;                // 0x2d0
    void* __ptr64 pShimData;                                // 0x2d8
    void* __ptr64 AppCompatInfo;                            // 0x2e0
    struct UNICODE_STRING64 CSDVersion;                     // 0x2e8
    void* __ptr64 ActivationContextData;                    // 0x2f8
    void* __ptr64 ProcessAssemblyStorageMap;                // 0x300
    void* __ptr64 SystemDefaultActivationContextData;       // 0x308
    void* __ptr64 SystemAssemblyStorageMap;                 // 0x310
    uint64_t MinimumStackCommit;                            // 0x318
    void* __ptr64 SparePointers[2];                         // 0x320
    void* __ptr64 PatchLoaderData;                          // 0x330
    void* __ptr64 ChpeV2ProcessInfo;                        // 0x338
    uint32_t AppModelFeatureState;                          // 0x340
    uint32_t SpareUlongs[2];                                // 0x344
    uint16_t ActiveCodePage;                                // 0x34c
    uint16_t OemCodePage;                                   // 0x34e
    uint16_t UseCaseMapping;                                // 0x350
    uint16_t UnusedNlsField;                                // 0x352
    __padding uint8_t _354[4];
    void* __ptr64 WerRegistrationData;                      // 0x358
    void* __ptr64 WerShipAssertPtr;                         // 0x360
    void* __ptr64 EcCodeBitMap;                             // 0x368
    void* __ptr64 pImageHeaderHash;                         // 0x370
    union
    {
        uint32_t TracingFlags;                              // 0x378
        struct
        {
            uint32_t HeapTracingEnabled : 1;
            uint32_t CritSecTracingEnabled : 1;
            uint32_t LibLoaderTracingEnabled : 1;
            uint32_t SpareTracingBits : 29;
        };
    };
    uint8_t Padding6[4];                                    // 0x37c
    uint64_t CsrServerReadOnlySharedMemoryBase;             // 0x380
    uint64_t TppWorkerpListLock;                            // 0x388
    struct LIST_ENTRY64 TppWorkerpList;                     // 0x390
    void* __ptr64 WaitOnAddressHashTable[128];              // 0x3a0
    void* __ptr64 TelemetryCoverageHeader;                  // 0x7a0
    uint32_t CloudFileFlags;                                // 0x7a8
    uint32_t CloudFileDiagFlags;                            // 0x7ac
    char PlaceholderCompatibilityMode;                      // 0x7b0
    char PlaceholderCompatibilityModeReserved[7];           // 0x7b1
    void* __ptr64 LeapSecondData;                           // 0x7b8
    union
    {
        uint32_t LeapSecondFlags;                           // 0x7c0
        struct
        {
            uint32_t SixtySecondEnabled : 1;
            uint32_t Reserved : 31;
        };
    };
    uint32_t NtGlobalFlag2;                                 // 0x7c4
    uint64_t ExtendedFeatureDisableMask;                    // 0x7c8
};
"""),
        ('GDI_TEB_BATCH64', 'struct',
         (),
         (), """
struct GDI_TEB_BATCH64
{
    uint32_t Offset : 31;
    uint32_t HasRenderingCommand : 1;
    __padding uint8_t _4[4];
    uint64_t HDC;                                           // 0x008
    uint32_t Buffer[310];                                   // 0x010
};
"""),
        ('TEB64', 'struct',
         ('ACTIVATION_CONTEXT_STACK64', 'CLIENT_ID64', 'GDI_TEB_BATCH64', 'GUID', 'LIST_ENTRY64', 'NT_TIB64',
          'PROCESSOR_NUMBER', 'UNICODE_STRING64'),
         ('PEB64', 'TEB_ACTIVE_FRAME64'), """
struct TEB64
{
    struct NT_TIB64 NtTib;                                  // 0x000
    void* __ptr64 EnvironmentPointer;                       // 0x038
    struct CLIENT_ID64 ClientId;                            // 0x040
    void* __ptr64 ActiveRpcHandle;                          // 0x050
    void* __ptr64* __ptr64 ThreadLocalStoragePointer;       // 0x058
    struct PEB64* __ptr64 ProcessEnvironmentBlock;          // 0x060
    uint32_t LastErrorValue;                                // 0x068
    uint32_t CountOfOwnedCriticalSections;                  // 0x06c
    void* __ptr64 CsrClientThread;                          // 0x070
    void* __ptr64 Win32ThreadInfo;                          // 0x078
    uint32_t User32Reserved[26];                            // 0x080
    uint32_t UserReserved[5];                               // 0x0e8
    __padding uint8_t _fc[4];
    void* __ptr64 WOW32Reserved;                            // 0x100
    uint32_t CurrentLocale;                                 // 0x108
    uint32_t FpSoftwareStatusRegister;                      // 0x10c
    void* __ptr64 ReservedForDebuggerInstrumentation[16];   // 0x110
    void* __ptr64 SystemReserved1[30];                      // 0x190
    char PlaceholderCompatibilityMode;                      // 0x280
    uint8_t PlaceholderHydrationAlwaysExplicit;             // 0x281
    char PlaceholderReserved[10];                           // 0x282
    uint32_t ProxiedProcessId;                              // 0x28c
    struct ACTIVATION_CONTEXT_STACK64 _ActivationStack;     // 0x290
    uint8_t WorkingOnBehalfTicket[8];                       // 0x2b8
    int32_t ExceptionCode;                                  // 0x2c0
    uint8_t Padding0[4];                                    // 0x2c4
    struct ACTIVATION_CONTEXT_STACK64* __ptr64 ActivationContextStackPointer;  // 0x2c8
    uint64_t InstrumentationCallbackSp;                     // 0x2d0
    uint64_t InstrumentationCallbackPreviousPc;             // 0x2d8
    uint64_t InstrumentationCallbackPreviousSp;             // 0x2e0
    uint32_t TxFsContext;                                   // 0x2e8
    uint8_t InstrumentationCallbackDisabled;                // 0x2ec
    uint8_t UnalignedLoadStoreExceptions;                   // 0x2ed
    uint8_t Padding1[2];                                    // 0x2ee
    struct GDI_TEB_BATCH64 GdiTebBatch;                     // 0x2f0
    struct CLIENT_ID64 RealClientId;                        // 0x7d8
    void* __ptr64 GdiCachedProcessHandle;                   // 0x7e8
    uint32_t GdiClientPID;                                  // 0x7f0
    uint32_t GdiClientTID;                                  // 0x7f4
    void* __ptr64 GdiThreadLocalInfo;                       // 0x7f8
    uint64_t Win32ClientInfo[62];                           // 0x800
    void* __ptr64 glDispatchTable[233];                     // 0x9f0
    uint64_t glReserved1[29];                               // 0x1138
    void* __ptr64 glReserved2;                              // 0x1220
    void* __ptr64 glSectionInfo;                            // 0x1228
    void* __ptr64 glSection;                                // 0x1230
    void* __ptr64 glTable;                                  // 0x1238
    void* __ptr64 glCurrentRC;                              // 0x1240
    void* __ptr64 glContext;                                // 0x1248
    uint32_t LastStatusValue;                               // 0x1250
    uint8_t Padding2[4];                                    // 0x1254
    struct UNICODE_STRING64 StaticUnicodeString;            // 0x1258
    wchar16 StaticUnicodeBuffer[261];                       // 0x1268
    uint8_t Padding3[6];                                    // 0x1472
    void* __ptr64 DeallocationStack;                        // 0x1478
    void* __ptr64 TlsSlots[64];                             // 0x1480
    struct LIST_ENTRY64 TlsLinks;                           // 0x1680
    void* __ptr64 Vdm;                                      // 0x1690
    void* __ptr64 ReservedForNtRpc;                         // 0x1698
    void* __ptr64 DbgSsReserved[2];                         // 0x16a0
    uint32_t HardErrorMode;                                 // 0x16b0
    uint8_t Padding4[4];                                    // 0x16b4
    void* __ptr64 Instrumentation[11];                      // 0x16b8
    struct GUID ActivityId;                                 // 0x1710
    void* __ptr64 SubProcessTag;                            // 0x1720
    void* __ptr64 PerflibData;                              // 0x1728
    void* __ptr64 EtwTraceData;                             // 0x1730
    void* __ptr64 WinSockData;                              // 0x1738
    uint32_t GdiBatchCount;                                 // 0x1740
    union
    {
        struct PROCESSOR_NUMBER CurrentIdealProcessor;      // 0x1744
        uint32_t IdealProcessorValue;                       // 0x1744
        struct
        {
            uint8_t ReservedPad0;                           // 0x1744
            uint8_t ReservedPad1;                           // 0x1745
            uint8_t ReservedPad2;                           // 0x1746
            uint8_t IdealProcessor;                         // 0x1747
        };
    };
    uint32_t GuaranteedStackBytes;                          // 0x1748
    uint8_t Padding5[4];                                    // 0x174c
    void* __ptr64 ReservedForPerf;                          // 0x1750
    void* __ptr64 ReservedForOle;                           // 0x1758
    uint32_t WaitingOnLoaderLock;                           // 0x1760
    uint8_t Padding6[4];                                    // 0x1764
    void* __ptr64 SavedPriorityState;                       // 0x1768
    uint64_t ReservedForCodeCoverage;                       // 0x1770
    void* __ptr64 ThreadPoolData;                           // 0x1778
    void* __ptr64* __ptr64 TlsExpansionSlots;               // 0x1780
    void* __ptr64 ChpeV2CpuAreaInfo;                        // 0x1788
    void* __ptr64 Unused;                                   // 0x1790
    uint32_t MuiGeneration;                                 // 0x1798
    uint32_t IsImpersonating;                               // 0x179c
    void* __ptr64 NlsCache;                                 // 0x17a0
    void* __ptr64 pShimData;                                // 0x17a8
    uint32_t HeapData;                                      // 0x17b0
    uint8_t Padding7[4];                                    // 0x17b4
    void* __ptr64 CurrentTransactionHandle;                 // 0x17b8
    struct TEB_ACTIVE_FRAME64* __ptr64 ActiveFrame;         // 0x17c0
    void* __ptr64 FlsData;                                  // 0x17c8
    void* __ptr64 PreferredLanguages;                       // 0x17d0
    void* __ptr64 UserPrefLanguages;                        // 0x17d8
    void* __ptr64 MergedPrefLanguages;                      // 0x17e0
    uint32_t MuiImpersonation;                              // 0x17e8
    union
    {
        uint16_t CrossTebFlags;                             // 0x17ec
        uint16_t SpareCrossTebBits : 16;
    };
    union
    {
        uint16_t SameTebFlags;                              // 0x17ee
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
    void* __ptr64 TxnScopeEnterCallback;                    // 0x17f0
    void* __ptr64 TxnScopeExitCallback;                     // 0x17f8
    void* __ptr64 TxnScopeContext;                          // 0x1800
    uint32_t LockCount;                                     // 0x1808
    int32_t WowTebOffset;                                   // 0x180c
    void* __ptr64 ResourceRetValue;                         // 0x1810
    void* __ptr64 ReservedForWdf;                           // 0x1818
    uint64_t ReservedForCrt;                                // 0x1820
    struct GUID EffectiveContainerId;                       // 0x1828
    uint64_t LastSleepCounter;                              // 0x1838
    uint32_t SpinCallCount;                                 // 0x1840
    uint8_t Padding8[4];                                    // 0x1844
    uint64_t ExtendedFeatureDisableMask;                    // 0x1848
};
"""),
        ('KPRCB64', 'struct',
         (),
         ('_KTHREAD',), """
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
            uint8_t CpuStepping;                            // 0x042
            uint8_t CpuModel;                               // 0x043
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
    uint64_t PrcbPad04[3];                                  // 0x0a8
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
        int32_t PrcbFlags;
        uint32_t BamQosLevel : 8;
        uint32_t PendingQosUpdate : 2;
        uint32_t CacheIsolationEnabled : 1;
        uint32_t TracepointActive : 1;
        uint32_t LongDpcRunning : 1;
        uint32_t PrcbFlagsReserved : 19;
    } PrcbFlags;
    union
    {
        struct
        {
            uint64_t TrappedSecurityDomain;                 // 0x0f0
            union
            {
                uint8_t BpbState;                           // 0x0f8
                struct
                {
                    uint8_t BpbCpuIdle : 1;
                    uint8_t BpbFlushRsbOnTrap : 1;
                    uint8_t BpbIbpbOnReturn : 1;
                    uint8_t BpbIbpbOnTrap : 1;
                    uint8_t BpbIbpbOnRetpolineExit : 1;
                    uint8_t BpbStateReserved : 3;
                };
            };
            union
            {
                uint8_t BpbFeatures;                        // 0x0f9
                struct
                {
                    uint8_t BpbClearOnIdle : 1;
                    uint8_t BpbEnabled : 1;
                    uint8_t BpbSmep : 1;
                    uint8_t BpbFeaturesReserved : 5;
                };
            };
            uint8_t BpbCurrentSpecCtrl;                     // 0x0fa
            uint8_t BpbKernelSpecCtrl;                      // 0x0fb
            uint8_t BpbNmiSpecCtrl;                         // 0x0fc
            uint8_t BpbUserSpecCtrl;                        // 0x0fd
            int16_t PairRegister;                           // 0x0fe
        };
        uint64_t PrcbPad11[2];                              // 0x0f0
    };
    __padding uint8_t _100[48640];
};
"""),
    ),
})
