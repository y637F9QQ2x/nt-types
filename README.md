# NT Native Types

Windows NT structure types (PEB, TEB, loader data, KPCR, CONTEXT, exception,
security and PE structures), enumerations, ntdll function prototypes and FS/GS
access annotation for Binary Ninja.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja user
plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary Ninja.
It needs Binary Ninja build 10601 or later with Python 3 and no other packages.

## Usage

All commands are in the `Plugins > NT Types` menu. A typical workflow:

1. **Apply ntdll Prototypes**: types every function and import that has the name
   of an ntdll export, the results of `GetProcAddress`/`LdrGetProcedureAddress`
   calls with a constant export name, and comments direct system calls.
   For code that targets an older Windows release, first set **NT Types >
   Windows build** (`nt_types.windowsBuild`) to that build.
2. **Annotate PEB/TEB Accesses**: comments and tags every FS/GS access (TEB in
   user mode, KPCR in drivers) and types the variables that receive pointers
   such as the PEB.
3. Use **Show Type Layout...** to look up member offsets, and **Apply Prototype
   at Address...** for functions the name match misses (renamed wrappers,
   imports by ordinal).

Both commands define the structures and Windows types they need themselves, so
**Define Native Types (PEB/TEB/PE)** is optional: run it when you want the
structures in the type list before anything uses them. For a raw or mapped
memory dump, run **Apply PE Header Types at Address...** on the image first: it
creates the import and export symbols the prototype pass works from.

## Features

- **Structures.** 32-bit and 64-bit versions of `PEB`, `TEB`, `PEB_LDR_DATA`,
  `LDR_DATA_TABLE_ENTRY` (with offset pointers for the three link orders),
  `RTL_USER_PROCESS_PARAMETERS`, `KPCR`/`KPRCB` (the processor block up to
  `ProcessorState`), `CONTEXT`, `EXCEPTION_RECORD`, `EXCEPTION_POINTERS`,
  `EXCEPTION_REGISTRATION_RECORD`, `RTL_CRITICAL_SECTION`, `RTL_SRWLOCK`,
  `RTL_BITMAP`, `TEB_ACTIVE_FRAME`, `LDR_DDAG_NODE`, `INITIAL_TEB`,
  `PS_ATTRIBUTE_LIST`, `PS_CREATE_INFO`, `PROCESS_BASIC_INFORMATION`,
  `SECURITY_DESCRIPTOR`, `TOKEN_GROUPS`, ..., named `PEB32`, `PEB64`, ...;
  `KUSER_SHARED_DATA`, `API_SET_NAMESPACE`, `SID`, `ACL`, `TOKEN_PRIVILEGES`,
  `FILE_BASIC_INFORMATION`, `OSVERSIONINFOEXW`, and the PE structures (`IMAGE_*`
  headers, thunks, TLS, load configuration, debug and CodeView, exception
  (x64, and ARM64/ARM64EC `IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY`), relocation,
  resource, delay-load, bound-import, CLR and certificate entries).
  PEB/TEB pointer members point at the real structures (`FastPebLock`,
  `LoaderLock`, `ApiSetMap`, `TlsBitmap`, `ExceptionList`, `ActiveFrame`,
  `DdagNode`, ...). Layouts follow Windows 11 24H2 (10.0.26100.9818); the test
  suite checks every member offset and size against data dumped from the public
  symbols (ntkrnlmp.pdb, ntdll.pdb, wntdll.pdb, AppXDeploymentClient.pdb).
- **Older Windows builds.** With `nt_types.windowsBuild` set to Windows 7 SP1
  (6.1.7601), 8.1 (6.3.9600), 10 1507 (10.0.10240), 10 1809 (10.0.17763) or
  11 22H2 (10.0.22621), the PEB, TEB, loader, process-parameter, KPCR/KPRCB
  head and `KUSER_SHARED_DATA` structures (64-bit and 32-bit, and the embedded
  `GDI_TEB_BATCH` and `XSTATE_CONFIGURATION`) are defined, shown and used for
  FS/GS naming in that build's layout, under the same names. Those layouts come
  from each build's public kernel symbols as rendered by the Vergilius Project
  (CC0, see Prior art); the tests check every member offset, size and bit
  width, and check the same rendering of 24H2 against the symbol dump above.
  The 32-bit loader and process-parameter structures of 11 22H2, for which no
  32-bit symbols exist, follow its 64-bit member lists with 32-bit pointers
  (the rule every x86 build with symbols follows, which the tests also check).
- **Aliases.** `PEB`, `PPEB`, `TEB`, `PTEB`, `CONTEXT`, `KPCR`, ... are defined as
  aliases of the structures of the view's bitness (`PEB` = `PEB64` in a 64-bit
  view), unless the view or its platform already has the name.
- **Enumerations.** The information classes (`PROCESSINFOCLASS`,
  `THREADINFOCLASS`, `SYSTEM_INFORMATION_CLASS`, `FILE_INFORMATION_CLASS`,
  `TOKEN_INFORMATION_CLASS`, ...) with their 24H2 values, so a call reads
  `NtQueryInformationProcess(h, ProcessDebugPort, ...)`; the PE enumerations
  (`IMAGE_FILE_MACHINE`, `IMAGE_SUBSYSTEM`, characteristics, section flags,
  guard flags, ...) used by the `IMAGE_*` members; and flag enumerations
  (`PAGE_PROTECTION`, `MEM_ALLOCATION_TYPE`, `SECTION_ALLOCATION_ATTRIBUTES`,
  `FILE_ATTRIBUTES`, `FILE_SHARE_MODE`, `FILE_CREATE_OPTIONS`,
  `OBJECT_ATTRIBUTE_FLAGS`, `THREAD_CREATE_FLAGS`, ...) used by the
  corresponding prototype parameters.
- **Prototypes.** About 1500 ntdll exports (`Nt*` services and the `Zw*`
  aliases, `Rtl*`, `Ldr*`, `Dbg*`/`DbgUi*`, `Etw*`, `Tp*`, `Alpc*`, `Csr*`,
  `Ki*` dispatchers, `Pss*`): a hand-curated core plus prototypes converted
  from [phnt](https://github.com/winsiderss/phnt) (MIT, see
  `THIRD_PARTY_NOTICES.md`). Every name is checked against the export tables of
  the 24H2 x64 and x86 ntdll.dll, and every x86 calling convention and argument
  size against the decorated public symbols of wntdll.pdb and the measured
  `ret N` of the export. `__imp_`, `_imp_` and `j_` prefixes, module prefixes
  and x86 `@N` decorations are recognised. Callbacks (`PIO_APC_ROUTINE`,
  `PUSER_THREAD_START_ROUTINE`, `PVECTORED_EXCEPTION_HANDLER`, ...) are
  function-pointer types; structures the plugin does not bundle are named
  forward declarations, which bind to the full type when a type library or PDB
  provides it. Functions that never return are marked (`RtlUnwind` only on
  x64). Exports that only the other bitness has are skipped, and on x86 a
  function whose `ret N` does not match the prototype is reported instead of
  typed. Windows type names the prototypes use are defined when neither the
  view nor its platform provides them, or when the platform's definition is
  smaller than the bundled one (the report lists those).
- **FS/GS accesses.** The decoder handles moves, the ALU group, `test`/`xchg`,
  shifts, `bt`/`bts`/`btr`/`btc`, `cmpxchg`/`xadd`, `cmovcc`/`setcc`,
  `inc`/`dec`/`not`/`neg`/`mul`/`div`, `imul`, `movbe`, `popcnt`, SSE and AVX
  moves, `push`/`pop`/`call`/`jmp`, with `LOCK` on the read-modify-write forms.
  Each access gets a comment such as
  `[nt-types] read TEB64.ProcessEnvironmentBlock -> PEB64* (mov gs:[0x60])`,
  `[nt-types] write TEB32.NtTib.ExceptionList (mov fs:[0x0])` or
  `[nt-types] read TEB64.SameTebFlags: tests HasFiberData (test gs:[0x17ee])`,
  and a tag in the Tags sidebar. Indexed operands name the array element
  (`TlsSlots[ecx]`, or `TlsSlots[3]` when data flow knows the index). The
  variable that receives a pointer member (the PEB, the TEB self pointer,
  `KPCR.Prcb.CurrentThread`, ...) gets the matching pointer type. An access
  to a member that another of the known builds lays out differently ends with
  the build whose layout named it, for example
  `[nt-types] read TEB64.Unused (mov gs:[0x1790]) [Windows 11 24H2 layout]`
  (`BStoreLimit` before Windows 11), and the report counts them. In
  kernel-mode images (an `ntoskrnl.exe`/`hal.dll` import, or the native
  subsystem without an `ntdll.dll` import) FS/GS point at the KPCR; EFI and
  boot applications are left alone. Existing comment text is kept.
- **Direct system calls** (`mov r10, rcx; mov eax, N; syscall`, WoW64 and x86
  stubs) are commented and tagged with their service number, and with the
  Windows 11 24H2 name when `nt_types.syscallTable` is `24h2`, whatever the
  stub is called (SysWhispers-style stubs named `NtAllocateVirtualMemory` are
  flagged too). A service number of 0x1000 to 0x1FFF indexes the win32k
  table (`NtUser*`/`NtGdi*`), which is not named; the comment says so. When
  `nt_types.windowsBuild` is not 24H2, the report notes that the 24H2 names
  may not fit that build. In ntdll.dll itself (recognised by its file name or
  the DLL name of its export directory) the stubs are its own exports and are
  left alone.
- **Resolved pointers.** The variable that receives a `GetProcAddress` result,
  the variable or global whose address is the `ProcedureAddress` argument of
  `LdrGetProcedureAddress`/`LdrGetProcedureAddressEx`/`LdrGetProcedureAddressForCaller`,
  and a global the result is stored to become pointers to the prototype (the
  global is named `p<Export>` unless it has a name). Variables you typed are
  kept unless `nt_types.overwriteVariables` is set, globals with a
  function-pointer type unless `nt_types.overwritePrototypes` is set; a re-run
  counts what is already typed as up to date. Resolver calls that are not
  typed are counted in the report with a line each: a name that is not a
  constant string (a stack string or a computed name), a name given by
  ordinal, or an export without a bundled prototype.
- **KUSER_SHARED_DATA** is mapped and typed at `0x7FFE0000` (user mode) or its
  kernel-mode address. The added segment is a zero-filled placeholder: the
  values it shows are not real.
- **PE headers** at any address, laid out as a memory image or as a file: the
  headers and every data directory are parsed by a bounds-checked parser that
  reads on demand (gaps in a memory dump only lose what is really missing) and
  typed, the name strings included; import address table slots, exports and
  TLS callbacks get symbols (in the file layout at their file offsets).
- Each command is one undo step and shows a report (or a message for one-line
  results). The prototype report lists refusals, kept types and untyped
  results before the typed ones; when it has more than 200 detail lines it
  shows the first 200 and writes all of them to the log.
  **Remove PEB/TEB Annotations** strips the plugin's comment lines and tags
  from functions again (the note on the KUSER_SHARED_DATA placeholder segment
  stays).

## Commands

All commands are in the `Plugins > NT Types` menu.

| Command | What it does |
|---|---|
| Define Native Types (PEB/TEB/PE) | Defines the structures above for the bitness chosen in `nt_types.bitness` (plus `KPCR` in kernel-mode images) and the aliases. Optional. |
| Apply ntdll Prototypes | Types functions and imports by name, `GetProcAddress` results with a constant name, and comments direct system calls. |
| Apply Prototype at Address... | Asks for an export name (empty: the current name, or a list to pick from; a typo offers close matches; Cancel does nothing) and types the function there. On a call or jump inside a function, the callee or the import slot it goes through gets the type. Only a missing or default name (`sub_...`, `data_...`) is replaced; import and other symbols are kept. The list and the matches hold the exports of the view's bitness; an export only the other bitness has, and an x86 function whose `ret N` does not match the prototype, are refused. |
| Annotate PEB/TEB Accesses | Comments and tags FS/GS accesses and types pointer variables in all x86/x64 functions. Cancellable. |
| Annotate PEB/TEB Accesses in Current Function | The same for the selected function. |
| Remove PEB/TEB Annotations (in Current Function) | Removes the `[nt-types]` comment lines and tags; other comment text stays. |
| Define KUSER_SHARED_DATA | Adds a segment if needed, defines `SharedUserData` and navigates there. |
| Apply PE Header Types at Address... | Types the headers and data directories of the image starting at the address and names its imports and exports. Asks whether the image is mapped or a file, except at the start of a PE view. |
| Show Type Layout... | Shows the member offsets, sizes and types of any bundled structure. |
| List Bundled Prototypes | Lists every bundled prototype as it is applied in this view. |

Define Native Types, Apply ntdll Prototypes, Annotate PEB/TEB Accesses, Remove
PEB/TEB Annotations (whole view) and Apply PE Header Types at Address... run in
the background with progress and Cancel; a cancelled command keeps what it
had finished, and its report or message says so.

## Settings

`Settings > NT Types`:

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `nt_types.bitness` | Structure bitness | `auto` | Structure set defined by Define Native Types: `auto` (the view's address size), `32`, `64` or `both`. |
| `nt_types.replaceUserTypes` | Replace existing user types | false | Replace user types that have the same name as a bundled structure. |
| `nt_types.defineAliases` | Define PEB/TEB aliases | true | Define `PEB`, `PPEB`, `TEB`, ... for the view's bitness. |
| `nt_types.overwritePrototypes` | Overwrite existing function types | false | Apply ntdll Prototypes also types functions that have a user type, and imports and resolved-pointer globals that already have a function pointer type. |
| `nt_types.overwriteVariables` | Overwrite typed variables | false | Annotate PEB/TEB Accesses and Apply ntdll Prototypes (resolved-pointer variables) also retype variables that are already typed. |
| `nt_types.typeVariables` | Type PEB/TEB pointer variables | true | Type the variables that receive pointer loads. |
| `nt_types.addComments` | Comment FS/GS accesses | true | Comment every FS/GS access. |
| `nt_types.addTags` | Tag FS/GS accesses | true | Tag every FS/GS access and direct system call. |
| `nt_types.imageMode` | Image mode | `auto` | What FS/GS point at: `auto`, `user` (TEB), `kernel` (KPCR) or `none`. |
| `nt_types.createPeSymbols` | Create symbols from PE headers | true | Name import slots and exports when typing PE headers. |
| `nt_types.syscallTable` | System call numbering | `none` | `24h2` also names direct system calls with the Windows 11 24H2 service numbers. |
| `nt_types.windowsBuild` | Windows build | `24h2` | The Windows build whose structure layouts are defined and used: `7sp1`, `8.1`, `1507`, `1809`, `22h2` or `24h2`. |
| `nt_types.showReport` | Show reports | true | Show a report or message after each command. |

## Limitations

Six builds are known (see Older Windows builds); for a build in between, pick
the nearest one: comments mark every access to a member that the known builds
lay out differently. Each layout is that of one exact build, and servicing
updates occasionally add members at the end (24H2 gained
`PEB.Win32ClientProcInfo` after 10.0.26100.1742). The 32-bit KPCR of Windows
11 builds is the 24H2 one (no 32-bit Windows 11 kernel exists). System-call
numbers differ between builds and are named only for 24H2.

In ELF and Mach-O views, image mode `auto` assumes that FS/GS point at neither
a TEB nor a KPCR (they hold thread-local storage or per-CPU data there), so
nothing is annotated; set NT Types > Image mode to `user` or `kernel` to
annotate such code anyway.

The PE parser trusts no size or count in the file and caps its work. A data
directory beyond a cap (for example more than 65,536 exports, more than 65,536
imported functions in the import or delay-load descriptors, or a resource tree
with more than 16,384 entries or 1,048,576 characters of names) is not typed,
and the report says why; base relocations beyond 65,536 blocks are left out.

## Prior art

This extension is a modest helper that stands on the long, careful work of
others, and we are sincerely grateful to them:

- [phnt](https://github.com/winsiderss/phnt) by Winsider Seminars & Solutions
  (MIT) is the carefully maintained set of native API header files for the
  System Informer project. Most of the bundled ntdll prototypes, the type
  definitions they use and two flag enumerations are converted from its
  headers; its copyright and license notice is reproduced in
  `THIRD_PARTY_NOTICES.md`.
- The [Vergilius Project](https://www.vergiliusproject.com) renders the kernel
  structures of many Windows builds from Microsoft's public symbols and offers
  that C code under Creative Commons Zero (CC0). The layouts of the older
  builds (Windows 7 SP1 to 11 22H2) reproduce only member names, offsets,
  sizes and bit widths from its pages.
- Microsoft's public symbols, the Windows SDK headers and the Windows
  documentation are where these structures and values are defined; only the
  facts needed for interoperability are recorded here.
- [Binary Ninja](https://binary.ninja) (Vector 35) ships Windows types of its
  own. As checked with build 6.0.10905: the platform types of `windows-x86`
  and `windows-x86_64` define the PEB, TEB, loader-data, process-parameter,
  `KUSER_SHARED_DATA`, `NT_TIB` and `CONTEXT` structures, `PROCESSINFOCLASS`,
  `THREADINFOCLASS` and `IMAGE_*` structures, and those of
  `windows-kernel-x86_64` include `KPCR`; the bundled ntdll.dll type
  libraries hold prototypes for about 1,200 ntdll functions (1,195 in the
  x86_64 library, 1,182 in the x86 one), native API calls such as
  `NtQueryInformationProcess` and `NtAllocateVirtualMemory` among them; the
  `windows-x86` and `windows-x86_64` platforms type the FS (x86) or GS (x64)
  base register as a pointer to the `TEB`, so the decompiler shows accesses
  such as `gsbase->ProcessEnvironmentBlock->ProcessHeap`; and the PE view
  types the headers and data directories (import, export, TLS, load
  configuration and others) of the image it opens. This extension keeps an
  import that already has a function-pointer type, for example from a type
  library, unless `nt_types.overwritePrototypes` is set. It defines a Windows
  type name the prototypes use only when neither the view nor its platform
  has it, or when the platform's definition is smaller than the bundled one
  (the report lists each such case), and its `PEB`, `TEB`, ... aliases only
  when neither the view nor its platform has the name.

  What this extension adds next to Binary Ninja's own types: its structures
  under names that carry their bitness (`PEB32`, `PEB64`, `TEB32`, ...), in
  the Windows 11 24H2 layout checked member by member against data from the
  public symbols, with the PEB, TEB, loader, process-parameter, KPCR and
  `KUSER_SHARED_DATA` structures also in the layouts of five older builds
  (Windows 7 SP1, 8.1, 10 1507, 10 1809 and 11 22H2, chosen with
  `nt_types.windowsBuild`), and further structures such as
  `API_SET_NAMESPACE`, `LDR_DDAG_NODE` and `PS_ATTRIBUTE_LIST`; prototypes
  for about 1,500 ntdll exports and their `Zw*` aliases (on x64, 853 of the
  1,502 exports it has prototypes for are also named in Binary Ninja's
  ntdll.dll type library); a comment and a tag at each FS/GS access that
  names the TEB member, or the KPCR member in kernel-mode images, and types
  for the variables that receive the PEB and similar pointers (pointers to
  its own structures); `KUSER_SHARED_DATA` typed at its fixed address, with
  a zero-filled placeholder segment when the view has none there; and PE
  header types at any address, for example in a memory dump.
- [binjaextras](https://github.com/xorhex/binjaextras) by xorhex (MIT), listed
  in the Extension Manager, applies an API's prototype from Binary Ninja's
  type libraries to a function that is renamed to that API, and with its
  Apply Type action to a variable, global or structure member named after it.
- [rtypes](https://github.com/tinysec/rtypes) by tinysec (GPL-3.0) is a set
  of header files with undocumented Windows types, sorted by module and
  Windows build (among them `_PEB`, `_TEB` and
  `_RTL_USER_PROCESS_PARAMETERS`), that IDA Pro and Binary Ninja can parse.
- [IDA_PHNT_TYPES](https://github.com/Dump-GUY/IDA_PHNT_TYPES) by Dump-GUY
  (no license file in its repository) converts the phnt headers into IDA
  type libraries and IDC scripts, which bring phnt's native API types and,
  in the type libraries, its function definitions to IDA Pro.
- In this suite, [Windows Syscall Resolver](https://github.com/y637F9QQ2x/syscall-resolver)
  ("Resolve direct and indirect NT syscalls by build") finds direct,
  indirect and hooked system-call stubs and Hell's Gate-style SSN resolvers
  and names them with per-build SSN tables that it builds from the ntdll.dll
  and win32u.dll files you give it, and [API Typer](https://github.com/y637F9QQ2x/api-typer)
  ("Name and type runtime-resolved APIs automatically") names and types the
  API pointers that a binary resolves at run time with `GetProcAddress`-style
  calls, with prototypes from the platform's type libraries. In this
  extension, direct system-call stubs are commented and tagged with their
  service number (and the Windows 11 24H2 name when `nt_types.syscallTable`
  is `24h2`), and `GetProcAddress` and `LdrGetProcedureAddress` results are
  typed when the export name is a constant that has a bundled ntdll
  prototype.

No code from these projects is used; this implementation follows the public
Windows documentation, the Windows SDK headers and Microsoft's public symbols.
What it takes from the projects above is reference data, under their licenses:
the declarations converted from phnt's headers (MIT) and the layout facts from
the Vergilius Project (CC0). Nothing is taken from binjaextras, rtypes or
IDA_PHNT_TYPES. This extension is not affiliated with or endorsed by Winsider
Seminars & Solutions, the Vergilius Project, Microsoft or Vector 35, or by the
authors of binjaextras, rtypes or IDA_PHNT_TYPES.

## Development

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The tests need only the standard library and pytest; the coverage report
fails below 90 % line and branch coverage of `nt_types/core`. Binary Ninja is
replaced by a stub of its Python API (`tests/fake_binaryninja`). `tests_real/`
holds optional tests that run the bundled headers through the real Binary
Ninja type parser (`python -m pytest tests_real` with Binary Ninja's `python`
directory on `PYTHONPATH`); they are skipped without a headless-capable
license. The `nt_types/core` package is standard-library only and holds the C
header model, structure layouts, enumerations, prototypes, the x86/x64 FS/GS
decoder, the system-call stub detector and the PE parser. The data files in
`tests/data` record the symbol and export data the tests compare against;
`tests/data/PROVENANCE.md` describes where each one comes from.

| Variable | Effect |
|---|---|
| `BN_PYTHON_DIR` | Binary Ninja's `python` directory: `tests/test_api_conformance.py` compares the stub with its sources (the usual install locations are tried without it; the test is skipped when none is found). |
| `NT_TYPES_PERF` | Set to `1` to also assert the wall-clock bounds of the PE import caps in `tests/test_core_pe.py` (off by default: shared CI runners are too slow for fixed time limits). |

## License

The bundled prototypes and type definitions converted from phnt are used under
the MIT License of Winsider Seminars & Solutions, Inc., and the older-build
layouts follow the Vergilius Project's CC0 rendering of Microsoft's public
symbols; the notices are in `THIRD_PARTY_NOTICES.md`.

MIT, see [LICENSE](LICENSE).
