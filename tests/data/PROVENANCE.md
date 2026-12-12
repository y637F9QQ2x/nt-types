# Test data provenance

The files here are reference data the tests compare the bundled types and
prototypes against. They hold facts about Windows, recorded for
interoperability: type, member, enumerator and export names, offsets, sizes,
bit positions and widths, constant values and calling conventions. None of
them contains a Microsoft file, header text, machine code or any program code
from another project. Each file records its own sources in its `_comment` and
`sources` fields. The `.json.gz` files are gzip copies (level 9, no timestamp)
of LF-terminated UTF-8 JSON; they were compressed to stay under the 64 KiB
limit that `tests/test_manifest.py` checks. The one-off scripts that extracted
the data are not part of this repository.

## `pdb_layouts.json`

Structure layouts (member name, offset, size, and bit position and width for
bit fields) read from the type information of two Microsoft public symbol
files: `ntkrnlmp.pdb` of ntoskrnl.exe 10.0.26100.9818 (Windows 11 24H2, x64)
and `AppXDeploymentClient.pdb` (Windows 11 24H2, x64; the `winnt.h` PE types
and the SDK's legacy `LDR_DATA_TABLE_ENTRY32/64`). Used by
`test_core_pdb_layouts.py` and `test_core_builds.py`.

## `pdb_layouts_ext.json.gz`

Structure layouts and enumerations listed with the debugger command
`dt -v -r1` (Debugging Tools for Windows) from the public symbol files
`ntkrnlmp.pdb`, `wntdll.pdb` and the x64 and x86 `AppXDeploymentClient.pdb`
of Windows 11 24H2 10.0.26100.9818, plus the values of PE and flag
enumerations from the Windows SDK 10.0.26100 headers (`winnt.h`,
`wintrust.h`, `wdm.h`, `ntdef.h`) and of `THREAD_CREATE_FLAGS` and
`PROCESS_CREATE_FLAGS` from phnt's `ntpsapi.h` (MIT License, Copyright (c)
2022 Winsider Seminars & Solutions, Inc.; the full notice is in
`THIRD_PARTY_NOTICES.md`). Used by `test_core_pdb_layouts_ext.py`.

## `ntdll_exports.json.gz`

The export names of the x64 (`System32`) and x86 (`SysWOW64`) ntdll.dll of
Windows 11 24H2 10.0.26100.9818, and for each x86 export the calling
convention and argument size of its decorated public symbol in `wntdll.pdb`
and the immediate of the `ret N` instructions reachable from the export
(measured with a disassembler). Used by `test_core_ntdll_exports.py` and
`test_core_extras.py`.

## `build_layouts.json.gz`

Member lists (name, offset, size, bit width) of the PEB, TEB, loader,
process-parameter, KPCR/KPRCB and shared-data structures of Windows 7 SP1,
8.1, 10 1507, 10 1809 and 11 22H2, and of Windows 11 24H2 as a reference, as
the Vergilius Project renders the public kernel symbols of those builds
(https://www.vergiliusproject.com; its Terms of Service license the C/C++ code
it provides under Creative Commons Zero). Used by `test_core_builds.py`.
