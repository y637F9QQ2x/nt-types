# Third-party notices

NT Native Types builds on the work of the projects below, and we are grateful
to their authors. No program code from these projects is used; what this
repository takes from them is reference data and one workflow template, under
the licenses quoted here.

## phnt

`nt_types/core/ntdll_api.py` contains ntdll function prototypes and the type
definitions they use (structures, unions, enumerations, typedefs and callback
types) converted from the phnt native API headers by Winsider Seminars &
Solutions, Inc. (https://github.com/winsiderss/phnt). Only names that the
Windows 11 24H2 ntdll.dll exports were kept, and every x86 argument size was
checked against that binary. The `THREAD_CREATE_FLAGS` and
`PROCESS_CREATE_FLAGS` enumerations in `nt_types/core/headers.py`, and the
values of the same flags in `tests/data/pdb_layouts_ext.json.gz`, come from the
same headers. phnt is distributed under this license:

```
MIT License

Copyright (c) 2022 Winsider Seminars & Solutions, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Vergilius Project

The layouts of Windows 7 SP1, 8.1, 10 1507, 10 1809 and 11 22H2 in
`nt_types/core/build_layouts.py`, and the member lists in
`tests/data/build_layouts.json.gz`, were taken from the Vergilius Project's
rendering of those builds' public kernel symbols
(https://www.vergiliusproject.com). Only layout facts are reproduced: member
names, offsets, sizes and bit widths. The Vergilius Project's Terms of Service
(https://www.vergiliusproject.com/terms, effective 16 December 2018) state:
"C/C++ code provided by the Service is licensed to you under Creative Commons
Zero License." The same rendering of Windows 11 24H2 is compared in the tests
with the symbol data described below.

## Microsoft public symbols, SDK headers and documentation

The structure layouts, enumeration values, export names and system-call
numbers follow Microsoft's public symbol files, the Windows SDK headers, the
Windows documentation and the Windows 11 24H2 system files they describe. Only
the facts needed for interoperability are recorded (names, offsets, sizes,
calling conventions and constant values); no Microsoft file, header text or
code is included. Microsoft and Windows are trademarks of the Microsoft group
of companies.

## Binary Ninja (Vector 35)

`.github/workflows/release.yml` is the release workflow template of
https://github.com/Vector35/sample_plugin, copied unmodified as its header
invites. That repository is distributed under this license (reproduced as it
appears there):

```
Copyright (c) <year> <copyright holders>

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

The test stand-in `tests/fake_binaryninja` is written independently. The
enumeration member names and values it defines match Binary Ninja's public
Python API (https://github.com/Vector35/binaryninja-api, MIT License,
Copyright (c) 2015-2026 Vector 35 Inc), as a stand-in for an interface has to.
