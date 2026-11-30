# Third-party notices

## phnt

`nt_types/core/ntdll_api.py` contains function prototypes, callback types and
enumeration values converted from the phnt native API headers
(https://github.com/winsiderss/phnt). Only names that Windows 11 24H2 ntdll.dll
exports were kept, and every x86 argument size was checked against that binary.
Some flag values in `nt_types/core/headers.py` (`THREAD_CREATE_FLAGS_*`,
`PROCESS_CREATE_FLAGS_*`) come from the same headers.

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

## Microsoft symbol and SDK data

Structure layouts and enumeration values were checked against Microsoft public
symbol files and the Windows SDK headers; only offsets, sizes, member names and
constant values are reproduced, as needed for interoperability.

The layouts of Windows 7 SP1, 8.1, 10 1507, 10 1809 and 11 22H2 in
`nt_types/core/build_layouts.py` (and the member lists in
`tests/data/build_layouts.json`) were taken from the Vergilius Project's
rendering of those builds' public kernel symbols
(https://www.vergiliusproject.com); again only offsets, sizes and member names
are reproduced. The same rendering of Windows 11 24H2 is checked against the
symbol data the rest of the suite uses.
