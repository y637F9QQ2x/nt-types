"""Every bundled prototype against the export tables of Windows 11 24H2 ntdll.dll (tests/data/ntdll_exports.json.gz).

The fixture holds the export names of the x64 and the x86 (SysWOW64) ntdll.dll and,
for each x86 export, the calling convention and argument size its decorated public
symbol in wntdll.pdb records plus the ``ret N`` immediate measured by disassembly.
A wrong ``__stdcall`` argument count would corrupt stack-pointer analysis in
every caller, so every measurable prototype is checked here.
"""

import gzip
import json
from pathlib import Path

import pytest

from nt_types.core import ntdll_api as API
from nt_types.core import prototypes as P

FIXTURE = json.loads(gzip.decompress((Path(__file__).parent / "data" / "ntdll_exports.json.gz").read_bytes())
                     .decode("utf-8"))
X64 = frozenset(FIXTURE["x64"])
X86 = FIXTURE["x86"]
NAMES = sorted(P.PROTOTYPES)


def test_fixture_provenance():
    assert "10.0.26100.9818" in FIXTURE["sources"]["x64"] and "wntdll.pdb" in FIXTURE["sources"]["x86"]
    assert len(X64) > 2400 and len(X86) > 2400
    assert X86["NtClose"] == ["stdcall", 4, 4]


@pytest.mark.parametrize("name", NAMES + sorted(P.ALIAS_MAP))
def test_every_name_is_an_ntdll_export(name):
    assert name in X64 or name in X86, name


def test_arch_only_matches_the_two_export_tables():
    for name in NAMES:
        expected = 64 if name in X64 and name not in X86 else 32 if name in X86 and name not in X64 else None
        assert P.ARCH_ONLY.get(name) == expected, name
    assert P.ARCH_ONLY["RtlVirtualUnwind"] == 64 and P.ARCH_ONLY["RtlLookupFunctionEntry"] == 64


@pytest.mark.parametrize("name", [n for n in NAMES if n in X86])
def test_x86_calling_convention_and_argument_size(name):
    kind, decorated_bytes, ret = X86[name]
    convention = P.convention(name, 32)
    if kind == "stdcall":
        assert convention == "__stdcall", name
        assert P.argument_bytes(name) == decorated_bytes == P.stack_bytes(name), name
        if ret is not None:
            assert P.expected_return_pop(name) == ret, name
    elif kind == "fastcall":
        assert convention == "__fastcall" and P.argument_bytes(name) == decorated_bytes, name
        if ret is not None:
            assert P.stack_bytes(name) == ret, name
    elif kind == "cdecl":
        assert convention == "__cdecl", name
        assert name in P.CDECL or P.parse(name).variadic, name
    elif ret is not None:  # no decorated symbol at the export: the measured ret N decides
        assert P.expected_return_pop(name) == ret, name


def test_cdecl_set_is_measured():
    """Every non-variadic __cdecl prototype returns with a plain ret in the 32-bit ntdll."""
    for name in P.CDECL:
        if name not in X86:
            continue
        kind, _bytes, ret = X86[name]
        assert kind == "cdecl" or (kind is None and ret == 0), name
        assert not P.parse(name).variadic
    for name, (kind, _bytes, _ret) in X86.items():
        if kind == "cdecl" and name in P.PROTOTYPES:
            assert name in P.CDECL or P.parse(name).variadic, name


def test_fastcall_set_is_measured():
    assert P.FASTCALL == {n for n in P.PROTOTYPES if n in X86 and X86[n][0] == "fastcall"}
    assert P.convention("RtlUlongByteSwap", 32) == "__fastcall" and P.stack_bytes("RtlUlongByteSwap") == 0


def test_most_prototypes_are_verified():
    verified = [n for n in NAMES if n in X86 and (X86[n][0] is not None or X86[n][2] is not None)]
    assert len(verified) >= 1300


def test_rejected_phnt_prototypes_are_real_exports_left_out():
    assert API.REJECTED and not API.REJECTED & set(P.PROTOTYPES)
    assert all(name in X64 or name in X86 for name in API.REJECTED)


@pytest.mark.parametrize("name", ["RtlUserThreadStart", "KiUserApcDispatcher", "KiUserCallbackDispatcher",
                                  "RtlExitUserThread"])
def test_noreturn_functions_have_no_reachable_ret_in_the_32_bit_ntdll(name):
    assert X86[name][2] is None and P.is_noreturn(name, 32) and P.is_noreturn(name, 64)


def test_zw_aliases_exist_exactly_where_ntdll_exports_them():
    for name in NAMES:
        if name.startswith("Nt"):
            twin = "Zw" + name[2:]
            assert (twin in P.ALIAS_MAP) == (twin in X64 or twin in X86), name
