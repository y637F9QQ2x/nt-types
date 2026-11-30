"""Every member offset, size and bitfield position against Microsoft's public symbols (tests/data/pdb_layouts.json).

The fixture was dumped from the type streams of ntkrnlmp.pdb (ntoskrnl.exe
10.0.26100.9818, Windows 11 24H2) and AppXDeploymentClient.pdb (winnt.h PE
types and the SDK's legacy LDR_DATA_TABLE_ENTRY32/64).  The WoW64 ``_PEB32``
and ``_TEB32`` give the 32-bit layouts; for the newer 32-bit loader structures
there is no public 32-bit symbol, so those are checked against the legacy
SDK prefix and the known offsets in ``verifier.KNOWN_OFFSETS``.
"""

import json
from pathlib import Path

import pytest

from nt_types.core import headers as H
from nt_types.core.layout import TypeTable

FIXTURE = json.loads((Path(__file__).parent / "data" / "pdb_layouts.json").read_text(encoding="utf-8"))
TABLE = TypeTable.from_text(H.bundle(H.DEFINITIONS))

#: bundled type -> symbol type with the same complete member list
COMPLETE = {
    "PEB64": "_PEB", "PEB32": "_PEB32", "TEB64": "_TEB", "TEB32": "_TEB32",
    "PEB_LDR_DATA64": "_PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY64": "_LDR_DATA_TABLE_ENTRY",
    "RTL_USER_PROCESS_PARAMETERS64": "_RTL_USER_PROCESS_PARAMETERS", "CURDIR64": "_CURDIR",
    "RTL_DRIVE_LETTER_CURDIR64": "_RTL_DRIVE_LETTER_CURDIR", "KUSER_SHARED_DATA": "_KUSER_SHARED_DATA",
    "NT_TIB64": "_NT_TIB64", "NT_TIB32": "_NT_TIB32", "CLIENT_ID64": "_CLIENT_ID64", "CLIENT_ID32": "_CLIENT_ID32",
    "GDI_TEB_BATCH64": "_GDI_TEB_BATCH64", "GDI_TEB_BATCH32": "_GDI_TEB_BATCH32",
    "ACTIVATION_CONTEXT_STACK64": "_ACTIVATION_CONTEXT_STACK64",
    "ACTIVATION_CONTEXT_STACK32": "_ACTIVATION_CONTEXT_STACK32",
    "STRING64": "_STRING64", "STRING32": "_STRING32", "UNICODE_STRING64": "_UNICODE_STRING",
    "UNICODE_STRING32": "_STRING32", "LIST_ENTRY64": "LIST_ENTRY64", "LIST_ENTRY32": "LIST_ENTRY32",
    "KSYSTEM_TIME": "_KSYSTEM_TIME", "XSTATE_CONFIGURATION": "_XSTATE_CONFIGURATION",
    "XSTATE_FEATURE": "_XSTATE_FEATURE", "PROCESSOR_NUMBER": "_PROCESSOR_NUMBER",
    "GROUP_AFFINITY64": "_GROUP_AFFINITY", "GROUP_AFFINITY32": "_GROUP_AFFINITY32",
    "RTL_BALANCED_NODE64": "_RTL_BALANCED_NODE", "IMAGE_DOS_HEADER": "_IMAGE_DOS_HEADER",
    "IMAGE_FILE_HEADER": "_IMAGE_FILE_HEADER", "IMAGE_NT_HEADERS64": "_IMAGE_NT_HEADERS64",
    "IMAGE_OPTIONAL_HEADER64": "_IMAGE_OPTIONAL_HEADER64", "IMAGE_SECTION_HEADER": "_IMAGE_SECTION_HEADER",
    "IMAGE_DATA_DIRECTORY": "_IMAGE_DATA_DIRECTORY", "LARGE_INTEGER": "_LARGE_INTEGER",
    "ULARGE_INTEGER": "_ULARGE_INTEGER", "GUID": "_GUID", "IMAGE_EXPORT_DIRECTORY": "_IMAGE_EXPORT_DIRECTORY",
    "IMAGE_IMPORT_DESCRIPTOR": "_IMAGE_IMPORT_DESCRIPTOR", "IMAGE_NT_HEADERS32": "_IMAGE_NT_HEADERS",
    "IMAGE_OPTIONAL_HEADER32": "_IMAGE_OPTIONAL_HEADER",
}


def bitness(name):
    return 32 if name.endswith("32") else 64


def test_fixture_provenance():
    assert set(FIXTURE["sources"]) == {"ntkrnlmp", "appxdeploymentclient"}
    assert "10.0.26100.9818" in FIXTURE["sources"]["ntkrnlmp"]["image"]
    assert {entry["source"] for entry in FIXTURE["structures"].values()} == set(FIXTURE["sources"])
    assert set(COMPLETE.values()) <= set(FIXTURE["structures"])


@pytest.mark.parametrize("mine, theirs", sorted(COMPLETE.items()))
def test_layout_matches_public_symbols(mine, theirs):
    reference = FIXTURE["structures"][theirs]
    layout = TABLE.layout(mine, bitness(mine))
    assert layout.size == reference["size"]
    assert layout.kind == reference["kind"]
    members = {m.name: m for m in layout.members if not m.padding}
    for row in reference["members"]:
        name, offset, size = row[:3]
        member = members.get(name)
        assert member is not None, f"{mine} lacks {name}"
        assert (member.offset, member.size) == (offset, size), f"{mine}.{name}"
        if len(row) == 5:
            assert (member.bit_offset, member.bit_width) == (row[3], row[4]), f"{mine}.{name} bits"
        else:
            assert member.bit_width is None, f"{mine}.{name} is not a bitfield in the symbols"
    # nothing invented: every member (except spelled-out padding) exists in the symbols
    assert set(members) == {row[0] for row in reference["members"]}


def test_legacy_sdk_loader_entry_prefix():
    """The SDK's legacy LDR_DATA_TABLE_ENTRY32 shares its 0x48 bytes with the current 32-bit layout."""
    legacy = {row[0]: row for row in FIXTURE["structures"]["_LDR_DATA_TABLE_ENTRY32"]["members"]}
    layout = TABLE.layout("LDR_DATA_TABLE_ENTRY32", 32)
    renamed = {"LoadCount": "ObsoleteLoadCount"}
    for name in ("InLoadOrderLinks", "InMemoryOrderLinks", "InInitializationOrderLinks", "DllBase", "EntryPoint",
                 "SizeOfImage", "FullDllName", "BaseDllName", "Flags", "LoadCount", "TlsIndex", "HashLinks",
                 "TimeDateStamp"):
        _name, offset, size = legacy[name][:3]
        member = layout.member(renamed.get(name, name))
        assert (member.offset, member.size) == (offset, size), name


def test_32_bit_loader_structures_mirror_the_64_bit_member_lists():
    """No public 32-bit symbols exist for these; they must at least have the same members in the same order."""
    for base in ("PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY", "RTL_USER_PROCESS_PARAMETERS", "CURDIR",
                 "RTL_DRIVE_LETTER_CURDIR", "RTL_BALANCED_NODE"):
        names32 = [m.name for m in TABLE.layout(f"{base}32", 32).members if not m.padding]
        names64 = [m.name for m in TABLE.layout(f"{base}64", 64).members if not m.padding]
        assert names32 == names64, base
