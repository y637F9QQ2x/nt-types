"""The kernel, CPU-context, synchronization, security and PE-directory structures and the enumerations
against Microsoft's public symbols and the Windows SDK (tests/data/pdb_layouts_ext.json.gz).

The fixture was dumped with ``dt -v -r1`` from ntkrnlmp.pdb (x64 kernel), wntdll.pdb (x86 ntdll, which
also carries the x86 KPCR/KPRCB) and the x64 and x86 AppXDeploymentClient.pdb (which compiles the native
API headers), all from Windows 11 24H2 10.0.26100.9818; the PE and flag enumerations come from the
Windows SDK 10.0.26100 headers and phnt.
"""

import gzip
import json
from pathlib import Path

import pytest

from nt_types.core import headers as H
from nt_types.core.cparser import parse_declarations
from nt_types.core.layout import TypeTable

FIXTURE = json.loads(gzip.decompress((Path(__file__).parent / "data" / "pdb_layouts_ext.json.gz").read_bytes())
                     .decode("utf-8"))
TABLE = TypeTable.from_text(H.bundle(H.DEFINITIONS))
STRUCTURES = sorted(FIXTURE["structures"])


def bitness(name):
    return H.implied_bitness(name) or 64


def test_fixture_provenance():
    assert {"ntkrnlmp", "wntdll", "appx64", "appx32", "sdk", "phnt"} == set(FIXTURE["sources"])
    for key in ("ntkrnlmp", "wntdll", "appx64", "appx32"):
        assert "10.0.26100.9818" in FIXTURE["sources"][key]["image"]
    assert {e["source"] for e in FIXTURE["structures"].values()} == {"ntkrnlmp", "wntdll", "appx64", "appx32"}
    assert len(STRUCTURES) >= 90 and len(FIXTURE["enumerations"]) >= 70


@pytest.mark.parametrize("name", STRUCTURES)
def test_layout_matches_public_symbols(name):
    reference = FIXTURE["structures"][name]
    layout = TABLE.layout(name, bitness(name))
    assert layout.size == reference["size"], name
    assert layout.kind == reference["kind"]
    for row in reference["members"]:
        path, offset, size = row[:3]
        found = TABLE.resolve(name, path, bitness(name))
        assert found is not None, f"{name} lacks {path}"
        if len(row) == 5:  # a bitfield: position and width inside its storage unit
            member = found.member
            assert (found.offset, member.bit_offset, member.bit_width) == (offset, row[3], row[4]), f"{name}.{path}"
        else:
            assert (found.offset, found.size) == (offset, size), f"{name}.{path}"


@pytest.mark.parametrize("name", STRUCTURES)
def test_nothing_invented(name):
    """Every visible top-level member of a bundled structure exists in the symbols."""
    reference = FIXTURE["structures"][name]
    names = {row[0].split(".", 1)[0] for row in reference["members"]}
    limit = reference.get("members_below")
    layout = TABLE.layout(name, bitness(name))
    for member in layout.members:
        if member.padding or (limit is not None and member.offset >= limit):
            continue
        assert member.name in names, f"{name}.{member.name} is not in the symbols"


def test_partial_processor_blocks_keep_the_full_size():
    for name in ("KPRCB32", "KPRCB64"):
        reference = FIXTURE["structures"][name]
        layout = TABLE.layout(name, bitness(name))
        visible = [m for m in layout.members if not m.padding]
        assert max(m.offset for m in visible) < reference["members_below"] <= layout.size == reference["size"]
    # the documented accessors: KeGetCurrentThread reads gs:[188h] (wdm.h) and fs:[124h] on x86
    assert TABLE.resolve("KPCR64", "Prcb.CurrentThread", 64).offset == 0x188
    assert TABLE.resolve("KPCR32", "PrcbData.CurrentThread", 32).offset == 0x124
    assert TABLE.resolve("KPCR64", "CurrentPrcb", 64).offset == 0x20
    assert TABLE.resolve("KPCR32", "Prcb", 32).offset == 0x20 and TABLE.resolve("KPCR32", "Number", 32).offset == 0x51


@pytest.mark.parametrize("name", sorted(FIXTURE["enumerations"]))
def test_enumerations_match_their_source(name):
    decl = TABLE.enum(name)
    assert decl is not None, name
    assert [list(m) for m in decl.members] == FIXTURE["enumerations"][name]["values"]


def test_key_information_class_values():
    """The anti-debug and loader idioms users look for, spelled out."""
    process = TABLE.enum("PROCESSINFOCLASS")
    assert process.value("ProcessBasicInformation") == 0 and process.value("ProcessDebugPort") == 7
    assert process.value("ProcessDebugObjectHandle") == 30 and process.value("ProcessDebugFlags") == 31
    assert TABLE.enum("THREADINFOCLASS").value("ThreadHideFromDebugger") == 0x11
    assert TABLE.enum("SYSTEM_INFORMATION_CLASS").value("SystemKernelDebuggerInformation") == 0x23
    assert TABLE.enum("IMAGE_FILE_MACHINE").value("IMAGE_FILE_MACHINE_AMD64") == 0x8664
    assert TABLE.enum("PAGE_PROTECTION").value("PAGE_EXECUTE_READWRITE") == 0x40
    assert TABLE.enum("MEM_ALLOCATION_TYPE").value("MEM_COMMIT") == 0x1000
    assert TABLE.enum("LDR_DDAG_STATE").value("LdrModulesMerged") == -5


def test_enum_bases_and_sizes():
    for name in H.enum_names():
        decl = TABLE.enum(name)
        assert decl.base in ("int32_t", "uint32_t", "uint16_t"), name
    machine = TABLE.layout("IMAGE_FILE_HEADER", 64).member("Machine")
    assert machine.size == 2 and machine.type_text == "enum IMAGE_FILE_MACHINE"
    assert TABLE.layout("IMAGE_SECTION_HEADER", 64).member("Characteristics").size == 4
    assert TABLE.layout("LDR_DATA_TABLE_ENTRY64", 64).member("LoadReason").type_text == "enum LDR_DLL_LOAD_REASON"


@pytest.mark.parametrize("bits", [32, 64])
def test_peb_teb_members_point_at_real_structures(bits):
    peb = TABLE.layout(f"PEB{bits}", bits)
    teb = TABLE.layout(f"TEB{bits}", bits)
    tib = TABLE.layout(f"NT_TIB{bits}", bits)
    entry = TABLE.layout(f"LDR_DATA_TABLE_ENTRY{bits}", bits)
    ptr = f"* __ptr{bits}"
    assert peb.member("FastPebLock").type_text == f"struct RTL_CRITICAL_SECTION{bits}{ptr}"
    assert peb.member("LoaderLock").type_text == f"struct RTL_CRITICAL_SECTION{bits}{ptr}"
    assert peb.member("ApiSetMap").type_text == f"struct API_SET_NAMESPACE{ptr}"
    assert peb.member("TlsBitmap").type_text == f"struct RTL_BITMAP{bits}{ptr}"
    assert peb.member("TlsExpansionBitmap").type_text == f"struct RTL_BITMAP{bits}{ptr}"
    assert peb.member("KernelCallbackTable").type_text == f"void{ptr}{ptr}"
    assert teb.member("ActiveFrame").type_text == f"struct TEB_ACTIVE_FRAME{bits}{ptr}"
    assert teb.member("ThreadLocalStoragePointer").type_text == f"void{ptr}{ptr}"
    assert tib.member("ExceptionList").type_text == f"struct EXCEPTION_REGISTRATION_RECORD{bits}{ptr}"
    assert entry.member("DdagNode").type_text == f"struct LDR_DDAG_NODE{bits}{ptr}"
    assert entry.member("EntryPointActivationContext").type_text == f"struct _ACTIVATION_CONTEXT{ptr}"


def test_structures_without_public_symbols():
    """winnt.h / phnt layouts that no public symbol file carries."""
    cor = TABLE.layout("IMAGE_COR20_HEADER", 64)
    assert cor.size == 0x48 and cor.member("Flags").offset == 0x10 and cor.member("ManagedNativeHeader").offset == 0x40
    cv = TABLE.layout("CV_INFO_PDB70", 64)
    assert (cv.member("Signature").offset, cv.member("Age").offset, cv.member("PdbFileName").offset) == (4, 0x14, 0x18)
    assert TABLE.layout("API_SET_NAMESPACE", 64).size == 0x1C
    assert TABLE.layout("API_SET_NAMESPACE_ENTRY", 64).size == 0x18
    assert TABLE.layout("API_SET_VALUE_ENTRY", 64).size == 0x14
    assert TABLE.layout("API_SET_HASH_ENTRY", 64).size == 8
    reloc = TABLE.layout("IMAGE_BASE_RELOCATION_ENTRY", 64)
    assert reloc.size == 2 and (reloc.member("Type").bit_offset, reloc.member("Type").bit_width) == (12, 4)


def test_opaque_types_are_declared_but_never_defined():
    assert H.DEFINITIONS["_KTHREAD"].opaque and H.DEFINITIONS["_ACTIVATION_CONTEXT"].opaque
    text = H.bundle(["KPRCB64"])
    assert "struct _KTHREAD;" in text and "struct _KTHREAD\n{" not in text
    assert H.definable(H.closure(["KPRCB64"])) == tuple(n for n in H.closure(["KPRCB64"]) if n != "_KTHREAD")
    assert "_KTHREAD" not in H.layout_names() and "PROCESSINFOCLASS" not in H.layout_names()
    with pytest.raises(Exception):
        TABLE.layout("_KTHREAD", 64)


def test_enumerations_come_before_their_users_in_every_bundle():
    text = H.bundle(["IMAGE_NT_HEADERS64"])
    assert text.index("enum IMAGE_FILE_MACHINE :") < text.index("struct IMAGE_FILE_HEADER\n{")
    assert "enum IMAGE_FILE_MACHINE;" not in text  # no forward declaration for enumerations
    parse_declarations(text)


def test_helpers():
    assert H.implied_bitness("PEB32") == 32 and H.implied_bitness("TEB64") == 64 and H.implied_bitness("SID") is None
    assert "PROCESSINFOCLASS" in H.enum_names() and "PEB64" not in H.enum_names()
    aliases = H.alias_declarations(64)
    assert ("PEB", "PEB64", "typedef struct PEB64 PEB;") in aliases
    assert ("PTEB", "TEB64", "typedef struct TEB64* PTEB;") in aliases
    assert not any(alias == "PPEB" for alias, _t, _x in H.alias_declarations(32, skip=["PPEB"]))
    with pytest.raises(ValueError):
        H.alias_declarations(16)
    text = "\n".join(t for _a, _t, t in H.alias_declarations(32))
    table = TypeTable.from_text(H.bundle([t for _a, t, _x in H.alias_declarations(32)]) + text)
    assert table.layout("PEB", 32).size == table.layout("PEB32", 32).size
