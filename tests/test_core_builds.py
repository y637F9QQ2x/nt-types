"""Layouts of older Windows builds (nt_types.core.builds) against the symbol data in tests/data/build_layouts.json.gz.

The fixture holds the member lists of the PEB, TEB, loader, process-parameter,
KPCR/KPRCB and shared-data structures (and every structure they embed) of
Windows 7 SP1, 8.1, 10 1507, 10 1809 and 11 22H2 as the Vergilius Project
renders the public symbols of those builds.  ``reference_24h2`` is the same
rendering of Windows 11 24H2: it is compared with the symbol dump of
tests/data/pdb_layouts.json, which shows that the rendering reproduces the
symbols.
"""

import gzip
import json
import re
from pathlib import Path

import pytest

from nt_types.core import builds as B
from nt_types.core import headers as H
from nt_types.core.cparser import Aggregate, dependencies, parse_declarations, render_declarations
from nt_types.core.detector import SegmentFields
from nt_types.core.layout import TypeTable

DATA = Path(__file__).parent / "data"
FIXTURE = json.loads(gzip.decompress((DATA / "build_layouts.json.gz").read_bytes()).decode("utf-8"))
PDB = json.loads((DATA / "pdb_layouts.json").read_text(encoding="utf-8"))["structures"]
OLDER = [b.key for b in B.BUILDS if b.key != B.DEFAULT_BUILD]
TABLES = {build: TypeTable.from_text(H.bundle(H.DEFINITIONS, build)) for build in B.BUILD_KEYS}
CASES = [(build, name) for build in OLDER for name in FIXTURE["builds"][build]["structures"]]
OVERRIDDEN = [(build, name) for build in OLDER for name in B.overrides(build)]
#: 32-bit structures of Windows 11 22H2 that no 32-bit symbol describes (there is no 32-bit Windows 11 kernel)
DERIVED = {("22h2", "PEB_LDR_DATA32"), ("22h2", "LDR_DATA_TABLE_ENTRY32"), ("22h2", "RTL_USER_PROCESS_PARAMETERS32")}
#: members 24H2 gained in a later update than the rendered 10.0.26100.1742 (the PDB dump is of 10.0.26100.9818)
SERVICING = {"_PEB": {"Win32ClientProcInfo"}, "_PEB32": {"Win32ClientProcInfo"},
             "_RTL_USER_PROCESS_PARAMETERS": {"AttributeList"}}


def bits_of(name):
    return 32 if name.endswith("32") else 64


def comparable(rows, below=None):
    """(name, offset, size, bit width) per member; the fixture has no bit positions."""
    return sorted((r[0], r[1], r[2], r[4] if len(r) == 5 else None) for r in rows if below is None or r[1] < below)


def layout_rows(build, name, below=None):
    layout = TABLES[build].layout(name, bits_of(name) if H.implied_bitness(name) else 64)
    rows = [(m.name, m.offset, m.size, m.bit_width) for m in layout.members
            if not m.padding and (below is None or m.offset < below)]
    return layout, sorted(rows)


# --------------------------------------------------------------------------- the data source


def test_fixture_provenance():
    assert set(FIXTURE["builds"]) == set(OLDER)
    for build in OLDER:
        info = B.build(build)
        sources = FIXTURE["builds"][build]["sources"]
        assert all(info.version in text and "vergiliusproject.com/kernels/" in text for text in sources.values())
        assert ("x86" in sources) == (build != "22h2")  # Windows 11 has no 32-bit kernel
    assert "10.0.26100" in FIXTURE["reference_24h2"]["source"]


@pytest.mark.parametrize("symbol", sorted(FIXTURE["reference_24h2"]["structures"]))
def test_the_rendering_reproduces_the_24h2_symbols(symbol):
    rendered = FIXTURE["reference_24h2"]["structures"][symbol]
    dumped = PDB[symbol]
    later = SERVICING.get(symbol, set())
    expected = [r for r in dumped["members"] if r[0] not in later]
    assert comparable(rendered["members"]) == comparable(expected)
    assert rendered["kind"] == dumped["kind"]
    if later:
        last = max(r[1] + r[2] for r in rendered["members"])
        assert rendered["size"] < dumped["size"] and rendered["size"] >= last
    else:
        assert rendered["size"] == dumped["size"]


# --------------------------------------------------------------------------- layouts per build


@pytest.mark.parametrize("build, name", CASES)
def test_layout_matches_the_symbols_of_the_build(build, name):
    entry = FIXTURE["builds"][build]["structures"][name]
    below = entry.get("members_below")
    layout, rows = layout_rows(build, name, below)
    assert layout.size == entry["size"]
    assert layout.kind == entry["kind"]
    assert rows == comparable(entry["members"], below), f"{build} {name}"


@pytest.mark.parametrize("build, name", OVERRIDDEN)
def test_every_override_is_checked_and_needed(build, name):
    structures = FIXTURE["builds"][build]["structures"]
    assert name in structures or (build, name) in DERIVED
    # an override exists only when the 24H2 definition does not give the build's layout
    bits = bits_of(name) if H.implied_bitness(name) else 64
    own = TABLES[build].layout(name, bits)
    bundled = TABLES[B.DEFAULT_BUILD].layout(name, bits)
    assert [(m.name, m.offset, m.size, m.bit_offset, m.bit_width) for m in own.members] != \
        [(m.name, m.offset, m.size, m.bit_offset, m.bit_width) for m in bundled.members] or own.size != bundled.size


@pytest.mark.parametrize("build", OLDER)
def test_structures_that_embed_an_override_are_checked_too(build):
    changed = set(B.overrides(build))
    table = H.definitions(build)
    checked = set(FIXTURE["builds"][build]["structures"]) | {n for b, n in DERIVED if b == build}
    for name, definition in table.items():
        if set(definition.needs) & changed:
            assert name in checked, f"{build}: {name} embeds {set(definition.needs) & changed} but is not checked"


@pytest.mark.parametrize("build", B.BUILD_KEYS)
def test_32_bit_loader_structures_follow_the_64_bit_member_lists(build):
    """True wherever x86 symbols exist (the fixture checks those), so it also derives the 22H2 ones."""
    table = TABLES[build]
    for base in ("PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY", "RTL_USER_PROCESS_PARAMETERS"):
        names32 = [(m.name, m.bit_width) for m in table.layout(f"{base}32", 32).members if not m.padding]
        names64 = [(m.name, m.bit_width) for m in table.layout(f"{base}64", 64).members if not m.padding]
        assert names32 == names64, (build, base)


@pytest.mark.parametrize("build, name", OVERRIDDEN)
def test_overrides_are_well_formed(build, name):
    override = B.overrides(build)[name]
    decls = parse_declarations(H.forward_declarations(H.closure([name], build), build) + "\n" + override.text)
    own = decls[-1]
    assert isinstance(own, Aggregate) and own.name == name and own.kind == override.kind
    deps = dependencies(own)
    assert deps.by_value == set(override.needs) and deps.by_pointer == set(override.refs)
    bits = bits_of(name) if H.implied_bitness(name) else 64
    msvc = TABLES[build].layout(name, bits)
    sysv = TABLES[build].layout(name, bits, max_align=4)
    assert msvc.holes == () and msvc.size == sysv.size
    assert [(m.name, m.offset) for m in msvc.members] == [(m.name, m.offset) for m in sysv.members]
    # pointers carry the structure's width, and every offset comment is right
    widths = set(re.findall(r"__ptr(32|64)", override.text))
    assert not re.findall(r"\*(?!\s*__ptr)", override.text)
    assert widths <= ({"32"} if name.endswith("32") else {"64"} if name.endswith("64") else set())
    for line in override.text.splitlines():
        match = re.search(r"^\s*(?!__padding)(?P<decl>[^/]*?);\s*//\s*(?P<offset>0x[0-9a-fA-F]+)\s*$", line)
        if match:
            member = re.findall(r"[A-Za-z_]\w*", re.sub(r"\[[^\]]*\]|__offset\([^)]*\)", "", match.group("decl")))[-1]
            assert msvc.member(member).offset == int(match.group("offset"), 16), (build, name, member)


@pytest.mark.parametrize("build", OLDER)
@pytest.mark.parametrize("style", ["compat", "portable"])
def test_fallback_renderings_keep_the_build_layouts(build, style):
    """The syntax fallbacks of the type import must lay out the older builds' structures the same way."""
    for name in B.overrides(build):
        bits = bits_of(name) if H.implied_bitness(name) else 64
        text = H.bundle([name], build)
        rendered = render_declarations(parse_declarations(text), style=style, bitness=bits)
        original, fallback = TypeTable.from_text(text).layout(name, bits), TypeTable.from_text(rendered).layout(name, bits)
        assert fallback.size == original.size, (build, name)
        visible = {(m.name, m.offset, m.size) for m in original.members if not m.padding}
        assert {(m.name, m.offset, m.size) for m in fallback.members} >= visible, (build, name)


def test_known_landmarks():
    """Offsets every Windows internals reference gives for these builds."""
    def offset(build, name, path):
        return TABLES[build].resolve(name, path, bits_of(name)).offset
    assert TABLES["7sp1"].layout("PEB64", 64).size == 0x380
    assert TABLES["7sp1"].layout("TEB64", 64).size == 0x1818
    assert TABLES["7sp1"].layout("LDR_DATA_TABLE_ENTRY64", 64).size == 0xE0
    assert offset("7sp1", "PEB64", "FlsCallback") == 0x320
    assert offset("7sp1", "LDR_DATA_TABLE_ENTRY64", "LoadCount") == 0x6C
    assert offset("8.1", "LDR_DATA_TABLE_ENTRY64", "DdagNode") == 0x98
    assert offset("1809", "TEB64", "SameTebFlags") == 0x17EE
    assert offset("1809", "PEB64", "TelemetryCoverageHeader") == 0x7A0
    assert TABLES["22h2"].layout("PEB64", 64).size == 0x7D0  # Win32ClientProcInfo came with 24H2
    assert TABLES["24h2"].layout("PEB64", 64).size == 0x7D8
    for build in B.BUILD_KEYS:  # the pointers every FS/GS decoder relies on never moved
        assert offset(build, "TEB64", "ProcessEnvironmentBlock") == 0x60
        assert offset(build, "TEB32", "ProcessEnvironmentBlock") == 0x30
        assert offset(build, "KPCR64", "Prcb.CurrentThread") == 0x188
        assert offset(build, "PEB64", "Ldr") == 0x18


# --------------------------------------------------------------------------- API


def test_build_api():
    assert B.BUILD_KEYS[-1] == B.DEFAULT_BUILD == "24h2"
    assert B.build("7sp1").label == "Windows 7 SP1" and B.build("1809").version.startswith("10.0.17763")
    for bad in ("xp", "", None, "24H2"):
        with pytest.raises(ValueError):
            B.build(bad)
    with pytest.raises(ValueError):
        B.overrides("vista")
    assert dict(B.overrides("24h2")) == {}
    assert {"TEB64", "PEB32", "KUSER_SHARED_DATA", "KPRCB64"} <= B.versioned_names()
    assert not B.versioned_names() & {"GUID", "CONTEXT64", "IMAGE_DOS_HEADER"}


def test_header_functions_take_the_build():
    assert H.definitions() is H.definitions(B.DEFAULT_BUILD)  # cached
    assert H.definitions("7sp1")["TEB64"].text != H.DEFINITIONS["TEB64"].text
    assert H.definitions("7sp1")["GUID"] is H.DEFINITIONS["GUID"]
    with pytest.raises(ValueError):
        H.definitions("nt4")
    assert H.bundle(["TEB64"]) == H.bundle(["TEB64"], "24h2")
    old = H.bundle(["TEB64"], "7sp1")
    assert "Win32ClientProcInfo" not in old and "FlsBitmapBits" in old
    assert H.definable(["TEB64", "_KTHREAD"], "8.1") == ("TEB64",)
    for build in B.BUILD_KEYS:  # every by-value use comes after the definition it needs
        order = H.closure(H.DEFINITIONS, build)
        position = {name: index for index, name in enumerate(order)}
        for name in order:
            for need in H.definitions(build)[name].needs:
                assert position[need] < position[name], (build, need, name)


def test_header_closure_rejects_by_value_cycles(monkeypatch):
    fake = dict(H.DEFINITIONS)
    fake["GUID"] = H.Definition("GUID", "struct", "struct GUID { struct GUID g; };", ("GUID",))
    real = H.definitions
    monkeypatch.setattr(H, "definitions", lambda build=B.DEFAULT_BUILD: fake if build == "cycle" else real(build))
    with pytest.raises(ValueError, match="contains itself"):
        H.closure(["GUID"], "cycle")


def test_overrides_must_replace_bundled_names(monkeypatch):
    monkeypatch.setattr(B, "_BY_BUILD", {**B._BY_BUILD, "8.1": {"NOT_BUNDLED": B.Override(
        "NOT_BUNDLED", "struct", (), (), "struct NOT_BUNDLED { uint8_t x; };")}})
    H._build_definitions.cache_clear()  # the per-build tables are cached: drop them around the patched overrides
    try:
        with pytest.raises(KeyError, match="not bundled"):
            H.definitions("8.1")
    finally:
        H._build_definitions.cache_clear()


def test_build_tables_are_cached_without_module_state():
    assert H.definitions("7sp1") is H.definitions("7sp1") and H.definitions() is H.definitions(B.DEFAULT_BUILD)
    assert not hasattr(H, "_BUILD_DEFINITIONS")


def test_segment_fields_follow_the_build():
    old = SegmentFields(("TEB32", "TEB64"), build="7sp1")
    new = SegmentFields(("TEB32", "TEB64"))
    assert old.build == "7sp1" and new.build == B.DEFAULT_BUILD
    assert old.size(64) == 0x1818 and new.size(64) == 0x1878
    assert old.describe(0x1790, 64) == ("BStoreLimit", 0)
    assert new.describe(0x1790, 64) == ("Unused", 0)
    assert old.describe(0x1850, 64) is None and new.describe(0x1850, 64) == ("SchedulerSharedDataSlot", 0)
    # members every build shares are not build-dependent; moved ones name the builds that differ
    assert new.differing_builds(0x60, 64) == () and new.differing_builds(0x17C8, 64) == ()
    assert new.differing_builds(0x1790, 64) == ("7sp1", "8.1", "1507", "1809")
    assert old.differing_builds(0x1850, 64) == ("24h2",)  # past the end of the TEB before 24H2
    assert old.signature(0x1850, 64) is None
    # a bit test is build-dependent only when one of its bits is another bitfield elsewhere
    assert new.differing_builds(0x17EE, 64, width=2, selected=(2,)) == ()  # HasFiberData never moved
    assert new.differing_builds(0x17EE, 64) == ()
    assert "7sp1" in new.differing_builds(0x17EE, 64, width=2, selected=(11,))  # SpareSameTebBits in 7 SP1
    with pytest.raises(ValueError):
        SegmentFields(("TEB64",), build="2000")
