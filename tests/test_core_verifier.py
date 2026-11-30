import pytest

from nt_types.core import verifier as V
from nt_types.core.detector import PEB_POINTER_OFFSET, TEB_SELF_OFFSET

TABLE = V.build_table()


@pytest.mark.parametrize("name, expected", [
    ("PEB32", {"BeingDebugged": 0x02, "Ldr": 0x0C}),
    ("PEB64", {"BeingDebugged": 0x02, "Ldr": 0x18}),
    ("TEB32", {"ProcessEnvironmentBlock": 0x30, "NtTib.Self": 0x18}),
    ("TEB64", {"ProcessEnvironmentBlock": 0x60, "NtTib.Self": 0x30}),
])
def test_the_classic_offsets(name, expected):
    assert V.verify_offsets(name, expected, table=TABLE) == []


def test_header_names_with_bitness():
    assert V.verify_offsets("PEB", {"Ldr": 0x0C}, bitness=32) == []
    assert V.verify_offsets("PEB", {"Ldr": 0x18}, bitness=64) == []
    assert V.verify_offsets("TEB", {"ProcessEnvironmentBlock": 0x30}, bitness=32, table=TABLE) == []
    assert V.verify_offsets("TEB", {"ProcessEnvironmentBlock": 0x60}, bitness=64, table=TABLE) == []
    assert V.verify_offsets("KUSER_SHARED_DATA", {"NtMajorVersion": 0x26C}, bitness=32, table=TABLE) == []


def test_every_known_value_matches():
    results = V.verify_known(TABLE)
    assert set(results) == set(V.KNOWN_OFFSETS) | set(V.KNOWN_SIZES)
    assert all(problems == [] for problems in results.values()), {k: v for k, v in results.items() if v}
    assert V.verify_known() == results  # builds its own table


def test_known_values_agree_with_the_detector_constants():
    for bits in (32, 64):
        assert V.KNOWN_OFFSETS[f"TEB{bits}"]["ProcessEnvironmentBlock"] == PEB_POINTER_OFFSET[bits]
        assert V.KNOWN_OFFSETS[f"TEB{bits}"]["NtTib.Self"] == TEB_SELF_OFFSET[bits]


def test_mismatches_are_reported_deterministically():
    problems = V.verify_offsets("PEB64", {"Ldr": 0x20, "Nope": 1, "Bad..Path": 2, "Mutant": "x", "OSBuildNumber": True,
                                          "TlsBitmapBits[1]": 0x84, "TlsBitmapBits[2]": 0x88}, table=TABLE)
    assert problems == [
        "PEB64.Bad..Path: invalid member path 'Bad..Path'",
        "PEB64.Ldr: expected offset 0x20, found 0x18",
        "PEB64.Mutant: expected offset 'x' is not an integer",
        "PEB64.Nope: no such member",
        "PEB64.OSBuildNumber: expected offset True is not an integer",
        "PEB64.TlsBitmapBits[2]: no such member",
    ]
    assert V.verify_offsets("PEB64", {}, table=TABLE) == []


def test_nested_and_indexed_paths():
    expected = {"NtTib.StackBase": 0x08, "TlsSlots[2]": 0x1490, "ClientId.UniqueThread": 0x48,
                "GdiTebBatch.Buffer[1]": 0x2F0 + 0x10 + 4}
    assert V.verify_offsets("TEB64", expected, table=TABLE) == []
    params = {"CurrentDirectores[1].DosPath.Buffer": 0xF0 + 0x18 + 0x08 + 0x08}
    assert V.verify_offsets("RTL_USER_PROCESS_PARAMETERS64", params, table=TABLE) == []


def test_sizes():
    assert V.verify_size("TEB64", 0x1878, table=TABLE) == []
    assert V.verify_size("TEB64", 0x1838, table=TABLE) == ["TEB64: expected size 0x1838, found 0x1878"]
    assert V.verify_size("IMAGE_NT_HEADERS", 0xF8, bitness=32) == []


def test_struct_name_resolution():
    assert V.resolve_struct("PEB64") == ("PEB64", 64)
    assert V.resolve_struct("PEB", 32) == ("PEB32", 32)
    assert V.resolve_struct("GUID") == ("GUID", 64)
    assert V.resolve_struct("GUID", 32) == ("GUID", 32)
    with pytest.raises(KeyError):
        V.resolve_struct("PEB")  # a header name without bitness
    with pytest.raises(KeyError):
        V.resolve_struct("NOPE", 64)
    with pytest.raises(ValueError, match="32-bit structure"):
        V.resolve_struct("PEB32", 64)
    with pytest.raises(ValueError, match="bitness"):
        V.resolve_struct("GUID", 16)
    with pytest.raises(TypeError):
        V.resolve_struct(64)
    with pytest.raises(KeyError):
        V.verify_offsets("NOPE", {"x": 0})


def test_known_tables_are_read_only():
    with pytest.raises(TypeError):
        V.KNOWN_OFFSETS["PEB64"]["Ldr"] = 0
    with pytest.raises(TypeError):
        V.KNOWN_SIZES["PEB64"] = 0
