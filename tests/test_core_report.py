import pytest

from nt_types.core import detector as D
from nt_types.core import report as R
from nt_types.core.headers import HEADERS
from nt_types.core.layout import TypeTable

FIELDS = D.SegmentFields()


def reference(code, arch, **kwargs):
    access = D.decode_segment_access(bytes.fromhex(code), arch)
    return D.classify(access, D.arch_bitness(arch), fields=FIELDS, **kwargs)


@pytest.mark.parametrize("code, arch, kwargs, text", [
    ("65488b042560000000", "x64", {}, "[nt-types] read TEB64.ProcessEnvironmentBlock -> PEB64* (mov gs:[0x60])"),
    ("64a118000000", "x86", {}, "[nt-types] read TEB32.NtTib.Self -> TEB32* (mov fs:[0x18])"),
    ("64a134000000", "x86", {}, "[nt-types] read TEB32.LastErrorValue (mov fs:[0x34])"),
    ("64a334000000", "x86", {}, "[nt-types] write TEB32.LastErrorValue (mov fs:[0x34])"),
    ("658a042569000000", "x64", {}, "[nt-types] read TEB64.LastErrorValue+0x1 (mov gs:[0x69])"),
    ("648b4030", "x86", {"base_value": 0}, "[nt-types] read TEB32.ProcessEnvironmentBlock -> PEB32* (mov fs:[eax+0x30])"),
    ("658b40f8", "x64", {"base_value": 0x70}, "[nt-types] read TEB64.LastErrorValue (mov gs:[rax-0x8])"),
    ("65488b042500200000", "x64", {}, "[nt-types] read TEB64+0x2000 (outside the structure) (mov gs:[0x2000])"),
    ("64ff15c0000000", "x86", {}, "[nt-types] call through TEB32.WOW32Reserved (call fs:[0xc0])"),
    ("64892500000000", "x86", {}, "[nt-types] write TEB32.NtTib.ExceptionList (mov fs:[0x0])"),
    ("64ff3500000000", "x86", {}, "[nt-types] push TEB32.NtTib.ExceptionList -> EXCEPTION_REGISTRATION_RECORD32* "
                                  "(push fs:[0x0])"),
    ("64ff0534000000", "x86", {}, "[nt-types] modify TEB32.LastErrorValue (inc fs:[0x34])"),
    ("64f0ff0534000000", "x86", {}, "[nt-types] modify TEB32.LastErrorValue (lock inc fs:[0x34])"),
    ("65f60425ee17000004", "x64", {}, "[nt-types] read TEB64.SameTebFlags: tests HasFiberData (test gs:[0x17ee])"),
    ("65800c25ee17000003", "x64", {}, "[nt-types] modify TEB64.SameTebFlags: sets SafeThunkCall, InDebugPrint "
                                      "(or gs:[0x17ee])"),
    ("6566812425ee170000dfff", "x64", {}, "[nt-types] modify TEB64.SameTebFlags: clears RanProcessInit "
                                         "(and gs:[0x17ee])"),
    ("650fba2c25ee1700000a", "x64", {}, "[nt-types] modify TEB64.SameTebFlags: sets InitialThread "
                                        "(bts gs:[0x17ee])"),
    ("648b048d100e0000", "x86", {}, "[nt-types] read TEB32.TlsSlots[ecx] (mov fs:[ecx*4+0xe10])"),
    ("648b048d180e0000", "x86", {}, "[nt-types] read TEB32.TlsSlots[ecx+2] (mov fs:[ecx*4+0xe18])"),
    ("65488b042588010000", "x64", {"mode": "kernel"},
     "[nt-types] read KPCR64.Prcb.CurrentThread -> _KTHREAD* (mov gs:[0x188])"),
    ("64a124010000", "x86", {"mode": "kernel"},
     "[nt-types] read KPCR32.PrcbData.CurrentThread -> _KTHREAD* (mov fs:[0x124])"),
])
def test_access_comments(code, arch, kwargs, text):
    assert R.access_comment(reference(code, arch, **kwargs)) == text


def test_operand_formatting():
    index = D.decode_segment_access(bytes.fromhex("648b04853000000000"), "x86")  # fs:[eax*4+30h]
    assert R.format_operand(index) == "fs:[eax*4+0x30]"
    plain = D.decode_segment_access(bytes.fromhex("648b0498"), "x86")  # fs:[eax+ebx*4]
    assert R.format_operand(plain) == "fs:[eax+ebx*4]"
    zero = D.decode_segment_access(bytes.fromhex("648b00"), "x86")  # fs:[eax]
    assert R.format_operand(zero) == "fs:[eax]"
    one = D.decode_segment_access(bytes.fromhex("648b0418"), "x86")  # fs:[eax+ebx]
    assert R.format_operand(one) == "fs:[eax+ebx]"


def test_comment_merging():
    line = "[nt-types] new"
    assert R.merge_comment(None, line) == line
    assert R.merge_comment("", line) == line
    assert R.merge_comment("[nt-types] old", line) == line
    assert R.merge_comment("user note\n[nt-types] old\nmore", line) == "user note\nmore\n[nt-types] new"


def test_comment_length_is_capped():
    access = D.decode_segment_access(bytes.fromhex("64a134000000"), "x86")
    long_ref = D.TebReference("teb_field", 32, 0x34, "x" * 1000, 0, None, access)
    assert len(R.access_comment(long_ref)) == R.MAX_COMMENT


def test_layout_reports():
    layout = TypeTable.from_text(HEADERS[("PEB", 64)]).layout("PEB64", 64)
    markdown = R.layout_markdown(layout)
    assert markdown.startswith("# PEB64\n\n`struct PEB64`: 0x7d8 bytes, aligned to 8.")
    assert "| 0x0018 | 0x8 | Ldr | `struct PEB_LDR_DATA64* __ptr64` |" in markdown
    assert "| 0x0003 | 0x1 | IsProtectedProcess (bits 1..1) | `uint8_t` |" in markdown
    assert "_354" not in markdown  # spelled-out padding is not listed
    text = R.layout_text(layout)
    assert text.startswith("struct PEB64: 0x7d8 bytes\n") and "  +0018     0x8  Ldr  struct PEB_LDR_DATA64* __ptr64" in text
    titled = R.layout_markdown(layout, "PEB (64-bit)")
    assert titled.startswith("# PEB (64-bit)\n")
    anonymous = layout.member("BitField")
    assert anonymous.offset == 3


def test_markdown_escaping_and_summary():
    text = R.summary_markdown("T|itle", [("a|b", 1), ("c", 2)], (f"item {i}" for i in range(5)), max_details=3)
    assert text.startswith("# T|itle\n\n| | Count |\n|---|---|\n| a\\|b | 1 |\n| c | 2 |\n")
    assert "- item 2\n- ... 2 more\n" in text
    assert R.summary_markdown("T", [("x", 0)]) == "# T\n\n| | Count |\n|---|---|\n| x | 0 |\n"


def test_names_from_the_file_cannot_inject_markdown():
    text = R.summary_markdown("T", [("<i>[n](u)", 1)], ["[x](http://e)<b>\r# h", "a\\b `c`", "plain (text) a_b *c*"],
                              notes=["note\rmore"])
    lines = text.splitlines()
    assert "- \\[x\\](http://e)\\<b\\> # h" in lines  # one list line: no link, no HTML, no heading
    assert "- a\\\\b \\`c\\`" in lines
    assert "- plain (text) a_b *c*" in lines  # ordinary text is unchanged
    assert "| \\<i\\>\\[n\\](u) | 1 |" in lines
    assert "note more" in lines and not any(line.startswith("# h") for line in lines)
    assert R.escape_markdown("C:\\pdb\\[x].pdb\r\n") == "C:\\\\pdb\\\\\\[x\\].pdb  "


def test_layout_tables_keep_code_spans_unescaped():
    layout = TypeTable.from_text("struct S { wchar16 Name[260]; uint8_t* __ptr64 P; };").layout("S", 64)
    assert R.layout_markdown(layout) == (
        "# S\n\n`struct S`: 0x210 bytes, aligned to 8.\n\n| Offset | Size | Member | Type |\n|---|---|---|---|\n"
        "| 0x0000 | 0x208 | Name | `wchar16[260]` |\n| 0x0208 | 0x8 | P | `uint8_t* __ptr64` |\n")


def test_summary_title_from_the_analysed_file_is_escaped():
    text = R.summary_markdown("NT Types: FS/GS accesses in [x](http://e)<img src=x>", [("Found", 1)])
    assert text.splitlines()[0] == "# NT Types: FS/GS accesses in \\[x\\](http://e)\\<img src=x\\>"