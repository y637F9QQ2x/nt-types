"""Text produced for the user: annotation comments, layout tables and run summaries."""

from __future__ import annotations

from types import MappingProxyType
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple

from .detector import SegmentAccess, TebReference
from .layout import Layout, Member

__all__ = [
    "BIT_VERBS",
    "COMMENT_PREFIX",
    "OPERATION_VERBS",
    "access_comment",
    "escape_markdown",
    "format_operand",
    "layout_markdown",
    "layout_text",
    "merge_comment",
    "summary_markdown",
]

COMMENT_PREFIX = "[nt-types]"
MAX_COMMENT = 512


def format_operand(access: SegmentAccess) -> str:
    """Memory operand as written in Intel syntax, e.g. ``gs:[0x60]`` or ``fs:[eax+0x30]``."""
    inside: List[str] = []
    if access.base:
        inside.append(access.base)
    if access.index:
        inside.append(access.index if access.scale == 1 else f"{access.index}*{access.scale}")
    if access.offset is not None:
        inside.append(f"{access.offset:#x}")
    else:
        disp = access.displacement
        if disp & (1 << (access.address_size - 1)):
            disp -= 1 << access.address_size
        if disp:
            inside.append(f"{disp:#x}" if disp > 0 else f"-{-disp:#x}")
    text = "+".join(inside).replace("+-", "-")
    return f"{access.segment}:[{text or '0x0'}]"


#: How a comment names what the instruction does with the member.
OPERATION_VERBS: Mapping[str, str] = MappingProxyType({
    "load": "read", "read": "read", "store": "write", "modify": "modify", "call": "call through",
    "jmp": "jump through", "push": "push"})
#: What a bit operation with an immediate does to the bitfields it selects.
BIT_VERBS: Mapping[str, str] = MappingProxyType({
    "test": "tests", "or": "sets", "xor": "toggles", "and": "clears", "bt": "tests", "bts": "sets",
    "btr": "clears", "btc": "toggles"})


def access_comment(reference: TebReference) -> str:
    """One comment line: what the instruction does (read/write/modify/...), the member, and the instruction.

    ``[nt-types] read TEB64.ProcessEnvironmentBlock -> PEB64* (mov gs:[0x60])``,
    ``[nt-types] write TEB32.NtTib.ExceptionList (mov fs:[0x0])``,
    ``[nt-types] read TEB64.SameTebFlags: tests HasFiberData (test gs:[0x17ee])``.
    A member that other Windows builds lay out differently ends with the
    build whose layout named it: ``... (mov gs:[0x17c8]) [Windows 11 24H2 layout]``.
    """
    access = reference.access
    structure = reference.structure
    if reference.field is not None:
        member = f"{structure}.{reference.field}" + (f"+{reference.delta:#x}" if reference.delta else "")
    else:
        member = f"{structure}+{reference.offset:#x} (outside the structure)"
    verb = OPERATION_VERBS.get(access.operation, access.operation)
    text = f"{COMMENT_PREFIX} {verb} {member}"
    if reference.bits:
        text += f": {BIT_VERBS.get(access.mnemonic, 'uses')} {', '.join(reference.bits)}"
    if reference.type_name is not None:
        text += f" -> {reference.type_name}"
    instruction = f"{'lock ' if access.lock else ''}{access.mnemonic} {format_operand(access)}"
    text += f" ({instruction})"
    if reference.layout:
        text += f" [{reference.layout} layout]"
    return text[:MAX_COMMENT]


def merge_comment(existing: Optional[str], line: str) -> str:
    """``existing`` with earlier nt-types lines replaced by ``line``; other text is kept."""
    kept = [entry for entry in (existing or "").splitlines() if not entry.startswith(COMMENT_PREFIX)]
    return "\n".join(kept + [line]) if kept else line


def _bits(member: Member) -> str:
    if member.bit_width is None:
        return ""
    return f" (bits {member.bit_offset}..{member.bit_offset + member.bit_width - 1})"


def _rows(layout: Layout) -> List[Tuple[str, str, str, str]]:
    rows = []
    for member in layout.members:
        if member.padding:
            continue
        rows.append((f"{member.offset:#06x}", f"{member.size:#x}", member.name + _bits(member), member.type_text))
    return rows


def layout_markdown(layout: Layout, title: Optional[str] = None) -> str:
    """Markdown table of a layout's members (members of anonymous unions/structs included)."""
    name = layout.name or "(anonymous)"
    lines = [f"# {title or name}", "", f"`{layout.kind} {name}`: {layout.size:#x} bytes, aligned to {layout.align}.",
             "", "| Offset | Size | Member | Type |", "|---|---|---|---|"]
    for offset, size, member, type_text in _rows(layout):
        lines.append(f"| {offset} | {size} | {_cell(member)} | `{_cell(type_text)}` |")
    return "\n".join(lines) + "\n"


def layout_text(layout: Layout) -> str:
    """Plain-text version of :func:`layout_markdown`."""
    name = layout.name or "(anonymous)"
    lines = [f"{layout.kind} {name}: {layout.size:#x} bytes"]
    for offset, size, member, type_text in _rows(layout):
        lines.append(f"  +{offset[2:]}  {size:>6}  {member}  {type_text}")
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


#: Characters that start a link, a code span or inline HTML (and the escape character itself).
_MARKDOWN_SPECIAL = frozenset("\\`[]<>")


def escape_markdown(text: str) -> str:
    """``text`` as literal Markdown text: a backslash before each of ``\\ ` [ ] < >``, line breaks as spaces.

    For names that come from the analysed file (exports, imports, resource
    names, PDB paths): they must not render as links or HTML, nor start new
    Markdown lines.  ``( ) _ *`` are left alone, so ordinary text reads the same.
    """
    escaped = "".join("\\" + char if char in _MARKDOWN_SPECIAL else char for char in text)
    return escaped.replace("\r", " ").replace("\n", " ")


def _text_cell(text: str) -> str:
    """:func:`_cell` for free text (count labels, detail lines): also escapes link, code and HTML syntax."""
    return _cell(escape_markdown(text))


def summary_markdown(title: str, counts: Sequence[Tuple[str, int]], details: Iterable[str] = (),
                     max_details: int = 200, notes: Sequence[str] = ()) -> str:
    """Report of a run: a count table, ``notes`` (one paragraph each) and up to ``max_details`` detail lines.

    The title, count labels and detail lines are escaped (:func:`escape_markdown`):
    they hold names taken from the analysed file (a file or function name).
    Notes are written by the caller, which escapes any such name in them itself.
    """
    lines = [f"# {escape_markdown(title)}", "", "| | Count |", "|---|---|"]
    lines.extend(f"| {_text_cell(label)} | {value} |" for label, value in counts)
    for note in notes:
        lines += ["", note.replace("\r", " ").replace("\n", " ")]
    items = list(details)
    if items:
        lines += ["", "## Details", ""]
        lines.extend(f"- {_text_cell(item)}" for item in items[:max_details])
        if len(items) > max_details:
            lines.append(f"- ... {len(items) - max_details} more")
    return "\n".join(lines) + "\n"
