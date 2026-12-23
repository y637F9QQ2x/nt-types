"""Bounds-checked parser for PE headers and data directories.

Input is the image starting at its DOS header, either as a file (``mapped=False``:
RVAs are translated through the section table the way the Windows loader maps
sections) or as a memory image (``mapped=True``: an RVA is the offset from the
image base).  It is given as bytes or as a :class:`reader.SourceReader`, which
reads on demand and tolerates unreadable gaps (a memory dump with unmapped
pages between sections).  Every read is checked; malformed or truncated input
raises :class:`ParseError`.

Parsed: the DOS/NT headers and section table; the export directory with its
address, name-pointer and ordinal tables; the import descriptors with their
thunk arrays (``IMAGE_THUNK_DATA``, ordinals, ``IMAGE_IMPORT_BY_NAME``); TLS
with its callback array; the load configuration (whose length its ``Size``
field gives); debug entries and CodeView (RSDS) records; the x64 exception
table; base relocation blocks; the resource tree; delay-load and bound imports;
the CLR header; and the certificate table (a file offset, so only for files).
Directory parsers other than :func:`parse_headers` are lenient about single
bad entries: they stop at or skip what cannot be read and raise only when the
directory itself is not backed by the input.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Optional, Set, Tuple, Union

from .errors import ParseError
from .reader import ByteReader, BytesLike, SourceReader, as_bytes

__all__ = [
    "BoundImport",
    "Certificate",
    "ClrHeader",
    "CodeView",
    "DIRECTORY_BASERELOC",
    "DIRECTORY_BOUND_IMPORT",
    "DIRECTORY_CLR",
    "DIRECTORY_DEBUG",
    "DIRECTORY_DELAY_IMPORT",
    "DIRECTORY_EXCEPTION",
    "DIRECTORY_EXPORT",
    "DIRECTORY_IAT",
    "DIRECTORY_IMPORT",
    "DIRECTORY_LOAD_CONFIG",
    "DIRECTORY_RESOURCE",
    "DIRECTORY_SECURITY",
    "DIRECTORY_TLS",
    "DebugEntry",
    "DelayImport",
    "EXCEPTION_ENTRY_SIZES",
    "Entries",
    "ExceptionTable",
    "Export",
    "ExportDirectory",
    "ImageInput",
    "ImportDescriptor",
    "ImportThunk",
    "KERNEL_MODULES",
    "LoadConfig",
    "MAX_EXCEPTION_ENTRIES",
    "MAX_EXPORTS",
    "MAX_IMPORT_DESCRIPTORS",
    "MAX_INPUT",
    "MAX_SECTIONS",
    "MAX_THUNKS",
    "MAX_TOTAL_THUNKS",
    "NO_TEB_SUBSYSTEMS",
    "PeHeaders",
    "RelocationBlock",
    "ResourceData",
    "ResourceTree",
    "SUBSYSTEM_NATIVE",
    "Section",
    "TlsDirectory",
    "image_kind",
    "is_kernel_image",
    "parse_bound_imports",
    "parse_certificates",
    "parse_clr",
    "parse_debug",
    "parse_delay_imports",
    "parse_exceptions",
    "parse_exports",
    "parse_headers",
    "parse_imports",
    "parse_load_config",
    "parse_relocations",
    "parse_resources",
    "parse_tls",
]

MAX_INPUT = 512 * 1024 * 1024
#: NumberOfSections is a WORD and the Vista+ loader accepts up to 65535 sections.
MAX_SECTIONS = 0xFFFF
#: Above this many sections the table must be sorted by RVA without overlaps
#: (as the loader requires), so an RVA is found by bisection, not a linear scan.
_UNSORTED_SECTIONS = 96
#: RUNTIME_FUNCTION entries kept from the exception directory (12 MiB of .pdata).
MAX_EXCEPTION_ENTRIES = 0x100000
MAX_EXPORTS = 0x10000
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS = 0x4000
#: Imported functions per parse_imports/parse_delay_imports call, over all descriptors (they may share one table).
MAX_TOTAL_THUNKS = 0x10000
MAX_NAME = 512
MAX_LFANEW = 0x10000000
MAX_TLS_CALLBACKS = 1024
MAX_DEBUG_ENTRIES = 64
MAX_RELOCATION_BLOCKS = 0x10000
MAX_RESOURCE_NODES = 0x4000
MAX_RESOURCE_DEPTH = 8
#: Characters of all resource name strings together (each string offset is decoded once).
MAX_RESOURCE_STRING_CHARS = 0x100000
MAX_CERTIFICATES = 64
MAX_BOUND_IMPORTS = 1024
DIRECTORY_EXPORT = 0
DIRECTORY_IMPORT = 1
DIRECTORY_RESOURCE = 2
DIRECTORY_EXCEPTION = 3
DIRECTORY_SECURITY = 4
DIRECTORY_BASERELOC = 5
DIRECTORY_DEBUG = 6
DIRECTORY_TLS = 9
DIRECTORY_LOAD_CONFIG = 10
DIRECTORY_BOUND_IMPORT = 11
DIRECTORY_IAT = 12
DIRECTORY_DELAY_IMPORT = 13
DIRECTORY_CLR = 14
SUBSYSTEM_NATIVE = 1
#: Subsystems whose code runs without a Win32/native TEB: EFI applications and drivers, boot applications.
NO_TEB_SUBSYSTEMS = frozenset({10, 11, 12, 13, 16})
#: Imports that only kernel-mode images have.
KERNEL_MODULES = frozenset({"ntoskrnl.exe", "ntkrnlpa.exe", "ntkrnlmp.exe", "ntkrpamp.exe", "hal.dll",
                            "kdcom.dll", "ci.dll", "clfs.sys", "fltmgr.sys", "ndis.sys", "netio.sys",
                            "wdfldr.sys", "ksecdd.sys", "cng.sys", "tm.sys", "pshed.dll", "bootvid.dll"})
_MAGIC: Mapping[int, int] = MappingProxyType({0x10B: 32, 0x20B: 64})
_DIRECTORIES_AT: Mapping[int, int] = MappingProxyType({32: 0x60, 64: 0x70})
_MACHINE_AMD64 = 0x8664
#: ``.pdata`` entry size per machine: x64 ``RUNTIME_FUNCTION`` (12 bytes), ARM64 and the ARM64EC
#: machine value 0xA641 ``IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY`` (8 bytes).  Other machines are not typed.
#: A linked ARM64EC image says AMD64 (0x8664) in its file header; :func:`parse_exceptions` tells it apart
#: by the ``CHPEMetadataPointer`` of its load configuration and uses 8-byte entries for it too.
EXCEPTION_ENTRY_SIZES: Mapping[int, int] = MappingProxyType({_MACHINE_AMD64: 12, 0xAA64: 8, 0xA641: 8})
#: Offset of ``IMAGE_LOAD_CONFIG_DIRECTORY64.CHPEMetadataPointer`` (winnt.h).
_CHPE_METADATA_AT64 = 0xC8
_RSDS = 0x53445352
_DEBUG_TYPE_CODEVIEW = 2

#: What the parsers accept: bytes or an on-demand reader.
ImageInput = Union[bytes, bytearray, memoryview, SourceReader]


class Entries(tuple):
    """Directory entries (a tuple) and how their walk ended.

    ``truncated`` is True when a cap of this module, not the end of the
    directory, stopped the walk: more entries exist than are listed (report
    "at least N").  ``terminated`` is True when the walk ended at the
    directory's zero terminator (False when a cap or an unreadable entry
    stopped it first, so no terminator was seen).
    """

    truncated: bool
    terminated: bool

    def __new__(cls, items: Iterable = (), truncated: bool = False, terminated: bool = True) -> "Entries":
        self = super().__new__(cls, items)
        self.truncated = truncated
        self.terminated = terminated
        return self


def _reader(data: ImageInput) -> ByteReader:
    if isinstance(data, SourceReader):
        return data
    return ByteReader(as_bytes(data, limit=MAX_INPUT, what="PE image"))


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def _section_extent(section: Section, section_alignment: int) -> Tuple[int, int]:
    """``(virtual size, RVA span)`` of a section as :meth:`PeHeaders.rva_to_offset` maps it."""
    virtual = section.virtual_size or section.raw_size
    span = _align_up(virtual, section_alignment) if section_alignment else virtual
    return virtual, max(span, virtual)


@dataclass(frozen=True)
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    header_offset: int


@dataclass(frozen=True)
class PeHeaders:
    nt_offset: int
    bitness: int
    machine: int
    number_of_sections: int
    time_date_stamp: int
    characteristics: int
    optional_offset: int
    optional_size: int
    section_table_offset: int
    entry_point: int
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    dll_characteristics: int
    data_directories: Tuple[Tuple[int, int], ...]
    sections: Tuple[Section, ...]
    #: RVAs of ``sections`` when they are sorted without overlaps (for bisection); empty otherwise
    section_starts: Tuple[int, ...] = field(default=(), repr=False, compare=False)

    @property
    def pointer_size(self) -> int:
        return self.bitness // 8

    @property
    def headers_end(self) -> int:
        """Offset just past the section table (the part :func:`parse_headers` reads)."""
        return self.section_table_offset + 40 * len(self.sections)

    def directory(self, index: int) -> Tuple[int, int]:
        """``(rva, size)`` of a data directory, ``(0, 0)`` when absent."""
        if 0 <= index < len(self.data_directories):
            return self.data_directories[index]
        return 0, 0

    def rva_to_offset(self, rva: int, *, mapped: bool) -> Optional[int]:
        """Offset of ``rva`` in the input, or ``None`` when no file bytes back it.

        For a file the loader's rule applies: a section maps
        ``VirtualSize`` bytes (``SizeOfRawData`` when that is 0), of which the
        first ``min(SizeOfRawData rounded up to FileAlignment, VirtualSize
        rounded up to SectionAlignment)`` come from the file at
        ``PointerToRawData`` rounded down to 0x200; the rest is zero-filled.
        An RVA below ``SizeOfHeaders`` maps to the same file offset only when
        no section holds it.
        """
        if rva < 0:
            return None
        if mapped:
            return rva
        valid_file_alignment = self.file_alignment >= 0x200 and not self.file_alignment & (self.file_alignment - 1)
        candidates: Iterable[Section] = self.sections
        if self.section_starts:  # sorted, no overlaps: only the last section starting at or below rva can hold it
            index = bisect_right(self.section_starts, rva) - 1
            candidates = self.sections[index:index + 1] if index >= 0 else ()
        for section in candidates:
            virtual, extent = _section_extent(section, self.section_alignment)
            if section.virtual_address <= rva < section.virtual_address + extent:
                delta = rva - section.virtual_address
                raw = _align_up(section.raw_size, self.file_alignment) if valid_file_alignment else section.raw_size
                backed = min(raw, _align_up(virtual, self.section_alignment) if self.section_alignment else virtual)
                if delta >= backed:
                    return None
                start = section.raw_offset & ~0x1FF if valid_file_alignment else section.raw_offset
                return start + delta
        # the headers back only the RVAs no section holds (sections overlay a SizeOfHeaders that reaches into them)
        if rva < self.size_of_headers:
            return rva
        return None

    def va_to_rva(self, va: int) -> Optional[int]:
        """``va - ImageBase`` when that lies inside the image, else ``None``."""
        rva = va - self.image_base
        return rva if 0 <= rva < max(self.size_of_image, 1) else None


@dataclass(frozen=True)
class Export:
    ordinal: int
    rva: int
    name: Optional[str] = None
    forwarder: Optional[str] = None
    name_offset: Optional[int] = None
    forwarder_offset: Optional[int] = None


@dataclass(frozen=True)
class ExportDirectory:
    offset: int
    dll_name: Optional[str]
    ordinal_base: int
    number_of_functions: int
    exports: Tuple[Export, ...]
    number_of_names: int = 0
    address_table: Optional[int] = None
    name_table: Optional[int] = None
    ordinal_table: Optional[int] = None
    dll_name_offset: Optional[int] = None
    #: name-table entries that name no export: their string is unreadable or their ordinal index is out of range
    skipped_names: int = 0

    def by_name(self, name: str) -> Optional[Export]:
        return next((e for e in self.exports if e.name == name), None)


@dataclass(frozen=True)
class ImportThunk:
    """One imported function: its IAT slot and how the lookup table names it."""

    slot_rva: int
    slot_offset: Optional[int]
    lookup_offset: Optional[int]
    name: Optional[str] = None
    ordinal: Optional[int] = None
    hint: Optional[int] = None
    hint_name_offset: Optional[int] = None


@dataclass(frozen=True)
class ImportDescriptor:
    offset: int
    dll_name: Optional[str]
    original_first_thunk: int
    first_thunk: int
    time_date_stamp: int
    name_offset: Optional[int] = None
    thunks: Tuple[ImportThunk, ...] = ()


@dataclass(frozen=True)
class DelayImport:
    offset: int
    dll_name: Optional[str]
    rva_based: bool
    iat_rva: int
    int_rva: int
    module_handle_rva: int
    name_offset: Optional[int] = None
    thunks: Tuple[ImportThunk, ...] = ()


@dataclass(frozen=True)
class TlsDirectory:
    offset: int
    start_address: int
    end_address: int
    index_address: int
    callbacks_address: int
    callbacks_offset: Optional[int]
    callbacks: Tuple[int, ...] = ()


@dataclass(frozen=True)
class LoadConfig:
    """The load configuration; ``size`` is its ``Size`` field (how many bytes of the structure exist)."""

    offset: int
    size: int
    values: Dict[str, int] = field(default_factory=dict)

    def get(self, name: str) -> Optional[int]:
        return self.values.get(name)


@dataclass(frozen=True)
class CodeView:
    offset: int
    guid: str
    age: int
    pdb_name: str


@dataclass(frozen=True)
class DebugEntry:
    offset: int
    type: int
    size: int
    rva: int
    pointer: int
    data_offset: Optional[int]
    codeview: Optional[CodeView] = None


@dataclass(frozen=True)
class ExceptionTable:
    offset: int
    count: int
    #: True when the directory held more than :data:`MAX_EXCEPTION_ENTRIES` readable entries
    truncated: bool = False
    #: entries the directory ``Size`` declares (more than ``count`` when part of it is unreadable or capped)
    declared: int = 0
    #: bytes per entry: 12 (x64 ``IMAGE_RUNTIME_FUNCTION_ENTRY``) or 8 (``IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY``)
    entry_size: int = 12


@dataclass(frozen=True)
class RelocationBlock:
    offset: int
    page_rva: int
    size: int

    @property
    def entry_count(self) -> int:
        return (self.size - 8) // 2


@dataclass(frozen=True)
class ResourceData:
    offset: int
    rva: int
    size: int
    path: Tuple[Union[int, str], ...]


@dataclass(frozen=True)
class ResourceTree:
    offset: int
    directories: Tuple[Tuple[int, int], ...]  # (offset, entry count)
    strings: Tuple[Tuple[int, int, str], ...]  # (offset, length in characters, text)
    data: Tuple[ResourceData, ...]
    #: entries left out: unreadable directories, entry arrays and data entries, and subtrees below
    #: :data:`MAX_RESOURCE_DEPTH` (each unreadable entry array counts its declared entries)
    skipped: int = 0


@dataclass(frozen=True)
class BoundImport:
    offset: int
    module: Optional[str]
    forwarder_refs: int


@dataclass(frozen=True)
class ClrHeader:
    offset: int
    size: int
    flags: int
    metadata_rva: int
    metadata_size: int


@dataclass(frozen=True)
class Certificate:
    offset: int
    length: int
    revision: int
    type: int


def _text(raw: bytes) -> str:
    return raw.decode("latin-1")


def parse_headers(data: ImageInput) -> PeHeaders:
    """Parse the DOS header, NT headers and section table at the start of ``data``."""
    reader = _reader(data)
    if reader.size < 0x40:
        raise ParseError(f"input is {reader.size} bytes, shorter than a DOS header")
    if reader.u16(0) != 0x5A4D:
        raise ParseError("no MZ signature")
    nt = reader.i32(0x3C, "e_lfanew")
    if nt < 0 or nt > MAX_LFANEW:
        raise ParseError(f"e_lfanew {nt:#x} is out of range")
    if reader.u32(nt, "PE signature") != 0x00004550:
        raise ParseError(f"no PE signature at {nt:#x}")
    machine = reader.u16(nt + 4, "Machine")
    count = reader.u16(nt + 6, "NumberOfSections")
    if count > MAX_SECTIONS:
        raise ParseError(f"{count} sections; at most {MAX_SECTIONS} are allowed")
    stamp = reader.u32(nt + 8, "TimeDateStamp")
    optional_size = reader.u16(nt + 20, "SizeOfOptionalHeader")
    characteristics = reader.u16(nt + 22, "Characteristics")
    optional = nt + 24
    magic = reader.u16(optional, "optional header magic")
    bitness = _MAGIC.get(magic)
    if bitness is None:
        raise ParseError(f"unsupported optional header magic {magic:#x}")
    directories_at = _DIRECTORIES_AT[bitness]
    if optional_size < directories_at:
        raise ParseError(f"SizeOfOptionalHeader {optional_size:#x} is smaller than the {bitness}-bit fixed part")
    reader.require(optional, directories_at, "optional header")
    entry = reader.u32(optional + 0x10)
    image_base = reader.u64(optional + 0x18) if bitness == 64 else reader.u32(optional + 0x1C)
    section_alignment = reader.u32(optional + 0x20)
    file_alignment = reader.u32(optional + 0x24)
    size_of_image = reader.u32(optional + 0x38)
    size_of_headers = reader.u32(optional + 0x3C)
    subsystem = reader.u16(optional + 0x44)
    dll_characteristics = reader.u16(optional + 0x46)
    declared = reader.u32(optional + directories_at - 4, "NumberOfRvaAndSizes")
    room = (optional_size - directories_at) // 8
    directories = []
    for index in range(min(declared, 16, room)):
        at = optional + directories_at + 8 * index
        directories.append((reader.u32(at, "data directory"), reader.u32(at + 4, "data directory")))
    table = optional + optional_size
    reader.require(table, 40 * count, f"section table of {count} sections")
    sections = []
    for index in range(count):
        at = table + 40 * index
        sections.append(Section(
            name=_text(reader.bytes_at(at, 8).rstrip(b"\x00")),
            virtual_size=reader.u32(at + 8),
            virtual_address=reader.u32(at + 12),
            raw_size=reader.u32(at + 16),
            raw_offset=reader.u32(at + 20),
            characteristics=reader.u32(at + 36),
            header_offset=at,
        ))
    # sorted without overlaps (what the loader requires): RVA lookups bisect instead of scanning every section
    starts: Tuple[int, ...] = ()
    if all(sections[i].virtual_address + _section_extent(sections[i], section_alignment)[1]
           <= sections[i + 1].virtual_address for i in range(count - 1)):
        starts = tuple(section.virtual_address for section in sections)
    elif count > _UNSORTED_SECTIONS:
        raise ParseError(f"{count} sections that are not sorted by RVA without overlaps; at most "
                         f"{_UNSORTED_SECTIONS} unsorted sections are allowed")
    return PeHeaders(nt, bitness, machine, count, stamp, characteristics, optional, optional_size, table, entry,
                     image_base, section_alignment, file_alignment, size_of_image, size_of_headers, subsystem,
                     dll_characteristics, tuple(directories), tuple(sections), starts)


def _string_at(reader: ByteReader, headers: PeHeaders, rva: int, mapped: bool) -> Tuple[Optional[str], Optional[int]]:
    offset = headers.rva_to_offset(rva, mapped=mapped)
    if offset is None or rva == 0:
        return None, None
    try:
        return _text(reader.cstring(offset, MAX_NAME)), offset
    except ParseError:
        return None, None


def _directory(reader: ByteReader, headers: PeHeaders, index: int, mapped: bool, what: str,
               minimum: int = 1) -> Optional[Tuple[int, int, int]]:
    """``(offset, rva, size)`` of a present data directory; ``None`` when absent; ParseError when not backed."""
    rva, size = headers.directory(index)
    if rva == 0:
        return None
    offset = headers.rva_to_offset(rva, mapped=mapped)
    if offset is None or not reader.has(offset, minimum):
        raise ParseError(f"{what} RVA {rva:#x} is not backed by the input")
    return offset, rva, size


def parse_exports(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Optional[ExportDirectory]:
    """The export directory, or ``None`` when the image has none.

    Table bounds are checked strictly; a single unreadable name or a name
    whose ordinal index is out of range is skipped and counted in
    ``skipped_names``.  Every name of an ordinal that several names share
    is kept: each further name is one more :class:`Export` with the same
    ordinal, right after the first.
    """
    reader = _reader(data)
    rva, size = headers.directory(DIRECTORY_EXPORT)
    if rva == 0 or size == 0:
        return None
    offset = headers.rva_to_offset(rva, mapped=mapped)
    if offset is None:
        raise ParseError(f"export directory RVA {rva:#x} is not backed by the input")
    reader.require(offset, 40, "export directory")
    base = reader.u32(offset + 0x10)
    functions = reader.u32(offset + 0x14)
    names = reader.u32(offset + 0x18)
    if functions > MAX_EXPORTS or names > MAX_EXPORTS:
        raise ParseError(f"export directory claims {functions} functions and {names} names; the cap is {MAX_EXPORTS}")
    table = headers.rva_to_offset(reader.u32(offset + 0x1C), mapped=mapped)
    if functions and table is None:
        raise ParseError("export address table is not backed by the input")
    rvas: List[int] = []
    if functions:
        assert table is not None
        reader.require(table, 4 * functions, "export address table")
        rvas = [reader.u32(table + 4 * i) for i in range(functions)]
    named: Dict[int, List[Tuple[str, int]]] = {}
    skipped = 0
    name_table = ordinal_table = None
    if names:
        name_table = headers.rva_to_offset(reader.u32(offset + 0x20), mapped=mapped)
        ordinal_table = headers.rva_to_offset(reader.u32(offset + 0x24), mapped=mapped)
        if name_table is None or ordinal_table is None:
            raise ParseError("export name tables are not backed by the input")
        reader.require(name_table, 4 * names, "export name table")
        reader.require(ordinal_table, 2 * names, "export ordinal table")
        for i in range(names):
            index = reader.u16(ordinal_table + 2 * i)
            if index >= functions:
                skipped += 1
                continue
            name, name_offset = _string_at(reader, headers, reader.u32(name_table + 4 * i), mapped)
            if name is not None and name_offset is not None:
                named.setdefault(index, []).append((name, name_offset))
            else:
                skipped += 1
    exports = []
    for index, function_rva in enumerate(rvas):
        if function_rva == 0 and index not in named:
            continue
        forwarder = forwarder_offset = None
        if rva <= function_rva < rva + size:
            forwarder, forwarder_offset = _string_at(reader, headers, function_rva, mapped)
        for name, name_offset in named.get(index) or [(None, None)]:
            exports.append(Export((base + index) & 0xFFFFFFFF, function_rva, name, forwarder, name_offset,
                                  forwarder_offset))
    dll_name, dll_name_offset = _string_at(reader, headers, reader.u32(offset + 0x0C), mapped)
    return ExportDirectory(offset, dll_name, base, functions, tuple(exports), names, table if functions else None,
                           name_table, ordinal_table, dll_name_offset, skipped)


def _thunks(reader: ByteReader, headers: PeHeaders, lookup_rva: int, slot_rva: int, mapped: bool,
            budget: List[int], va_based: bool = False) -> Entries:
    """Walk a lookup table (INT) beside its IAT; stops at the terminator or the first unreadable entry.

    ``budget[0]`` is how many more thunks the whole directory may yield (its
    descriptors may all share one table); :class:`ParseError` when it runs out.
    The result is ``truncated`` when :data:`MAX_THUNKS` entries were read and
    the next one is not the terminator, and ``terminated`` when the walk
    ended at the terminator.  With ``va_based`` (an old-format delay-load
    table) an entry that names a function is the VA of its
    ``IMAGE_IMPORT_BY_NAME``, not an RVA.
    """
    word = headers.pointer_size
    ordinal_flag = 1 << (headers.bitness - 1)
    # bits an ordinal entry leaves clear: in a VA-based table an entry with any of them set is a VA
    not_ordinal = (ordinal_flag - 1) & ~0xFFFF
    result: List[ImportThunk] = []

    def entry(index: int) -> Tuple[Optional[int], Optional[int]]:
        lookup = headers.rva_to_offset(lookup_rva + word * index, mapped=mapped)
        if lookup is None or not reader.has(lookup, word):
            return None, None
        return lookup, reader.uint(lookup, word)

    for index in range(MAX_THUNKS):
        lookup, value = entry(index)
        if lookup is None or value is None:
            return Entries(result, terminated=False)
        if value == 0:
            return Entries(result)
        if budget[0] <= 0:
            raise ParseError(f"more than {MAX_TOTAL_THUNKS} imported functions")
        budget[0] -= 1
        slot = headers.rva_to_offset(slot_rva + word * index, mapped=mapped)
        if value & ordinal_flag and not (va_based and value & not_ordinal):
            result.append(ImportThunk(slot_rva + word * index, slot, lookup, ordinal=value & 0xFFFF))
            continue
        name_rva = headers.va_to_rva(value) if va_based else value & 0x7FFFFFFF
        hint_name = None if name_rva is None else headers.rva_to_offset(name_rva, mapped=mapped)
        name = hint = None
        if hint_name is not None and reader.has(hint_name, 2):
            hint = reader.u16(hint_name)
            try:
                name = _text(reader.cstring(hint_name + 2, MAX_NAME))
            except ParseError:
                name = None
        result.append(ImportThunk(slot_rva + word * index, slot, lookup, name, None, hint,
                                  hint_name if name is not None else None))
    lookup, value = entry(MAX_THUNKS)
    if value == 0:  # the cap ends exactly at the terminator: nothing is missing
        return Entries(result)
    return Entries(result, truncated=lookup is not None, terminated=False)


def parse_imports(data: ImageInput, headers: PeHeaders, *, mapped: bool,
                  thunks: bool = True) -> Tuple[ImportDescriptor, ...]:
    """Import descriptors up to (not including) the all-zero terminator; ``()`` without an import directory.

    Each descriptor carries its thunks, named by the import lookup table
    (``OriginalFirstThunk``, or ``FirstThunk`` when that is 0: in a memory
    image the IAT holds resolved addresses, so only a lookup table names them).
    At most :data:`MAX_TOTAL_THUNKS` thunks are read in all.  With
    ``thunks=False`` no lookup table is walked and every descriptor's
    ``thunks`` is ``()`` (enough for the DLL names).
    """
    reader = _reader(data)
    rva, _size = headers.directory(DIRECTORY_IMPORT)
    if rva == 0:
        return ()
    offset = headers.rva_to_offset(rva, mapped=mapped)
    if offset is None:
        raise ParseError(f"import directory RVA {rva:#x} is not backed by the input")
    result: List[ImportDescriptor] = []
    budget = [MAX_TOTAL_THUNKS]
    for index in range(MAX_IMPORT_DESCRIPTORS + 1):
        at = offset + 20 * index
        if not reader.has(at, 20):
            raise ParseError("import directory runs past the end of the input without a terminator")
        raw = reader.bytes_at(at, 20)
        if raw == bytes(20):
            return tuple(result)
        if index == MAX_IMPORT_DESCRIPTORS:
            break
        original, first = reader.u32(at), reader.u32(at + 16)
        dll_name, name_offset = _string_at(reader, headers, reader.u32(at + 12), mapped)
        lookup = original or (first if not mapped else 0)
        walked = _thunks(reader, headers, lookup, first, mapped, budget) if lookup and thunks else ()
        result.append(ImportDescriptor(at, dll_name, original, first, reader.u32(at + 4), name_offset, walked))
    raise ParseError(f"more than {MAX_IMPORT_DESCRIPTORS} import descriptors")


def parse_delay_imports(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Tuple[DelayImport, ...]:
    """Delay-load descriptors (``IMAGE_DELAYLOAD_DESCRIPTOR``) with their thunks; ``()`` without the directory.

    At most :data:`MAX_TOTAL_THUNKS` thunks are read in all.  The result is
    ``truncated`` when :data:`MAX_IMPORT_DESCRIPTORS` descriptors were read
    and the next one is not the terminator.
    """
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_DELAY_IMPORT, mapped, "delay import directory", 32)
    if found is None:
        return ()
    offset = found[0]
    result: List[DelayImport] = []
    budget = [MAX_TOTAL_THUNKS]
    for index in range(MAX_IMPORT_DESCRIPTORS + 1):
        at = offset + 32 * index
        if not reader.has(at, 32):
            return Entries(result, terminated=False)
        raw = reader.bytes_at(at, 32)
        if raw == bytes(32):
            break
        if index == MAX_IMPORT_DESCRIPTORS:
            return Entries(result, truncated=True, terminated=False)
        attributes = reader.u32(at)
        rva_based = bool(attributes & 1)

        def to_rva(value: int) -> int:
            if rva_based or value == 0:
                return value
            converted = headers.va_to_rva(value)
            return 0 if converted is None else converted

        name_rva, handle, iat, int_rva = (to_rva(reader.u32(at + 4 * i)) for i in (1, 2, 3, 4))
        dll_name, name_offset = _string_at(reader, headers, name_rva, mapped)
        thunks = _thunks(reader, headers, int_rva, iat, mapped, budget, not rva_based) if int_rva and iat else ()
        result.append(DelayImport(at, dll_name, rva_based, iat, int_rva, handle, name_offset, thunks))
    return Entries(result)


def parse_tls(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Optional[TlsDirectory]:
    """``IMAGE_TLS_DIRECTORY`` and its callback array (VAs; read up to the terminator or an unreadable entry).

    ``callbacks`` is an :class:`Entries`: ``truncated`` when
    :data:`MAX_TLS_CALLBACKS` callbacks were read and the next one is not the
    terminator, ``terminated`` when the array ended at its terminator.
    """
    reader = _reader(data)
    word = headers.pointer_size
    found = _directory(reader, headers, DIRECTORY_TLS, mapped, "TLS directory", 4 * word + 8)
    if found is None:
        return None
    offset = found[0]
    start, end, index, callbacks = (reader.uint(offset + word * i, word) for i in range(4))
    callbacks_rva = headers.va_to_rva(callbacks) if callbacks else None
    callbacks_offset = None if callbacks_rva is None else headers.rva_to_offset(callbacks_rva, mapped=mapped)
    entries: List[int] = []
    walked = Entries()
    if callbacks_offset is not None:
        for i in range(MAX_TLS_CALLBACKS + 1):
            at = callbacks_offset + word * i
            if not reader.has(at, word):
                walked = Entries(entries, terminated=False)
                break
            value = reader.uint(at, word)
            if value == 0:
                walked = Entries(entries)
                break
            if i == MAX_TLS_CALLBACKS:
                walked = Entries(entries, truncated=True, terminated=False)
                break
            entries.append(value)
    return TlsDirectory(offset, start, end, index, callbacks, callbacks_offset, walked)


#: Load-configuration fields read by :func:`parse_load_config`: name -> (32-bit offset, 64-bit offset, size by bitness).
_LOAD_CONFIG_FIELDS: Mapping[str, Tuple[int, int, bool]] = MappingProxyType({
    "SecurityCookie": (0x3C, 0x58, True), "SEHandlerTable": (0x40, 0x60, True), "SEHandlerCount": (0x44, 0x68, True),
    "GuardCFCheckFunctionPointer": (0x48, 0x70, True), "GuardCFDispatchFunctionPointer": (0x4C, 0x78, True),
    "GuardCFFunctionTable": (0x50, 0x80, True), "GuardCFFunctionCount": (0x54, 0x88, True),
    "GuardFlags": (0x58, 0x90, False), "GuardAddressTakenIatEntryTable": (0x68, 0xA0, True),
    "GuardAddressTakenIatEntryCount": (0x6C, 0xA8, True), "GuardLongJumpTargetTable": (0x70, 0xB0, True),
    "GuardLongJumpTargetCount": (0x74, 0xB8, True), "GuardEHContinuationTable": (0xA4, 0x108, True),
    "GuardEHContinuationCount": (0xA8, 0x110, True),
})


def parse_load_config(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Optional[LoadConfig]:
    """``IMAGE_LOAD_CONFIG_DIRECTORY``: its ``Size`` and the fields that this size covers."""
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_LOAD_CONFIG, mapped, "load configuration", 4)
    if found is None:
        return None
    offset = found[0]
    size = reader.u32(offset)
    if size < 8:
        raise ParseError(f"load configuration Size {size:#x} is too small")
    values: Dict[str, int] = {}
    for name, (off32, off64, pointer) in _LOAD_CONFIG_FIELDS.items():
        at = off64 if headers.bitness == 64 else off32
        width = headers.pointer_size if pointer else 4
        if at + width <= size and reader.has(offset + at, width):
            values[name] = reader.uint(offset + at, width)
    return LoadConfig(offset, size, values)


def parse_debug(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Tuple[DebugEntry, ...]:
    """``IMAGE_DEBUG_DIRECTORY`` entries, with the CodeView (RSDS) record of the PDB when there is one.

    The result is ``truncated`` when the directory ``Size`` declares more than
    :data:`MAX_DEBUG_ENTRIES` entries.
    """
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_DEBUG, mapped, "debug directory", 28)
    if found is None:
        return ()
    offset, _rva, size = found
    entries: List[DebugEntry] = []
    truncated = size // 28 > MAX_DEBUG_ENTRIES
    for index in range(min(max(size // 28, 1), MAX_DEBUG_ENTRIES)):
        at = offset + 28 * index
        if not reader.has(at, 28):
            break
        kind, data_size, data_rva, pointer = (reader.u32(at + o) for o in (0x0C, 0x10, 0x14, 0x18))
        data_offset = headers.rva_to_offset(data_rva, mapped=mapped) if data_rva else None
        if data_offset is None and not mapped and pointer:
            data_offset = pointer
        codeview = None
        if kind == _DEBUG_TYPE_CODEVIEW and data_offset is not None and data_size >= 24 \
                and reader.has(data_offset, 24) and reader.u32(data_offset) == _RSDS:
            raw = reader.bytes_at(data_offset + 4, 16)
            guid = (f"{int.from_bytes(raw[0:4], 'little'):08X}-{int.from_bytes(raw[4:6], 'little'):04X}-"
                    f"{int.from_bytes(raw[6:8], 'little'):04X}-{raw[8:10].hex().upper()}-{raw[10:16].hex().upper()}")
            try:
                pdb = _text(reader.cstring(data_offset + 24, MAX_NAME))
            except ParseError:
                pdb = ""
            codeview = CodeView(data_offset, guid, reader.u32(data_offset + 20), pdb)
        entries.append(DebugEntry(at, kind, data_size, data_rva, pointer, data_offset, codeview))
    return Entries(entries, truncated=truncated and len(entries) == MAX_DEBUG_ENTRIES)


def _is_arm64ec(reader: ByteReader, headers: PeHeaders, mapped: bool) -> bool:
    """True for a PE32+ image whose load configuration covers and sets ``CHPEMetadataPointer`` (ARM64EC).

    An absent, unreadable or too-short load configuration means "not ARM64EC": the exception table is
    still typed (as x64) rather than failing with the load configuration's problem.
    """
    if headers.bitness != 64:
        return False
    try:
        found = _directory(reader, headers, DIRECTORY_LOAD_CONFIG, mapped, "load configuration", 4)
    except ParseError:
        return False
    if found is None:
        return False
    offset = found[0]
    if reader.u32(offset) < _CHPE_METADATA_AT64 + 8 or not reader.has(offset + _CHPE_METADATA_AT64, 8):
        return False
    return reader.uint(offset + _CHPE_METADATA_AT64, 8) != 0


def parse_exceptions(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Optional[ExceptionTable]:
    """The ``.pdata`` table: 12-byte x64 ``RUNTIME_FUNCTION`` entries, or 8-byte
    ``IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY`` entries for ARM64 and ARM64EC (``None`` for other machines,
    see :data:`EXCEPTION_ENTRY_SIZES`).  An AMD64 image whose load configuration has a non-zero
    ``CHPEMetadataPointer`` is ARM64EC (see :func:`_is_arm64ec`): its exception directory holds the ARM64
    entries (the x64 ones are in the CHPE metadata's extra table).

    ``declared`` is the number of entries the directory ``Size`` gives;
    ``count`` is smaller when part of the table is unreadable (a dump with a
    gap) or the table holds more than :data:`MAX_EXCEPTION_ENTRIES` entries
    (``truncated``).
    """
    reader = _reader(data)
    width = EXCEPTION_ENTRY_SIZES.get(headers.machine)
    if width is None:
        return None
    if headers.machine == _MACHINE_AMD64 and _is_arm64ec(reader, headers, mapped):
        width = 8
    found = _directory(reader, headers, DIRECTORY_EXCEPTION, mapped, "exception directory", width)
    if found is None:
        return None
    offset, _rva, size = found
    # partially readable (a dump with a gap): keep exactly the readable prefix, found in one linear walk
    # over at most MAX_EXCEPTION_ENTRIES entries
    wanted = min(size // width, MAX_EXCEPTION_ENTRIES + 1)
    count = reader.readable(offset, width * wanted) // width
    if count > MAX_EXCEPTION_ENTRIES:
        return ExceptionTable(offset, MAX_EXCEPTION_ENTRIES, True, size // width, width)
    return ExceptionTable(offset, count, False, size // width, width)


def parse_relocations(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Tuple[RelocationBlock, ...]:
    """``IMAGE_BASE_RELOCATION`` blocks; stops at the directory end or the first malformed block.

    The result is ``truncated`` when :data:`MAX_RELOCATION_BLOCKS` blocks were
    read and another well-formed block follows.
    """
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_BASERELOC, mapped, "base relocation directory", 8)
    if found is None:
        return ()
    offset, _rva, size = found
    blocks: List[RelocationBlock] = []
    position = 0
    while position + 8 <= size:
        at = offset + position
        if not reader.has(at, 8):
            break
        page, block_size = reader.u32(at), reader.u32(at + 4)
        if block_size < 8 or block_size % 2 or position + block_size > size or not reader.has(at, block_size):
            break
        if len(blocks) == MAX_RELOCATION_BLOCKS:  # one more well-formed block: the cap leaves some out
            return Entries(blocks, truncated=True, terminated=False)
        blocks.append(RelocationBlock(at, page, block_size))
        position += block_size
    return Entries(blocks)


def parse_resources(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Optional[ResourceTree]:
    """The resource tree: every directory, name string and data entry (offsets relative to the input).

    Each name string is decoded once, however many entries name it, and the
    strings hold at most :data:`MAX_RESOURCE_STRING_CHARS` characters in all.
    What cannot be read, and subtrees deeper than :data:`MAX_RESOURCE_DEPTH`,
    are left out and counted in ``skipped``.
    """
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_RESOURCE, mapped, "resource directory", 16)
    if found is None:
        return None
    base = found[0]
    directories: List[Tuple[int, int]] = []
    strings: List[Tuple[int, int, str]] = []
    data_entries: List[ResourceData] = []
    visited: Set[int] = set()
    decoded: Dict[int, str] = {}
    chars = 0
    pending: List[Tuple[int, int, Tuple[Union[int, str], ...]]] = [(base, 0, ())]
    nodes = 0
    skipped = 0
    while pending:
        at, depth, path = pending.pop()
        if at in visited:
            continue
        if depth > MAX_RESOURCE_DEPTH or not reader.has(at, 16):
            skipped += 1
            continue
        visited.add(at)
        count = reader.u16(at + 12) + reader.u16(at + 14)
        nodes += 1 + count
        if nodes > MAX_RESOURCE_NODES:
            raise ParseError(f"resource tree has more than {MAX_RESOURCE_NODES} nodes")
        if not reader.has(at + 16, 8 * count):
            skipped += count
            count = 0
        directories.append((at, count))
        for index in range(count):
            entry = at + 16 + 8 * index
            name, target = reader.u32(entry), reader.u32(entry + 4)
            key: Union[int, str] = name & 0xFFFF
            if name & 0x80000000:
                string_at = base + (name & 0x7FFFFFFF)
                text = decoded.get(string_at)
                if text is None and reader.has(string_at, 2):
                    length = reader.u16(string_at)
                    if reader.has(string_at + 2, 2 * length):
                        chars += length
                        if chars > MAX_RESOURCE_STRING_CHARS:
                            raise ParseError(f"resource names hold more than {MAX_RESOURCE_STRING_CHARS} characters")
                        text = reader.bytes_at(string_at + 2, 2 * length).decode("utf-16-le", errors="replace")
                        decoded[string_at] = text
                        strings.append((string_at, length, text))
                if text is not None:
                    key = text
            child = base + (target & 0x7FFFFFFF)
            if target & 0x80000000:
                pending.append((child, depth + 1, path + (key,)))
            elif child not in visited:
                if not reader.has(child, 16):
                    skipped += 1
                    continue
                visited.add(child)
                data_entries.append(ResourceData(child, reader.u32(child), reader.u32(child + 4), path + (key,)))
    directories.sort()
    return ResourceTree(base, tuple(directories), tuple(sorted(strings)), tuple(sorted(data_entries,
                                                                                       key=lambda d: d.offset)),
                        skipped)


def parse_bound_imports(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Tuple[BoundImport, ...]:
    """``IMAGE_BOUND_IMPORT_DESCRIPTOR`` entries (the directory lives in the headers).

    Parsing stops at the end of the directory when its ``Size`` is given, and
    a descriptor's forwarder-reference count is cut to the references that fit
    in the directory (in the input without a ``Size``); it is 0 when they
    cannot be read.  The result is ``truncated`` when
    :data:`MAX_BOUND_IMPORTS` descriptors were read and another one follows.
    """
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_BOUND_IMPORT, mapped, "bound import directory", 8)
    if found is None:
        return ()
    base, _rva, size = found
    end = base + size if size else None
    result: List[BoundImport] = []
    at = base
    for index in range(MAX_BOUND_IMPORTS + 1):
        if end is not None and at + 8 > end:
            break
        if not reader.has(at, 8):
            break
        stamp, name_offset, refs = reader.u32(at), reader.u16(at + 4), reader.u16(at + 6)
        if stamp == 0 and name_offset == 0:
            break
        if index == MAX_BOUND_IMPORTS:
            return Entries(result, truncated=True, terminated=False)
        limit = ((end if end is not None else reader.size) - at) // 8 - 1
        refs = max(0, min(refs, limit))
        if refs and not reader.has(at + 8, 8 * refs):
            refs = 0
        try:
            module: Optional[str] = _text(reader.cstring(base + name_offset, MAX_NAME))
        except ParseError:
            module = None
        result.append(BoundImport(at, module, refs))
        at += 8 * (1 + refs)
    return Entries(result)


def parse_clr(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Optional[ClrHeader]:
    """``IMAGE_COR20_HEADER`` of a .NET image."""
    reader = _reader(data)
    found = _directory(reader, headers, DIRECTORY_CLR, mapped, "CLR header", 0x48)
    if found is None:
        return None
    offset = found[0]
    return ClrHeader(offset, reader.u32(offset), reader.u32(offset + 0x10), reader.u32(offset + 8),
                     reader.u32(offset + 12))


def parse_certificates(data: ImageInput, headers: PeHeaders, *, mapped: bool) -> Tuple[Certificate, ...]:
    """``WIN_CERTIFICATE`` entries.  The directory holds a file offset, so a memory image has none (``()``).

    The result is ``truncated`` when :data:`MAX_CERTIFICATES` entries were
    read and another well-formed entry follows.
    """
    reader = _reader(data)
    offset, size = headers.directory(DIRECTORY_SECURITY)
    if offset == 0 or size == 0 or mapped:
        return ()
    if not reader.has(offset, 8):
        raise ParseError(f"certificate table at file offset {offset:#x} is not backed by the input")
    result: List[Certificate] = []
    position = 0
    while position + 8 <= size:
        at = offset + position
        if not reader.has(at, 8):
            break
        length = reader.u32(at)
        if length < 8 or position + length > size:
            break
        if len(result) == MAX_CERTIFICATES:  # one more well-formed entry: the cap leaves some out
            return Entries(result, truncated=True, terminated=False)
        result.append(Certificate(at, length, reader.u16(at + 4), reader.u16(at + 6)))
        position += (length + 7) & ~7
    return Entries(result)


def _module_names(imports: Iterable[ImportDescriptor]) -> Set[str]:
    return {(d.dll_name or "").lower() for d in imports}


def image_kind(headers: PeHeaders, imports: Iterable[ImportDescriptor]) -> str:
    """``"kernel"``, ``"user"`` or ``"no_teb"`` (EFI and boot applications: FS/GS do not point at a TEB).

    A kernel-mode image imports a kernel module (``ntoskrnl.exe``, ``hal.dll``,
    ...) or is a native-subsystem image without an ``ntdll.dll`` import: native
    user-mode programs (``smss.exe``, ``autochk.exe``) always import ntdll.dll.
    """
    if headers.subsystem in NO_TEB_SUBSYSTEMS:
        return "no_teb"
    names = _module_names(imports)
    if names & KERNEL_MODULES:
        return "kernel"
    if headers.subsystem == SUBSYSTEM_NATIVE and "ntdll.dll" not in names:
        return "kernel"
    return "user"


def is_kernel_image(headers: PeHeaders, imports: Tuple[ImportDescriptor, ...]) -> bool:
    """True for a kernel-mode image (see :func:`image_kind`)."""
    return image_kind(headers, imports) == "kernel"
