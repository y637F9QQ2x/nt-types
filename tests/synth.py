"""Synthetic inputs for the tests: an x86/x64 encoder for segment-relative accesses, a PE builder, mutators."""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

SEGMENT_PREFIX = {"es": 0x26, "cs": 0x2E, "ss": 0x36, "ds": 0x3E, "fs": 0x64, "gs": 0x65}
REG64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
REG32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
         "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d")
REG16 = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
         "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w")
REG8_REX = ("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
            "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b")
REG8_LEGACY = ("al", "cl", "dl", "bl", "ah", "ch", "dh", "bh")


def u16(v: int) -> bytes:
    return struct.pack("<H", v & 0xFFFF)


def u32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


# =========================================================================== instruction encoder


@dataclass
class Memory:
    """A memory operand: absolute (no base, no index), register-relative, or RIP-relative."""

    disp: int = 0
    base: Optional[int] = None
    index: Optional[int] = None
    scale: int = 1
    rip: bool = False
    disp8: bool = False


@dataclass
class Form:
    """Opcode bytes plus how the operand size and ModRM.reg field are used."""

    mnemonic: str
    opcode: bytes
    operation: str
    byte_op: bool = False
    reg_is_operand: bool = True
    fixed_reg: Optional[int] = None
    immediate: int = 0  # 0, 1, 2 (=operand size 2/4) ...
    width_rule: str = "normal"  # normal | push | branch | source8 | source16


FORMS: Tuple[Form, ...] = (
    Form("mov", b"\x8b", "load"), Form("mov", b"\x8a", "load", byte_op=True),
    Form("mov", b"\x89", "store"), Form("mov", b"\x88", "store", byte_op=True),
    Form("add", b"\x03", "read"), Form("sub", b"\x2b", "read"), Form("cmp", b"\x3b", "read"),
    Form("xor", b"\x33", "read"), Form("and", b"\x22", "read", byte_op=True),
    Form("add", b"\x01", "modify"), Form("or", b"\x09", "modify"), Form("cmp", b"\x39", "read"),
    Form("test", b"\x85", "read"), Form("xchg", b"\x87", "modify"),
    Form("cmp", b"\x83", "read", reg_is_operand=False, fixed_reg=7, immediate=1),
    Form("add", b"\x81", "modify", reg_is_operand=False, fixed_reg=0, immediate=4),
    Form("cmp", b"\x80", "read", byte_op=True, reg_is_operand=False, fixed_reg=7, immediate=1),
    Form("mov", b"\xc7", "store", reg_is_operand=False, fixed_reg=0, immediate=4),
    Form("mov", b"\xc6", "store", byte_op=True, reg_is_operand=False, fixed_reg=0, immediate=1),
    Form("test", b"\xf7", "read", reg_is_operand=False, fixed_reg=0, immediate=4),
    Form("inc", b"\xff", "modify", reg_is_operand=False, fixed_reg=0),
    Form("call", b"\xff", "call", reg_is_operand=False, fixed_reg=2, width_rule="branch"),
    Form("jmp", b"\xff", "jmp", reg_is_operand=False, fixed_reg=4, width_rule="branch"),
    Form("push", b"\xff", "push", reg_is_operand=False, fixed_reg=6, width_rule="push"),
    Form("pop", b"\x8f", "store", reg_is_operand=False, fixed_reg=0, width_rule="push"),
    Form("movzx", b"\x0f\xb6", "load", width_rule="source8"),
    Form("movzx", b"\x0f\xb7", "load", width_rule="source16"),
    Form("movsx", b"\x0f\xbe", "load", width_rule="source8"),
    Form("movsx", b"\x0f\xbf", "load", width_rule="source16"),
    Form("cmove", b"\x0f\x44", "load"), Form("cmovg", b"\x0f\x4f", "load"),
    Form("imul", b"\x0f\xaf", "read"), Form("bt", b"\x0f\xa3", "read"), Form("bts", b"\x0f\xab", "modify"),
    Form("btr", b"\x0f\xb3", "modify"), Form("btc", b"\x0f\xbb", "modify"),
    Form("cmpxchg", b"\x0f\xb1", "modify"), Form("xadd", b"\x0f\xc1", "modify"),
    Form("xadd", b"\x0f\xc0", "modify", byte_op=True),
    Form("sete", b"\x0f\x94", "store", byte_op=True, reg_is_operand=False, fixed_reg=0),
    Form("not", b"\xf7", "modify", reg_is_operand=False, fixed_reg=2),
    Form("neg", b"\xf6", "modify", byte_op=True, reg_is_operand=False, fixed_reg=3),
    Form("div", b"\xf7", "read", reg_is_operand=False, fixed_reg=6),
    Form("dec", b"\xfe", "modify", byte_op=True, reg_is_operand=False, fixed_reg=1),
    Form("shl", b"\xc1", "modify", reg_is_operand=False, fixed_reg=4, immediate=1),
    Form("bts", b"\x0f\xba", "modify", reg_is_operand=False, fixed_reg=5, immediate=1),
    Form("imul", b"\x6b", "read", immediate=1),
)


@dataclass
class Encoded:
    code: bytes
    segment: str
    mnemonic: str
    operation: str
    width: int
    register: Optional[str]
    base: Optional[str]
    index: Optional[str]
    scale: int
    displacement: int
    address_size: int
    rip: bool


def encode(form: Form, segment: str, bits: int, memory: Memory, *, reg: int = 0, rex_w: bool = False,
           operand16: bool = False, address_override: bool = False, immediate_value: int = 0) -> Encoded:
    """Encode one instruction with a ``segment`` override and describe what a correct decoder reports."""
    long_mode = bits == 64
    prefixes = bytearray([SEGMENT_PREFIX[segment]])
    if operand16:
        prefixes.append(0x66)
    if address_override:
        prefixes.append(0x67)
    address_size = (32 if address_override else 64) if long_mode else (16 if address_override else 32)
    reg_field = form.fixed_reg if form.fixed_reg is not None else reg
    rex = 0
    if long_mode:
        if rex_w:
            rex |= 8
        if reg_field & 8:
            rex |= 4
        if memory.index is not None and memory.index & 8:
            rex |= 2
        if memory.base is not None and memory.base & 8:
            rex |= 1
    body = bytearray()
    names = REG64 if address_size == 64 else REG32
    base_name = index_name = None
    rip = False
    if address_size == 16:
        body.append(((reg_field & 7) << 3) | 6)
        body += u16(memory.disp)
        disp_value = memory.disp & 0xFFFF
    elif memory.rip:
        body.append(((reg_field & 7) << 3) | 5)
        body += u32(memory.disp)
        base_name = "rip" if address_size == 64 else "eip"
        rip = True
        disp_value = memory.disp
    elif memory.base is None and memory.index is None:
        if long_mode:
            body += bytes([((reg_field & 7) << 3) | 4, 0x25])
        else:
            body.append(((reg_field & 7) << 3) | 5)
        body += u32(memory.disp)
        disp_value = memory.disp
    else:
        base = memory.base
        need_sib = memory.index is not None or (base is not None and base & 7 == 4) or base is None
        mod = 2
        if base is not None and memory.disp8:
            mod = 1
        if base is None:
            mod = 0  # [index*scale + disp32]
        rm = 4 if need_sib else base & 7
        body.append((mod << 6) | ((reg_field & 7) << 3) | rm)
        if need_sib:
            ss = {1: 0, 2: 1, 4: 2, 8: 3}[memory.scale]
            index = 4 if memory.index is None else memory.index & 7
            sib_base = 5 if base is None else base & 7
            body.append((ss << 6) | (index << 3) | sib_base)
        if mod == 1:
            body.append(memory.disp & 0xFF)
        else:
            body += u32(memory.disp)
        base_name = None if base is None else names[base]
        index_name = None if memory.index is None else names[memory.index]
        disp_value = memory.disp
    width = 1 if form.byte_op else (8 if rex_w and long_mode else (2 if operand16 else 4))
    if form.width_rule == "push":
        width = 2 if operand16 else (8 if long_mode else 4)
    elif form.width_rule == "branch":
        width = 8 if long_mode else (2 if operand16 else 4)
    register = None
    if form.reg_is_operand:
        reg_width = width
        if form.width_rule in ("source8", "source16"):
            reg_width = 8 if rex_w and long_mode else (2 if operand16 else 4)
            width = 1 if form.width_rule == "source8" else 2
        register = _reg_name(reg_field, reg_width, rex != 0)
    imm = b""
    if form.immediate == 1:
        imm = bytes([immediate_value & 0xFF])
    elif form.immediate == 4:
        imm = u16(immediate_value) if width == 2 else u32(immediate_value)
    code = bytes(prefixes) + (bytes([0x40 | rex]) if rex else b"") + form.opcode + bytes(body) + imm
    mask = (1 << address_size) - 1
    return Encoded(code, segment, form.mnemonic, form.operation, width, register, base_name, index_name,
                   memory.scale if index_name else 1, disp_value & mask, address_size, rip)


def _reg_name(number: int, width: int, rex: bool) -> str:
    if width == 8:
        return REG64[number]
    if width == 4:
        return REG32[number]
    if width == 2:
        return REG16[number]
    return REG8_REX[number] if rex else REG8_LEGACY[number & 7]


def encode_moffs(segment: str, bits: int, offset: int, *, store: bool = False, byte: bool = False,
                 rex_w: bool = False, operand16: bool = False, address_override: bool = False) -> bytes:
    """``mov al/eax/rax, seg:[moffs]`` (A0/A1) or the store form (A2/A3)."""
    out = bytearray([SEGMENT_PREFIX[segment]])
    if operand16:
        out.append(0x66)
    if address_override:
        out.append(0x67)
    if rex_w:
        out.append(0x48)
    out.append((0xA2 if store else 0xA0) + (0 if byte else 1))
    size = (4 if address_override else 8) if bits == 64 else (2 if address_override else 4)
    out += offset.to_bytes(size, "little", signed=False) if offset >= 0 else (offset % (1 << (8 * size))).to_bytes(
        size, "little")
    return bytes(out)


def random_instruction(rng: random.Random, bits: int) -> Encoded:
    """A random encodable instruction with an FS or GS memory operand."""
    form = rng.choice(FORMS)
    long_mode = bits == 64
    regs = 16 if long_mode else 8
    choice = rng.random()
    override = choice < 0.05 or (long_mode and rng.random() < 0.08)
    if override and not long_mode:
        memory = Memory(disp=rng.randrange(1 << 16))
    elif long_mode and choice < 0.12:
        memory = Memory(disp=rng.randrange(-(1 << 31), 1 << 31), rip=True)
    elif choice < 0.55:
        memory = Memory(disp=rng.choice([0x0, 0x18, 0x30, 0x60, 0x68, 0x1480, rng.randrange(1 << 31)]))
    else:
        base = rng.randrange(regs) if rng.random() < 0.85 else None
        index = rng.choice([None] + [r for r in range(regs) if r != 4])
        if base is None and index is None:
            index = 0
        memory = Memory(disp=rng.randrange(-128, 128) if rng.random() < 0.5 else rng.randrange(-(1 << 31), 1 << 31),
                        base=base, index=index, scale=rng.choice([1, 2, 4, 8]))
        memory.disp8 = base is not None and -128 <= memory.disp < 128 and rng.random() < 0.7
    rex_w = long_mode and rng.random() < 0.5 and form.width_rule not in ("push", "branch")
    operand16 = rng.random() < 0.1 and not rex_w
    return encode(form, rng.choice(["fs", "gs"]), bits, memory, reg=rng.randrange(regs), rex_w=rex_w,
                  operand16=operand16, address_override=override, immediate_value=rng.randrange(1 << 32))


# =========================================================================== PE builder


@dataclass
class SectionSpec:
    name: str
    data: bytes
    characteristics: int = 0x60000020


@dataclass
class BuiltPe:
    file: bytes
    image: bytes
    bitness: int
    nt_offset: int
    rvas: Dict[str, int] = field(default_factory=dict)
    export_rvas: Dict[str, int] = field(default_factory=dict)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def build_pe(bitness: int = 64, *, sections: Sequence[SectionSpec] = (), exports: Optional[Dict] = None,
             imports: Sequence[Tuple[str, Sequence[str]]] = (), subsystem: int = 3, nt_offset: int = 0x80,
             machine: Optional[int] = None, directories=None, certificate: Optional[bytes] = None,
             ordinal_imports: Sequence[Tuple[str, int]] = ()) -> BuiltPe:
    """A small valid PE file and its memory image.

    ``exports`` is ``{"dll": name, "base": n, "functions": [(name or None, code bytes or forwarder str)]}``.
    The export directory, import descriptors and their strings go into an ``.rdata`` section.
    ``directories(put, image_base)`` may place more data in ``.rdata`` (``put(blob, align) -> rva``) and
    return ``{directory index: (rva, size)}``; ``certificate`` is appended to the file as the security
    directory; ``ordinal_imports`` adds ``(dll, ordinal)`` imports by ordinal.
    """
    file_align, section_align = 0x200, 0x1000
    specs = list(sections) or [SectionSpec(".text", b"\xc3" * 16, 0x60000020)]
    optional_size = 0xE0 if bitness == 32 else 0xF0
    headers_size = _align(nt_offset + 24 + optional_size + 40 * (len(specs) + 1), file_align)
    rva = _align(headers_size, section_align)
    layout = []
    for spec in specs:
        layout.append((spec, rva))
        rva = _align(rva + max(len(spec.data), 1), section_align)
    rdata_rva = rva
    rdata = bytearray()
    built_rvas: Dict[str, int] = {spec.name: r for spec, r in layout}
    export_rvas: Dict[str, int] = {}
    export_dir = (0, 0)
    import_dir = (0, 0)

    def put(blob: bytes, align: int = 4) -> int:
        while len(rdata) % align:
            rdata.append(0)
        at = rdata_rva + len(rdata)
        rdata.extend(blob)
        return at

    code_base = layout[0][1]
    if exports is not None:
        functions = exports.get("functions", [])
        dir_offset = len(rdata)
        rdata.extend(bytes(40))
        directory_rva = rdata_rva + dir_offset
        name_rva = put(exports.get("dll", "test.dll").encode() + b"\x00", 1)
        fn_rvas = []
        for index, (name, target) in enumerate(functions):
            if isinstance(target, str):
                fn_rvas.append(put(target.encode() + b"\x00", 1))
            else:
                fn_rvas.append(code_base + int(target))
            if name:
                export_rvas[name] = fn_rvas[-1]
        eat = put(b"".join(u32(r) for r in fn_rvas))
        named = sorted((name, i) for i, (name, _t) in enumerate(functions) if name)
        name_ptrs = [put(n.encode() + b"\x00", 1) for n, _i in named]
        names_rva = put(b"".join(u32(r) for r in name_ptrs))
        ordinals_rva = put(b"".join(u16(i) for _n, i in named), 2)
        directory = struct.pack("<IIHHIIIIIII", 0, 0x5EED, 0, 0, name_rva, exports.get("base", 1), len(fn_rvas),
                                len(named), eat, names_rva, ordinals_rva)
        rdata[dir_offset:dir_offset + 40] = directory
        export_dir = (directory_rva, rdata_rva + len(rdata) - directory_rva)
    image_base = 0x180000000 if bitness == 64 else 0x10000000
    extra_dirs = dict(directories(put, image_base)) if directories is not None else {}
    all_imports = list(imports) + [(dll, [ordinal]) for dll, ordinal in ordinal_imports]
    if all_imports:
        descriptors_at = put(bytes(20 * (len(all_imports) + 1)))
        entries = []
        for dll, names in all_imports:
            dll_rva = put(dll.encode() + b"\x00", 1)
            word = 8 if bitness == 64 else 4
            hints = [(1 << (bitness - 1)) | n if isinstance(n, int) else put(u16(7) + n.encode() + b"\x00", 2)
                     for n in names]
            pack = u64 if bitness == 64 else u32
            ilt = put(b"".join(pack(h) for h in hints) + bytes(word), word)
            iat = put(b"".join(pack(h) for h in hints) + bytes(word), word)
            entries.append(struct.pack("<IIIII", ilt, 0, 0, dll_rva, iat))
        start = descriptors_at - rdata_rva
        rdata[start:start + 20 * len(entries)] = b"".join(entries)
        import_dir = (descriptors_at, 20 * (len(all_imports) + 1))
    all_sections = layout + ([(SectionSpec(".rdata", bytes(rdata), 0x40000040), rdata_rva)] if rdata else [])
    size_of_image = _align(max(r + max(len(s.data), 1) for s, r in all_sections), section_align)
    header = bytearray(headers_size)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = u32(nt_offset)
    header[nt_offset:nt_offset + 4] = b"PE\x00\x00"
    machine = machine if machine is not None else (0x8664 if bitness == 64 else 0x14C)
    file_header = struct.pack("<HHIIIHH", machine, len(all_sections), 0x5EED5EED, 0, 0, optional_size,
                              0x2022 if bitness == 64 else 0x2102)
    header[nt_offset + 4:nt_offset + 24] = file_header
    opt = bytearray(optional_size)
    opt[0:2] = u16(0x20B if bitness == 64 else 0x10B)
    opt[0x10:0x14] = u32(code_base)
    if bitness == 64:
        opt[0x18:0x20] = u64(0x180000000)
    else:
        opt[0x1C:0x20] = u32(0x10000000)
    opt[0x20:0x24] = u32(section_align)
    opt[0x24:0x28] = u32(file_align)
    opt[0x38:0x3C] = u32(size_of_image)
    opt[0x3C:0x40] = u32(headers_size)
    opt[0x44:0x46] = u16(subsystem)
    directories_at = 0x70 if bitness == 64 else 0x60
    opt[directories_at - 4:directories_at] = u32(16)
    opt[directories_at:directories_at + 8] = u32(export_dir[0]) + u32(export_dir[1])
    opt[directories_at + 8:directories_at + 16] = u32(import_dir[0]) + u32(import_dir[1])
    for index, (drva, dsize) in extra_dirs.items():
        opt[directories_at + 8 * index:directories_at + 8 * index + 8] = u32(drva) + u32(dsize)
    optional_at = nt_offset + 24
    header[optional_at:optional_at + optional_size] = opt
    table = optional_at + optional_size
    file_out = bytearray(header)
    raw_positions = []
    for spec, srva in all_sections:
        raw = _align(len(file_out), file_align)
        file_out.extend(bytes(raw - len(file_out)))
        file_out.extend(spec.data)
        raw_positions.append((spec, srva, raw, _align(len(spec.data), file_align)))
        file_out.extend(bytes(_align(len(file_out), file_align) - len(file_out)))
    for index, (spec, srva, raw, raw_size) in enumerate(raw_positions):
        entry = spec.name.encode()[:8].ljust(8, b"\x00") + struct.pack(
            "<IIIIIIHHI", len(spec.data), srva, raw_size, raw, 0, 0, 0, 0, spec.characteristics)
        file_out[table + 40 * index:table + 40 * index + 40] = entry
    if certificate is not None:
        file_out.extend(bytes(_align(len(file_out), 8) - len(file_out)))
        cert_at = len(file_out)
        file_out.extend(certificate)
        at = optional_at + directories_at + 8 * 4
        file_out[at:at + 8] = u32(cert_at) + u32(len(certificate))
    image = bytearray(size_of_image)
    image[0:headers_size] = file_out[0:headers_size]
    for spec, srva, _raw, _size in raw_positions:
        image[srva:srva + len(spec.data)] = spec.data
    built_rvas[".rdata"] = rdata_rva
    return BuiltPe(bytes(file_out), bytes(image), bitness, nt_offset, built_rvas, export_rvas)


def build_shared_thunk_pe(bitness: int = 64, *, descriptors: int = 4096, entries: int = 0x4000,
                          name_length: int = 511, delay: bool = False, dll: str = "user32.dll") -> BuiltPe:
    """Import (or delay-load) descriptors that all name one lookup table whose entries all name one function.

    The input stays small (about 213 KB for the defaults) while the thunks it
    describes multiply: 4096 descriptors x 16384 entries, each with its own
    ``name_length``-character name.
    """
    word = 8 if bitness == 64 else 4
    pack = u64 if bitness == 64 else u32

    def directories(put, base):
        hint = put(u16(0) + b"F" * name_length + b"\x00", 2)
        lookup = put(pack(hint) * entries + bytes(word), word)
        name = put(dll.encode() + b"\x00", 1)
        if delay:
            entry = struct.pack("<IIIIIIII", 1, name, 0, lookup, lookup, 0, 0, 0)
            return {13: (put(entry * descriptors + bytes(32)), 32 * (descriptors + 1))}
        entry = struct.pack("<IIIII", lookup, 0, 0, name, lookup)
        return {1: (put(entry * descriptors + bytes(20)), 20 * (descriptors + 1))}
    return build_pe(bitness, directories=directories)


# =========================================================================== mutators


def mutate(rng: random.Random, data: bytes, max_edits: int = 8) -> bytes:
    """Random byte edits: flips, overwrites with boundary values, insertions, deletions and truncation."""
    buf = bytearray(data)
    for _ in range(rng.randint(1, max_edits)):
        if not buf:
            buf.extend(rng.randbytes(rng.randint(1, 16)))
            continue
        pos = rng.randrange(len(buf))
        op = rng.random()
        if op < 0.35:
            buf[pos] ^= 1 << rng.randrange(8)
        elif op < 0.6:
            buf[pos] = rng.choice([0x00, 0xFF, 0x7F, 0x80, rng.randrange(256)])
        elif op < 0.7:
            width = rng.choice([2, 4, 8])
            value = rng.choice([0, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, rng.randrange(1 << 32)])
            chunk = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
            buf[pos:pos + width] = chunk
        elif op < 0.8:
            buf[pos:pos] = rng.randbytes(rng.randint(1, 8))
        elif op < 0.9:
            del buf[pos:pos + rng.randint(1, 8)]
        else:
            del buf[pos:]
    return bytes(buf)


def mutate_text(rng: random.Random, text: str, max_edits: int = 6) -> str:
    """Character-level edits that keep the text mostly C-like."""
    pieces = list(text)
    alphabet = list("{}()[];,*: \n\tabcXYZ_0123456789x") + ["struct ", "union ", "__ptr32 ", "__offset(", "//", "/*",
                                                           "*/", "typedef ", "#", "'", "...", "é"]
    for _ in range(rng.randint(1, max_edits)):
        if not pieces:
            pieces.append(rng.choice(alphabet))
            continue
        pos = rng.randrange(len(pieces))
        op = rng.random()
        if op < 0.4:
            pieces[pos] = rng.choice(alphabet)
        elif op < 0.7:
            pieces.insert(pos, rng.choice(alphabet))
        elif op < 0.9:
            del pieces[pos:pos + rng.randint(1, 12)]
        else:
            del pieces[pos:]
    return "".join(pieces)
