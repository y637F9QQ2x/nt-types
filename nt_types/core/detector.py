"""Recognize FS/GS-relative memory accesses in x86 and x64 machine code.

In Windows user mode the FS (x86) and GS (x64) segment bases point at the
thread's TEB, so ``mov eax, fs:[30h]`` / ``mov rax, gs:[60h]`` load the PEB
pointer (``TEB.ProcessEnvironmentBlock``) and ``fs:[18h]`` / ``gs:[30h]`` load
the TEB's own address (``TEB.NtTib.Self``).  In kernel mode the same segments
point at the processor control region (``KPCR``): ``gs:[188h]`` is
``KPCR.Prcb.CurrentThread`` on x64 and ``fs:[124h]`` on x86.
:func:`decode_segment_access` decodes one instruction with such an operand;
:func:`classify` maps it to the member it touches.

Decoded forms (memory operand through FS or GS, 16/32/64-bit addressing, REX,
VEX, operand-size and address-size prefixes, ``LOCK`` on the read-modify-write
forms, ``XACQUIRE``/``XRELEASE`` with ``LOCK``):

* ``mov`` (``88``-``8B``, ``A0``-``A3`` moffs, ``C6``/``C7`` immediate),
  ``movzx``/``movsx``/``movsxd``, ``cmovcc``, ``setcc``, ``movbe``,
  ``popcnt``/``tzcnt``/``lzcnt``, ``imul`` (``0F AF``, ``69``, ``6B``);
* the ALU group (``add`` ... ``cmp``: ``00``-``3D``, ``80``/``81``/``83``),
  ``test``, ``xchg``, ``inc``/``dec`` (``FE``/``FF``), ``not``/``neg``/``mul``/
  ``imul``/``div``/``idiv`` (``F6``/``F7``), shifts and rotates
  (``C0``/``C1``/``D0``-``D3``), ``shld``/``shrd``, ``bt``/``bts``/``btr``/
  ``btc``, ``cmpxchg``, ``xadd``;
* ``push``/``pop``/``call``/``jmp`` through ``FF``/``8F``;
* SSE and AVX moves (``movd``/``movq``, ``movdqa``/``movdqu``, ``movups``/
  ``movaps``/``movupd``/``movapd``, ``movss``/``movsd``, ``movlps``/
  ``movhps``/``movlpd``/``movhpd``, the non-temporal stores) in legacy and
  VEX encoding.

Anything else, a truncated instruction or one longer than 15 bytes yields
``None``; no input raises.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Tuple

from .builds import BUILD_KEYS, DEFAULT_BUILD, build as _build_info
from .reader import BytesLike

__all__ = [
    "ARCH_BITNESS",
    "KERNEL_POINTERS",
    "MAX_INSTRUCTION_LENGTH",
    "MODES",
    "PEB_POINTER_OFFSET",
    "SegmentAccess",
    "SegmentFields",
    "TEB_SELF_OFFSET",
    "TebFields",
    "TebReference",
    "arch_bitness",
    "classify",
    "decode_segment_access",
    "detect_peb_access",
    "structure_for",
]

MAX_INSTRUCTION_LENGTH = 15

#: Architecture names accepted by the public functions (Binary Ninja's and common spellings).
ARCH_BITNESS: Mapping[str, int] = MappingProxyType({
    "x86": 32, "i386": 32, "i686": 32, "x86_32": 32, "ia32": 32,
    "x64": 64, "x86_64": 64, "amd64": 64, "x86-64": 64,
})
#: ``user``: FS/GS point at the TEB; ``kernel``: at the KPCR.
MODES: Tuple[str, ...] = ("user", "kernel")
#: ``TEB.ProcessEnvironmentBlock`` and ``TEB.NtTib.Self`` offsets (checked against the TEB layout by the tests).
PEB_POINTER_OFFSET: Mapping[int, int] = MappingProxyType({32: 0x30, 64: 0x60})
TEB_SELF_OFFSET: Mapping[int, int] = MappingProxyType({32: 0x18, 64: 0x30})
#: Kernel-mode pointer loads with a well-known meaning: ``(bitness, offset)`` -> kind.
KERNEL_POINTERS: Mapping[Tuple[int, int], str] = MappingProxyType({
    (64, 0x18): "kpcr_pointer", (64, 0x20): "prcb_pointer", (64, 0x188): "thread_pointer",
    (32, 0x1C): "kpcr_pointer", (32, 0x20): "prcb_pointer", (32, 0x124): "thread_pointer",
})
_SEGMENT_FOR: Mapping[int, str] = MappingProxyType({32: "fs", 64: "gs"})

_SEGMENTS: Mapping[int, str] = MappingProxyType({0x26: "es", 0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x64: "fs",
                                                  0x65: "gs"})
_REG64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
_REG32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
          "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d")
_REG16 = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
          "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w")
_REG8_LEGACY = ("al", "cl", "dl", "bl", "ah", "ch", "dh", "bh")
_REG8_REX = ("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
             "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b")
_MODRM16 = (("bx", "si"), ("bx", "di"), ("bp", "si"), ("bp", "di"), ("si", None), ("di", None),
            ("bp", None), ("bx", None))
_ALU = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
_SHIFTS = ("rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar")
_CONDITIONS = ("o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g")
_UNARY: Mapping[int, Tuple[str, str]] = MappingProxyType({
    2: ("not", "modify"), 3: ("neg", "modify"), 4: ("mul", "read"), 5: ("imul", "read"), 6: ("div", "read"),
    7: ("idiv", "read")})
_BIT_TESTS: Mapping[int, Tuple[str, str]] = MappingProxyType({
    0xA3: ("bt", "read"), 0xAB: ("bts", "modify"), 0xB3: ("btr", "modify"), 0xBB: ("btc", "modify")})
_BIT_TESTS_IMM: Mapping[int, Tuple[str, str]] = MappingProxyType({
    4: ("bt", "read"), 5: ("bts", "modify"), 6: ("btr", "modify"), 7: ("btc", "modify")})
#: SSE/AVX moves (opcode map 0F): (mandatory prefix, opcode) -> (mnemonic, operation, width or None for
#: "operand size": 4 bytes, 8 with REX.W/VEX.W).  Widths of 16 become 32 with VEX.L.
_SIMD: Mapping[Tuple[Optional[int], int], Tuple[str, str, Optional[int]]] = MappingProxyType({
    (None, 0x10): ("movups", "load", 16), (None, 0x11): ("movups", "store", 16),
    (0x66, 0x10): ("movupd", "load", 16), (0x66, 0x11): ("movupd", "store", 16),
    (0xF3, 0x10): ("movss", "load", 4), (0xF3, 0x11): ("movss", "store", 4),
    (0xF2, 0x10): ("movsd", "load", 8), (0xF2, 0x11): ("movsd", "store", 8),
    (None, 0x12): ("movlps", "load", 8), (None, 0x13): ("movlps", "store", 8),
    (0x66, 0x12): ("movlpd", "load", 8), (0x66, 0x13): ("movlpd", "store", 8),
    (None, 0x16): ("movhps", "load", 8), (None, 0x17): ("movhps", "store", 8),
    (0x66, 0x16): ("movhpd", "load", 8), (0x66, 0x17): ("movhpd", "store", 8),
    (None, 0x28): ("movaps", "load", 16), (None, 0x29): ("movaps", "store", 16),
    (0x66, 0x28): ("movapd", "load", 16), (0x66, 0x29): ("movapd", "store", 16),
    (None, 0x2B): ("movntps", "store", 16), (0x66, 0x2B): ("movntpd", "store", 16),
    (None, 0x6E): ("movd", "load", None), (0x66, 0x6E): ("movd", "load", None),
    (None, 0x7E): ("movd", "store", None), (0x66, 0x7E): ("movd", "store", None),
    (0xF3, 0x7E): ("movq", "load", 8), (0x66, 0xD6): ("movq", "store", 8),
    (None, 0x6F): ("movq", "load", 8), (None, 0x7F): ("movq", "store", 8),
    (0x66, 0x6F): ("movdqa", "load", 16), (0x66, 0x7F): ("movdqa", "store", 16),
    (0xF3, 0x6F): ("movdqu", "load", 16), (0xF3, 0x7F): ("movdqu", "store", 16),
    (None, 0xE7): ("movntq", "store", 8), (0x66, 0xE7): ("movntdq", "store", 16),
})
#: Legacy-encoded SIMD forms that use MMX registers instead of XMM ones (no mandatory prefix).
_MMX = frozenset({0x6E, 0x7E, 0x6F, 0x7F, 0xE7})
#: Integer forms with a mandatory F3 prefix: popcnt, tzcnt, lzcnt.
_F3_INTEGER: Mapping[int, str] = MappingProxyType({0xB8: "popcnt", 0xBC: "tzcnt", 0xBD: "lzcnt"})


@dataclass(frozen=True)
class SegmentAccess:
    """One instruction whose memory operand uses the FS or GS segment.

    ``displacement`` is the constant part of the address, ``offset`` the
    address when no base/index register takes part (``None`` otherwise), both
    wrapped to the address size.  ``register`` is the register operand: the
    destination of a load, the source of a store or ALU operation.
    ``immediate`` is the immediate operand, when there is one (sign-extended
    as the CPU does, then masked to the operand width).
    """

    segment: str
    mnemonic: str
    operation: str
    width: int
    length: int
    address_size: int
    displacement: int
    offset: Optional[int]
    register: Optional[str] = None
    base: Optional[str] = None
    index: Optional[str] = None
    scale: int = 1
    rip_relative: bool = False
    immediate: Optional[int] = None
    lock: bool = False


@dataclass(frozen=True)
class TebReference:
    """What a segment access touches in the TEB (user mode) or KPCR (kernel mode) of a ``bitness``-bit thread.

    ``field`` is the member path (``None`` outside the structure), ``delta``
    the byte offset inside that member.  For an indexed operand whose
    displacement names an array, ``field`` reads ``TlsSlots[ecx]`` and
    ``index`` holds the index expression.  ``type_name`` is set for a full
    pointer load whose member points at a bundled structure (``PEB64*``).
    ``bits`` names the bitfield members an immediate operand selects.
    ``layout`` is the display name of the Windows build whose layout named the
    member (``"Windows 11 24H2"``) when another known build has a different
    member, size or bitfield set at that offset; it is empty for members all
    known builds share.
    """

    kind: str
    bitness: int
    offset: int
    field: Optional[str]
    delta: int
    type_name: Optional[str]
    access: SegmentAccess
    structure: str = ""
    index: Optional[str] = None
    bits: Tuple[str, ...] = ()
    layout: str = ""

    def __post_init__(self) -> None:
        if not self.structure:
            object.__setattr__(self, "structure", f"TEB{self.bitness}")


def arch_bitness(arch: str) -> int:
    """32 or 64 for a supported architecture name; ``ValueError`` otherwise."""
    if isinstance(arch, str):
        bits = ARCH_BITNESS.get(arch.strip().lower())
        if bits is not None:
            return bits
    raise ValueError(f"unsupported architecture {arch!r}; expected one of {', '.join(sorted(ARCH_BITNESS))}")


def structure_for(bitness: int, mode: str = "user") -> str:
    """The structure the FS/GS base points at: ``TEB32``/``TEB64`` in user mode, ``KPCR32``/``KPCR64`` in kernel mode."""
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    return f"{'TEB' if mode == 'user' else 'KPCR'}{bitness}"


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _register(number: int, width: int, rex: bool) -> str:
    if width == 8:
        return _REG64[number]
    if width == 4:
        return _REG32[number]
    if width == 2:
        return _REG16[number]
    return _REG8_REX[number] if rex else _REG8_LEGACY[number]


@dataclass(frozen=True)
class _Memory:
    end: int
    displacement: int
    base: Optional[str]
    index: Optional[str]
    scale: int
    rip_relative: bool


def _modrm_memory(code: bytes, pos: int, long_mode: bool, address_size: int, rex: int) -> Optional[_Memory]:
    """Decode the memory operand of the ModRM byte at ``pos``; ``None`` for register operands or truncation."""
    if pos >= len(code):
        return None
    modrm = code[pos]
    mod, rm = modrm >> 6, modrm & 7
    pos += 1
    if mod == 3:
        return None
    if address_size == 16:
        if mod == 0 and rm == 6:
            if pos + 2 > len(code):
                return None
            return _Memory(pos + 2, int.from_bytes(code[pos:pos + 2], "little"), None, None, 1, False)
        base, index = _MODRM16[rm]
        size = (0, 1, 2)[mod]
        if pos + size > len(code):
            return None
        disp = _signed(int.from_bytes(code[pos:pos + size], "little"), size * 8) if size else 0
        return _Memory(pos + size, disp, base, index, 1, False)
    names = _REG64 if address_size == 64 else _REG32
    base_name: Optional[str] = None
    index_name: Optional[str] = None
    scale = 1
    rip = False
    no_base = False
    if rm == 4:
        if pos >= len(code):
            return None
        sib = code[pos]
        pos += 1
        index = ((sib >> 3) & 7) | (8 if rex & 2 else 0)
        if index != 4:
            index_name = names[index]
            scale = 1 << (sib >> 6)
        if sib & 7 == 5 and mod == 0:
            no_base = True
        else:
            base_name = names[(sib & 7) | (8 if rex & 1 else 0)]
    elif rm == 5 and mod == 0:
        no_base = True
        rip = long_mode
    else:
        base_name = names[rm | (8 if rex & 1 else 0)]
    size = 4 if no_base else (0, 1, 4)[mod]
    if pos + size > len(code):
        return None
    disp = _signed(int.from_bytes(code[pos:pos + size], "little"), size * 8) if size else 0
    if rip:
        base_name = "rip" if address_size == 64 else "eip"
    return _Memory(pos + size, disp, base_name, index_name, scale, rip)


@dataclass
class _Prefixes:
    segment: Optional[str] = None
    operand16: bool = False
    address_override: bool = False
    lock: bool = False
    rep: Optional[int] = None  # 0xF2 or 0xF3, the last one wins (as for the CPU)
    last_mandatory: Optional[int] = None  # the last of 66/F2/F3: the SIMD mandatory prefix
    rex: int = 0
    vex: Optional[Tuple[int, int, bool, bool]] = None  # (map, pp, L, W)


def _read_prefixes(code: bytes, long_mode: bool) -> Optional[Tuple[_Prefixes, int]]:
    p = _Prefixes()
    pos = 0
    while pos < len(code):
        byte = code[pos]
        if byte in _SEGMENTS:
            if p.segment is not None:
                return None  # more than one segment override: undefined, never compiler output
            p.segment = _SEGMENTS[byte]
        elif byte == 0x66:
            p.operand16 = True
            p.last_mandatory = 0x66
        elif byte == 0x67:
            p.address_override = True
        elif byte == 0xF0:
            p.lock = True
        elif byte in (0xF2, 0xF3):
            p.rep = byte
            p.last_mandatory = byte
        elif long_mode and 0x40 <= byte <= 0x4F:
            pos += 1
            p.rex = byte
            if pos < len(code) and (code[pos] in _SEGMENTS or code[pos] in (0x66, 0x67, 0xF0, 0xF2, 0xF3)):
                p.rex = 0  # a REX prefix not directly before the opcode is ignored by the CPU
            continue
        elif byte in (0xC4, 0xC5) and pos + 1 < len(code) and (long_mode or code[pos + 1] >= 0xC0):
            if p.rex or p.lock or p.rep is not None or p.operand16:
                return None  # VEX after REX/LOCK/66/F2/F3 is #UD
            return _read_vex(code, pos, p, long_mode)
        else:
            break
        p.rex = 0
        pos += 1
    return p, pos


def _read_vex(code: bytes, pos: int, p: _Prefixes, long_mode: bool) -> Optional[Tuple[_Prefixes, int]]:
    if code[pos] == 0xC5:
        if pos + 2 > len(code):
            return None
        b1 = code[pos + 1]
        r = (~b1 >> 7) & 1
        p.rex = 0x40 | (r << 2) if long_mode else 0
        p.vex = (1, b1 & 3, bool(b1 & 4), False)
        return p, pos + 2
    if pos + 3 > len(code):
        return None
    b1, b2 = code[pos + 1], code[pos + 2]
    r, x, b = (~b1 >> 7) & 1, (~b1 >> 6) & 1, (~b1 >> 5) & 1
    w = bool(b2 & 0x80)
    p.rex = (0x40 | (8 if w else 0) | (r << 2) | (x << 1) | b) if long_mode else 0
    p.vex = (b1 & 0x1F, b2 & 3, bool(b2 & 4), w)
    return p, pos + 3


def decode_segment_access(instruction_bytes: BytesLike, arch: str) -> Optional[SegmentAccess]:
    """Decode the instruction at the start of ``instruction_bytes`` if it accesses memory through FS or GS.

    Bytes after the instruction are ignored.  Returns ``None`` for any other
    instruction, for unsupported forms and for truncated or malformed input.
    """
    bitness = arch_bitness(arch)
    if not isinstance(instruction_bytes, (bytes, bytearray, memoryview)):
        raise TypeError(f"instruction bytes must be bytes-like, not {type(instruction_bytes).__name__}")
    code = bytes(instruction_bytes[:MAX_INSTRUCTION_LENGTH])
    long_mode = bitness == 64
    read = _read_prefixes(code, long_mode)
    if read is None:
        return None
    p, pos = read
    if p.segment not in ("fs", "gs") or pos >= len(code):
        return None
    if p.vex is not None:
        return _decode_vex(code, pos, p, long_mode)
    return _decode_legacy(code, pos, p, long_mode)


def _widths(p: _Prefixes, long_mode: bool) -> Tuple[int, int]:
    rex_w = bool(p.rex & 8)
    if long_mode:
        return (32 if p.address_override else 64), (8 if rex_w else (2 if p.operand16 else 4))
    return (16 if p.address_override else 32), (2 if p.operand16 else 4)


@dataclass
class _Form:
    mnemonic: str
    operation: str
    width: int
    register: Optional[str] = None
    immediate: int = 0  # immediate size in bytes
    lockable: bool = False
    simd: bool = False  # a mandatory 66/F2/F3 prefix is part of the opcode
    rep_ok: bool = False
    extra: Dict[str, object] = field(default_factory=dict)


def _decode_legacy(code: bytes, pos: int, p: _Prefixes, long_mode: bool) -> Optional[SegmentAccess]:
    address_size, width = _widths(p, long_mode)
    opcode = code[pos]
    pos += 1
    if opcode in (0xA0, 0xA1, 0xA2, 0xA3):
        if p.lock or p.rep is not None:
            return None
        size = address_size // 8
        if pos + size > len(code):
            return None
        displacement = int.from_bytes(code[pos:pos + size], "little")
        length = pos + size
        op_width = 1 if opcode in (0xA0, 0xA2) else width
        register = _register(0, op_width, p.rex != 0)
        operation = "load" if opcode in (0xA0, 0xA1) else "store"
        return _finish(p.segment, "mov", operation, op_width, length, address_size, displacement,
                       _Memory(length, displacement, None, None, 1, False), register, None, False)
    reg_field = (code[pos] >> 3) & 7 if pos < len(code) else 0
    reg_number = reg_field | (8 if p.rex & 4 else 0)
    has_rex = p.rex != 0
    if opcode == 0x0F:
        if pos >= len(code):
            return None
        second = code[pos]
        pos += 1
        reg_field = (code[pos] >> 3) & 7 if pos < len(code) else 0
        reg_number = reg_field | (8 if p.rex & 4 else 0)
        if second == 0x38:
            if pos >= len(code):
                return None
            third = code[pos]
            pos += 1
            reg_field = (code[pos] >> 3) & 7 if pos < len(code) else 0
            reg_number = reg_field | (8 if p.rex & 4 else 0)
            form = _three_byte_form(third, p, width, reg_number, has_rex)
        else:
            form = _two_byte_form(second, p, width, reg_field, reg_number, has_rex, long_mode)
    else:
        form = _one_byte_form(opcode, p, width, reg_field, reg_number, has_rex, long_mode)
    if form is None:
        return None
    if p.lock and not form.lockable:
        return None  # LOCK on anything but a read-modify-write memory form is #UD
    if p.rep is not None and not (form.simd or form.rep_ok or (p.lock and form.lockable)):
        return None  # rep prefixes change the meaning of these opcodes
    memory = _modrm_memory(code, pos, long_mode, address_size, p.rex)
    if memory is None:
        return None
    length = memory.end + form.immediate
    if length > len(code) or length > MAX_INSTRUCTION_LENGTH:
        return None
    immediate = None
    if form.immediate:
        raw = int.from_bytes(code[memory.end:length], "little")
        value = _signed(raw, form.immediate * 8)
        immediate = value & ((1 << (form.width * 8)) - 1) if form.width <= 8 else value
    return _finish(p.segment, form.mnemonic, form.operation, form.width, length, address_size, memory.displacement,
                   memory, form.register, immediate, p.lock)


def _one_byte_form(opcode: int, p: _Prefixes, width: int, reg_field: int, reg_number: int, has_rex: bool,
                   long_mode: bool) -> Optional[_Form]:
    stack_width = 2 if p.operand16 else (8 if long_mode else 4)
    if opcode < 0x40 and opcode & 7 < 4:
        op_width = width if opcode & 1 else 1
        mnemonic = _ALU[opcode >> 3]
        writes_memory = not opcode & 2
        operation = "read" if (not writes_memory or mnemonic == "cmp") else "modify"
        return _Form(mnemonic, operation, op_width, _register(reg_number, op_width, has_rex),
                     lockable=writes_memory and mnemonic != "cmp")
    if opcode == 0x63 and long_mode and p.rex & 8:
        return _Form("movsxd", "load", 4, _register(reg_number, 8, has_rex))
    if opcode in (0x69, 0x6B):
        return _Form("imul", "read", width, _register(reg_number, width, has_rex),
                     immediate=1 if opcode == 0x6B else (2 if width == 2 else 4))
    if opcode in (0x88, 0x89, 0x8A, 0x8B):
        op_width = 1 if opcode in (0x88, 0x8A) else width
        return _Form("mov", "load" if opcode in (0x8A, 0x8B) else "store", op_width,
                     _register(reg_number, op_width, has_rex))
    if opcode in (0x84, 0x85, 0x86, 0x87):
        op_width = width if opcode & 1 else 1
        if opcode < 0x86:
            return _Form("test", "read", op_width, _register(reg_number, op_width, has_rex))
        return _Form("xchg", "modify", op_width, _register(reg_number, op_width, has_rex), lockable=True)
    if opcode in (0x80, 0x81, 0x83):
        op_width = 1 if opcode == 0x80 else width
        mnemonic = _ALU[reg_field]
        return _Form(mnemonic, "read" if mnemonic == "cmp" else "modify", op_width,
                     immediate=1 if opcode != 0x81 else (2 if op_width == 2 else 4), lockable=mnemonic != "cmp")
    if opcode in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
        op_width = width if opcode & 1 else 1
        return _Form(_SHIFTS[reg_field], "modify", op_width, "cl" if opcode in (0xD2, 0xD3) else None,
                     immediate=1 if opcode in (0xC0, 0xC1) else 0)
    if opcode in (0xC6, 0xC7):
        if reg_field != 0:
            return None
        op_width = 1 if opcode == 0xC6 else width
        return _Form("mov", "store", op_width, immediate=1 if opcode == 0xC6 else (2 if op_width == 2 else 4))
    if opcode in (0xF6, 0xF7):
        op_width = 1 if opcode == 0xF6 else width
        if reg_field in (0, 1):
            return _Form("test", "read", op_width, immediate=1 if opcode == 0xF6 else (2 if op_width == 2 else 4))
        mnemonic, operation = _UNARY[reg_field]
        return _Form(mnemonic, operation, op_width, lockable=operation == "modify")
    if opcode == 0xFE:
        if reg_field not in (0, 1):
            return None
        return _Form(("inc", "dec")[reg_field], "modify", 1, lockable=True)
    if opcode == 0xFF:
        if reg_field in (0, 1):
            return _Form(("inc", "dec")[reg_field], "modify", width, lockable=True)
        if reg_field in (2, 4):
            branch_width = 8 if long_mode else (2 if p.operand16 else 4)
            return _Form("call" if reg_field == 2 else "jmp", "call" if reg_field == 2 else "jmp", branch_width)
        if reg_field == 6:
            return _Form("push", "push", stack_width)
        return None
    if opcode == 0x8F:
        if reg_field != 0:
            return None
        return _Form("pop", "store", stack_width)
    return None


def _two_byte_form(second: int, p: _Prefixes, width: int, reg_field: int, reg_number: int, has_rex: bool,
                   long_mode: bool) -> Optional[_Form]:
    if second in (0xB6, 0xB7, 0xBE, 0xBF):
        return _Form("movzx" if second in (0xB6, 0xB7) else "movsx", "load", 1 if second in (0xB6, 0xBE) else 2,
                     _register(reg_number, width, has_rex))
    if 0x40 <= second <= 0x4F:
        return _Form("cmov" + _CONDITIONS[second - 0x40], "load", width, _register(reg_number, width, has_rex))
    if 0x90 <= second <= 0x9F:
        return _Form("set" + _CONDITIONS[second - 0x90], "store", 1)
    if second == 0xAF:
        return _Form("imul", "read", width, _register(reg_number, width, has_rex))
    if second in _BIT_TESTS:
        mnemonic, operation = _BIT_TESTS[second]
        return _Form(mnemonic, operation, width, _register(reg_number, width, has_rex), lockable=operation == "modify")
    if second == 0xBA:
        if reg_field not in _BIT_TESTS_IMM:
            return None
        mnemonic, operation = _BIT_TESTS_IMM[reg_field]
        return _Form(mnemonic, operation, width, immediate=1, lockable=operation == "modify")
    if second in (0xA4, 0xA5, 0xAC, 0xAD):
        return _Form("shld" if second < 0xAC else "shrd", "modify", width, _register(reg_number, width, has_rex),
                     immediate=1 if second in (0xA4, 0xAC) else 0)
    if second in (0xB0, 0xB1, 0xC0, 0xC1):
        op_width = 1 if second in (0xB0, 0xC0) else width
        return _Form("cmpxchg" if second < 0xC0 else "xadd", "modify", op_width,
                     _register(reg_number, op_width, has_rex), lockable=True)
    if second == 0xC3:
        return _Form("movnti", "store", width, _register(reg_number, width, has_rex))
    if p.rep == 0xF3 and p.last_mandatory == 0xF3 and second in _F3_INTEGER:
        return _Form(_F3_INTEGER[second], "read", width, _register(reg_number, width, has_rex), rep_ok=True)
    prefix = p.last_mandatory if p.last_mandatory in (0x66, 0xF2, 0xF3) else None
    simd = _SIMD.get((prefix, second))
    if simd is None:
        return None
    mnemonic, operation, simd_width = simd
    mmx = prefix is None and second in _MMX
    if simd_width is None:
        simd_width = 8 if p.rex & 8 else 4
        mnemonic = "movq" if p.rex & 8 else "movd"
    return _Form(mnemonic, operation, simd_width, f"{'mm' if mmx else 'xmm'}{reg_number if not mmx else reg_field}",
                 simd=True)


def _three_byte_form(third: int, p: _Prefixes, width: int, reg_number: int, has_rex: bool) -> Optional[_Form]:
    if third in (0xF0, 0xF1) and p.rep is None:
        return _Form("movbe", "load" if third == 0xF0 else "store", width, _register(reg_number, width, has_rex))
    return None


def _decode_vex(code: bytes, pos: int, p: _Prefixes, long_mode: bool) -> Optional[SegmentAccess]:
    assert p.vex is not None
    vex_map, pp, vex_l, vex_w = p.vex
    if vex_map != 1 or pos >= len(code):
        return None
    address_size = 32 if (long_mode and p.address_override) else (64 if long_mode else
                                                                  (16 if p.address_override else 32))
    opcode = code[pos]
    pos += 1
    prefix = {0: None, 1: 0x66, 2: 0xF3, 3: 0xF2}[pp]
    simd = _SIMD.get((prefix, opcode))
    if simd is None or (prefix is None and opcode in _MMX):
        return None  # no MMX forms in VEX
    mnemonic, operation, width = simd
    if width is None:
        width = 8 if vex_w else 4
        mnemonic = "movq" if vex_w else "movd"
    elif width == 16 and vex_l:
        width = 32
    reg_number = ((code[pos] >> 3) & 7 | (8 if p.rex & 4 else 0)) if pos < len(code) else 0
    register = f"{'ymm' if width == 32 else 'xmm'}{reg_number}"
    memory = _modrm_memory(code, pos, long_mode, address_size, p.rex)
    if memory is None or memory.end > MAX_INSTRUCTION_LENGTH:
        return None
    return _finish(p.segment, "v" + mnemonic, operation, width, memory.end, address_size, memory.displacement, memory,
                   register, None, False)


def _finish(segment: Optional[str], mnemonic: str, operation: str, width: int, length: int, address_size: int,
            displacement: int, memory: _Memory, register: Optional[str], immediate: Optional[int],
            lock: bool) -> SegmentAccess:
    assert segment is not None
    mask = (1 << address_size) - 1
    wrapped = displacement & mask
    absolute = memory.base is None and memory.index is None
    return SegmentAccess(segment, mnemonic, operation, width, length, address_size, wrapped,
                         wrapped if absolute else None, register, memory.base, memory.index, memory.scale,
                         memory.rip_relative, immediate, lock)


# --------------------------------------------------------------------------- classification


@dataclass(frozen=True)
class _Bitfield:
    offset: int
    size: int
    bit_offset: int
    bit_width: int
    path: str


class SegmentFields:
    """Names members of the structures FS/GS point at (TEB, KPCR) by offset; built once per instance."""

    def __init__(self, structures: Tuple[str, ...] = ("TEB32", "TEB64", "KPCR32", "KPCR64"),
                 build: str = DEFAULT_BUILD) -> None:
        from .headers import bundle
        from .layout import TypeTable

        info = _build_info(build)
        self.build = info.key
        self.label = info.label
        self._table = TypeTable.from_text(bundle(list(structures), build))
        self._structures = tuple(structures)
        self._size = {name: self._table.layout(name, int(name[-2:])).size for name in structures}
        self._bitfields: Dict[str, List[_Bitfield]] = {}

    def size(self, bitness: int, mode: str = "user") -> int:
        return self._size[structure_for(bitness, mode)]

    def _structure(self, bitness: int, mode: str) -> str:
        if bitness not in (32, 64):
            raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
        name = structure_for(bitness, mode)
        if name not in self._size:
            raise ValueError(f"{name} is not one of the structures these fields describe")
        return name

    def describe(self, offset: int, bitness: int, mode: str = "user") -> Optional[Tuple[str, int]]:
        """``(member path, offset inside it)`` for ``offset`` in the structure, ``None`` outside it."""
        return self._table.field_at(self._structure(bitness, mode), offset, bitness)

    def member(self, path: str, bitness: int, mode: str = "user"):
        """The :class:`layout.Member` at ``path`` (``None`` when there is none)."""
        found = self._table.resolve(self._structure(bitness, mode), path, bitness)
        return None if found is None else found.member

    def array_at(self, offset: int, bitness: int, mode: str = "user") -> Optional[Tuple[str, int, int]]:
        """``(path of the array, element size, index of the element at offset)`` when ``offset`` is in an array."""
        name = self._structure(bitness, mode)
        for path, start, member in self._table.walk(name, bitness):
            if member.dims and start <= offset < start + member.size and member.element_size:
                return path, member.element_size, (offset - start) // member.element_size
        return None

    def signature(self, offset: int, bitness: int, mode: str = "user", *, width: int = 0,
                  selected: Tuple[int, ...] = ()) -> Optional[Tuple[object, ...]]:
        """What ``offset`` touches: member path, offset in it and member size (``None`` outside the structure).

        ``selected`` are bit numbers (relative to ``offset``) of a ``width``-byte
        operand that an instruction tests or changes; the bitfields holding them
        are part of the signature.
        """
        found = self.describe(offset, bitness, mode)
        if found is None:
            return None
        path, delta = found
        resolved = self._table.resolve(self._structure(bitness, mode), path, bitness)
        size = resolved.size if resolved is not None else 0
        wanted = set(selected)
        bits = (tuple(entry for entry in self.bitfields(offset, width, bitness, mode) if entry[0] in wanted)
                if wanted and width else ())
        return path, delta, size, bits

    def differing_builds(self, offset: int, bitness: int, mode: str = "user", *, width: int = 0,
                         selected: Tuple[int, ...] = ()) -> Tuple[str, ...]:
        """The other known builds in which ``offset`` touches another member or size (or other selected bits)."""
        mine = self.signature(offset, bitness, mode, width=width, selected=selected)
        return tuple(other for other in BUILD_KEYS if other != self.build
                     and _fields_for(self._structures, other).signature(offset, bitness, mode, width=width,
                                                                        selected=selected) != mine)

    def bitfields(self, offset: int, width: int, bitness: int, mode: str = "user") -> List[Tuple[int, str]]:
        """``(bit number relative to offset, member path)`` of the bitfield members inside ``[offset, offset+width)``."""
        name = self._structure(bitness, mode)
        if name not in self._bitfields:
            found: List[_Bitfield] = []
            for path, start, member in self._table.walk(name, bitness):
                if member.bit_width is not None:
                    found.append(_Bitfield(start, member.size, member.bit_offset or 0, member.bit_width, path))
            self._bitfields[name] = found
        result: List[Tuple[int, str]] = []
        for bf in self._bitfields[name]:
            for bit in range(bf.bit_width):
                absolute_bit = (bf.offset * 8) + bf.bit_offset + bit
                relative = absolute_bit - offset * 8
                if 0 <= relative < width * 8:
                    result.append((relative, bf.path))
        return result


@functools.lru_cache(maxsize=32)
def _fields_for(structures: Tuple[str, ...], build: str) -> SegmentFields:
    """One SegmentFields per (structures, build) for the build comparisons (a layout table is costly to build)."""
    return SegmentFields(structures, build)


class TebFields(SegmentFields):
    """Names TEB members by offset (user mode); kept for callers that only need the TEB."""

    def __init__(self) -> None:
        super().__init__(("TEB32", "TEB64"))

    def size(self, bitness: int, mode: str = "user") -> int:
        if bitness not in (32, 64):
            raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
        return super().size(bitness, mode)


#: Bit operations whose immediate selects bits of the operand: mnemonic -> verb in the comment.
_BIT_VERBS: Mapping[str, str] = MappingProxyType({
    "test": "tests", "or": "sets", "xor": "toggles", "and": "clears", "bt": "tests", "bts": "sets", "btr": "clears",
    "btc": "toggles"})


def _selected_bits(access: SegmentAccess) -> List[int]:
    if access.immediate is None or access.mnemonic not in _BIT_VERBS:
        return []
    bits = access.width * 8
    if access.mnemonic.startswith("bt"):
        return [access.immediate % bits]
    mask = access.immediate & ((1 << bits) - 1)
    if access.mnemonic == "and":
        mask = ~mask & ((1 << bits) - 1)  # and clears the bits that are zero in the mask
    return [b for b in range(bits) if mask >> b & 1]


def _bitfield_names(access: SegmentAccess, offset: int, bitness: int, mode: str,
                    fields: SegmentFields) -> Tuple[str, ...]:
    selected = _selected_bits(access)
    if not selected:
        return ()
    by_bit: Dict[int, str] = {}
    for bit, path in fields.bitfields(offset, access.width, bitness, mode):
        by_bit.setdefault(bit, path)
    names: List[str] = []
    for bit in selected:
        path = by_bit.get(bit)
        if path is None:
            return ()  # a selected bit is not a named bitfield: do not guess
        if path not in names:
            names.append(path)
    return tuple(names)


def _pointer_kind(offset: int, bitness: int, mode: str) -> Optional[str]:
    if mode == "user":
        if offset == PEB_POINTER_OFFSET[bitness]:
            return "peb_pointer"
        if offset == TEB_SELF_OFFSET[bitness]:
            return "teb_pointer"
        return None
    return KERNEL_POINTERS.get((bitness, offset))


def _pointer_target(type_text: str, bitness: int) -> Optional[str]:
    """``"PEB64*"`` for a member declared ``struct PEB64* __ptr64``; ``None`` for anything else."""
    words = type_text.replace("*", " * ").split()
    if len(words) == 4 and words[0] in ("struct", "union") and words[2] == "*" and words[3] == f"__ptr{bitness}":
        return f"{words[1]}*"
    return None


def classify(access: SegmentAccess, bitness: int, *, base_value: Optional[int] = None,
             index_value: Optional[int] = None, fields: Optional[SegmentFields] = None,
             mode: str = "user") -> Optional[TebReference]:
    """Interpret ``access`` as an access to the TEB (``mode="user"``) or KPCR (``mode="kernel"``).

    ``base_value``/``index_value`` are known register values (for example from
    data-flow analysis: ``xor eax, eax; mov eax, fs:[eax+30h]``).  Without a
    base value register-relative accesses are not classified; an indexed
    operand without an index value is classified by its displacement when that
    names an array whose element size is the scale (``TlsSlots[ecx]``).
    RIP-relative operands and the segment the platform does not use (GS on
    x86, FS on x64) give ``None``.  With ``fields`` the member is named.
    """
    if bitness not in (32, 64):
        raise ValueError(f"bitness must be 32 or 64, not {bitness!r}")
    structure = structure_for(bitness, mode)
    if access.segment != _SEGMENT_FOR[bitness] or access.rip_relative:
        return None
    mask = (1 << access.address_size) - 1
    if access.base is not None and base_value is None:
        return None
    offset = _signed(access.displacement, access.address_size)
    if access.base is not None:
        offset += base_value  # type: ignore[operator]
    index_text: Optional[str] = None
    if access.index is not None:
        if index_value is not None:
            offset += index_value * access.scale
        else:
            index_text = access.index
    offset &= mask
    field: Optional[str] = None
    delta = 0
    if index_text is not None:
        if fields is None:
            return None
        array = fields.array_at(offset, bitness, mode)
        if array is None or array[1] != access.scale:
            return None
        path, _element, first = array
        base_path = path
        index_expr = f"{index_text}+{first}" if first else index_text
        field = f"{base_path}[{index_expr}]"
        layout = _layout_note(fields, offset, bitness, mode, access)
        return TebReference("indexed", bitness, offset, field, 0, None, access, structure, index_expr, (), layout)
    pointer_load = access.operation in ("load", "push") and access.width == bitness // 8
    kind = (_pointer_kind(offset, bitness, mode) if pointer_load else None) or "field"
    type_name: Optional[str] = None
    bits: Tuple[str, ...] = ()
    if fields is not None:
        found = fields.describe(offset, bitness, mode)
        if found is not None:
            field, delta = found
            if pointer_load and delta == 0:
                member = fields.member(field, bitness, mode)
                if member is not None and member.bit_width is None:
                    type_name = _pointer_target(member.type_text, bitness)
            bits = _bitfield_names(access, offset, bitness, mode, fields)
    if type_name is None and kind in ("peb_pointer", "teb_pointer"):
        type_name = f"{'PEB' if kind == 'peb_pointer' else 'TEB'}{bitness}*"
    if kind == "field" and mode == "user":
        kind = "teb_field"
    layout = _layout_note(fields, offset, bitness, mode, access)
    return TebReference(kind, bitness, offset, field, delta, type_name, access, structure, None, bits, layout)


def _layout_note(fields: Optional[SegmentFields], offset: int, bitness: int, mode: str,
                 access: SegmentAccess) -> str:
    """The build name when another known build lays out ``offset`` differently, else ``""``."""
    if fields is None:
        return ""
    selected = tuple(_selected_bits(access))
    if not fields.differing_builds(offset, bitness, mode, width=access.width, selected=selected):
        return ""
    return fields.label


def detect_peb_access(instruction_bytes: BytesLike, arch: str) -> Optional[str]:
    """C type to apply to the value an instruction loads, when it loads the PEB or TEB pointer.

    ``mov eax, fs:[30h]`` (x86) gives ``"PEB32*"``, ``mov rax, gs:[60h]`` (x64)
    ``"PEB64*"``, ``fs:[18h]`` / ``gs:[30h]`` give ``"TEB32*"`` / ``"TEB64*"``;
    ``push`` of the same operand counts as well.  Everything else gives ``None``.
    """
    access = decode_segment_access(instruction_bytes, arch)
    if access is None:
        return None
    reference = classify(access, arch_bitness(arch))
    if reference is None or reference.kind not in ("peb_pointer", "teb_pointer"):
        return None
    return reference.type_name
