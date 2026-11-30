import random

import pytest

import synth
from nt_types.core import detector as D

FIELDS = D.TebFields()

#: First FS/GS instruction of exports of Windows 11 24H2 (10.0.26100.9818) system DLLs: (arch, bytes, type, field).
REAL_CODE = [
    ("x86", "64a130000000", "PEB32*", "ProcessEnvironmentBlock"),  # SysWOW64 kernelbase!IsDebuggerPresent
    ("x86", "64a118000000", "TEB32*", "NtTib.Self"),  # SysWOW64 ntdll!RtlGetCurrentPeb, ntdll!NtCurrentTeb
    ("x86", "64a134000000", None, "LastErrorValue"),  # SysWOW64 ntdll!RtlGetLastWin32Error, kernelbase!GetLastError
    ("x86", "64a124000000", None, "ClientId.UniqueThread"),  # SysWOW64 kernelbase!GetCurrentThreadId
    ("x64", "65488b042560000000", "PEB64*", "ProcessEnvironmentBlock"),  # kernelbase!IsDebuggerPresent
    ("x64", "65488b042530000000", "TEB64*", "NtTib.Self"),  # ntdll!RtlGetCurrentPeb, kernelbase!GetCurrentProcessId
    ("x64", "658b042568000000", None, "LastErrorValue"),  # ntdll!RtlGetLastWin32Error, kernelbase!GetLastError
    ("x64", "65488b042548000000", None, "ClientId.UniqueThread"),  # kernelbase!GetCurrentThreadId
]


@pytest.mark.parametrize("arch, code, expected, field", REAL_CODE)
def test_instructions_from_windows_system_dlls(arch, code, expected, field):
    data = bytes.fromhex(code)
    assert D.detect_peb_access(data, arch) == expected
    access = D.decode_segment_access(data + b"\xc3", arch)
    assert access.length == len(data) and access.operation == "load"
    reference = D.classify(access, D.arch_bitness(arch), fields=FIELDS)
    assert reference.field == field and reference.delta == 0
    assert reference.kind == {None: "teb_field", "PEB32*": "peb_pointer", "PEB64*": "peb_pointer",
                              "TEB32*": "teb_pointer", "TEB64*": "teb_pointer"}[expected]


@pytest.mark.parametrize("arch, code, expected", [
    ("x86", "648b3530000000", "PEB32*"),  # mov esi, fs:[30h]
    ("x86", "648b1d30000000", "PEB32*"),  # mov ebx, fs:[30h]
    ("x86", "648b0d18000000", "TEB32*"),  # mov ecx, fs:[18h]
    ("x86", "64ff3530000000", "PEB32*"),  # push dword ptr fs:[30h]
    ("x86", "648b042530000000", "PEB32*"),  # mov eax, fs:[30h] through a SIB byte
    ("x86", "6467a13000", "PEB32*"),  # 16-bit moffs
    ("x86", "64678b063000", "PEB32*"),  # 16-bit absolute ModRM
    ("x86", "6466a130000000", None),  # mov ax, fs:[30h]
    ("x86", "64a030000000", None),  # mov al, fs:[30h]
    ("x86", "64a330000000", None),  # mov fs:[30h], eax: a store
    ("x86", "648b4030", None),  # mov eax, fs:[eax+30h]: needs the register value
    ("x86", "65a130000000", None),  # gs on x86 is not the TEB
    ("x86", "64a160000000", None),  # fs:[60h] is not the PEB pointer of a 32-bit TEB
    ("x64", "65488b042560000000", "PEB64*"),
    ("x64", "654c8b1c2560000000", "PEB64*"),  # mov r11, gs:[60h]
    ("x64", "6548a16000000000000000", "PEB64*"),  # mov rax, gs:[60h] with a 64-bit moffs
    ("x64", "65ff342560000000", "PEB64*"),  # push qword ptr gs:[60h]
    ("x64", "6567488b042560000000", "PEB64*"),  # 32-bit addressing, same offset
    ("x64", "65488b0560000000", None),  # gs:[rip+60h] is RIP-relative
    ("x64", "658b042560000000", None),  # mov eax, gs:[60h]: a truncated pointer
    ("x64", "48658b042560000000", None),  # REX before the segment prefix is ignored: a 32-bit load
    ("x64", "64488b042530000000", None),  # fs on x64 is not the TEB
    ("x64", "65488b042530000000", "TEB64*"),
    ("x64", "650fb6042562000000", None),  # movzx eax, byte ptr gs:[62h]
])
def test_detect_peb_access(arch, code, expected):
    assert D.detect_peb_access(bytes.fromhex(code), arch) == expected


@pytest.mark.parametrize("code", [
    "", "64", "64a1300000", "65488b04256000", "6448", "f064a130000000", "f364a130000000", "6465a130000000",
    "3ea130000000", "2664a130000000", "648d0530000000", "640f1005300000", "64ff1d30000000",
    "64c74530000000ffffffff"[:12], "64c60530000000", "648fc0", "648bc0", "64cc", "6488",
])
def test_rejected_or_truncated_instructions(code):
    assert D.decode_segment_access(bytes.fromhex(code), "x86") is None


def test_instruction_length_cap():
    code = bytes([0x66] * 9) + bytes.fromhex("64a130000000")
    assert len(code) == 15 and D.decode_segment_access(code, "x86") is not None
    assert D.decode_segment_access(bytes([0x66] * 10) + bytes.fromhex("64a130000000"), "x86") is None
    assert D.decode_segment_access(bytes([0x66] * 14) + b"\x64", "x86") is None


def test_seh_and_wow64_patterns_on_x86():
    install = D.decode_segment_access(bytes.fromhex("64892500000000"), "x86")  # mov fs:[0], esp
    assert (install.operation, install.register, install.offset) == ("store", "esp", 0)
    assert D.classify(install, 32, fields=FIELDS).field == "NtTib.ExceptionList"
    unlink = D.decode_segment_access(bytes.fromhex("648f0500000000"), "x86")  # pop dword ptr fs:[0]
    assert (unlink.mnemonic, unlink.operation, unlink.width) == ("pop", "store", 4)
    gate = D.decode_segment_access(bytes.fromhex("64ff15c0000000"), "x86")  # call dword ptr fs:[0C0h]
    assert (gate.mnemonic, gate.operation) == ("call", "call")
    assert D.classify(gate, 32, fields=FIELDS).field == "WOW32Reserved"
    push = D.decode_segment_access(bytes.fromhex("64ff3500000000"), "x86")  # push dword ptr fs:[0]
    assert D.classify(push, 32, fields=FIELDS).kind == "teb_field"


def test_register_relative_accesses_with_known_base_values():
    access = D.decode_segment_access(bytes.fromhex("648b4030"), "x86")  # mov eax, fs:[eax+30h]
    assert (access.base, access.displacement, access.offset) == ("eax", 0x30, None)
    assert D.classify(access, 32) is None
    assert D.classify(access, 32, base_value=0).type_name == "PEB32*"
    assert D.classify(access, 32, base_value=0x10, fields=FIELDS).field == "Win32ThreadInfo"
    negative = D.decode_segment_access(bytes.fromhex("658b40f8"), "x64")  # mov eax, gs:[rax-8]
    assert D.classify(negative, 64, base_value=0x70, fields=FIELDS).offset == 0x68
    indexed = D.decode_segment_access(bytes.fromhex("648b048530000000"), "x86")  # mov eax, fs:[eax*4+30h]
    assert indexed.index == "eax" and indexed.scale == 4 and indexed.base is None
    assert D.classify(indexed, 32, base_value=0) is None
    rip = D.decode_segment_access(bytes.fromhex("65488b0560000000"), "x64")
    assert rip.rip_relative and rip.base == "rip" and D.classify(rip, 64, base_value=0) is None


def test_fields_outside_the_teb_and_inside_members():
    access = D.decode_segment_access(bytes.fromhex("65488b042500200000"), "x64")  # gs:[2000h]
    reference = D.classify(access, 64, fields=FIELDS)
    assert reference.field is None and reference.offset == 0x2000
    access = D.decode_segment_access(bytes.fromhex("658a042569000000"), "x64")  # mov al, gs:[69h]
    reference = D.classify(access, 64, fields=FIELDS)
    assert (reference.field, reference.delta) == ("LastErrorValue", 1)
    assert FIELDS.describe(0x1480 + 8 * 3, 64) == ("TlsSlots[3]", 0)
    assert FIELDS.describe(0xE10 + 4 * 5, 32) == ("TlsSlots[5]", 0)
    assert FIELDS.size(64) == 0x1878 and FIELDS.size(32) == 0x1038
    with pytest.raises(ValueError):
        FIELDS.describe(0, 16)


@pytest.mark.parametrize("bits", [32, 64])
def test_encoder_decoder_round_trip(bits):
    rng = random.Random(42 + bits)
    arch = "x64" if bits == 64 else "x86"
    for _ in range(3000):
        encoded = synth.random_instruction(rng, bits)
        decoded = D.decode_segment_access(encoded.code + bytes(rng.randrange(256) for _ in range(4)), arch)
        assert decoded is not None, encoded.code.hex()
        assert decoded.length == len(encoded.code), encoded.code.hex()
        for name in ("segment", "mnemonic", "operation", "width", "register", "base", "index", "displacement",
                     "address_size"):
            assert getattr(decoded, name) == getattr(encoded, name), (name, encoded.code.hex())
        assert decoded.rip_relative == encoded.rip
        if encoded.index:
            assert decoded.scale == encoded.scale


@pytest.mark.parametrize("bits", [32, 64])
def test_moffs_forms(bits):
    arch = "x64" if bits == 64 else "x86"
    for store in (False, True):
        for byte in (False, True):
            for override in (False, True):
                offset = 0x30 if bits == 32 else 0x60
                code = synth.encode_moffs("fs" if bits == 32 else "gs", bits, offset, store=store, byte=byte,
                                          rex_w=bits == 64 and not byte, address_override=override)
                access = D.decode_segment_access(code, arch)
                assert access.length == len(code) and access.offset == offset
                assert access.operation == ("store" if store else "load")
                assert access.register == ("al" if byte else ("rax" if bits == 64 else "eax"))
                expected = None if (store or byte) else f"PEB{bits}*"
                assert D.detect_peb_access(code, arch) == expected


def test_byte_registers_with_and_without_rex():
    assert D.decode_segment_access(bytes.fromhex("648a2530000000"), "x86").register == "ah"
    assert D.decode_segment_access(bytes.fromhex("65408a242530000000"), "x64").register == "spl"
    assert D.decode_segment_access(bytes.fromhex("65448a042530000000"), "x64").register == "r8b"


def test_architecture_names():
    assert D.arch_bitness("x86") == D.arch_bitness("i386") == 32
    assert D.arch_bitness("x86_64") == D.arch_bitness(" AMD64 ") == D.arch_bitness("x64") == 64
    for bad in ("aarch64", "", None, 64):
        with pytest.raises(ValueError):
            D.arch_bitness(bad)
    with pytest.raises(ValueError):
        D.decode_segment_access(b"\x64\xa1\x30\x00\x00\x00", "armv7")
    with pytest.raises(TypeError):
        D.decode_segment_access("64a130000000", "x86")
    with pytest.raises(ValueError):
        D.classify(D.decode_segment_access(bytes.fromhex("64a130000000"), "x86"), 16)


def test_bytearray_and_memoryview_input():
    code = bytes.fromhex("64a130000000")
    assert D.detect_peb_access(bytearray(code), "x86") == "PEB32*"
    assert D.detect_peb_access(memoryview(code), "x86") == "PEB32*"
